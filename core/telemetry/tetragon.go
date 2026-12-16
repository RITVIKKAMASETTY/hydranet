package telemetry

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"strings"
	"sync"

	api "github.com/cilium/tetragon/api/v1/tetragon"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
)

// errSkip marks Tetragon responses that are intentionally not converted.
var errSkip = errors.New("event skipped")

// Kernel permission mask bits passed to security_file_permission.
const (
	mayExec  = 1
	mayWrite = 2
	mayRead  = 4
)

type TetragonOptions struct {
	// Classifier assigns destination classes to network events.
	Classifier DestinationClassifier
	// IncludeHost keeps events from processes outside Kubernetes Pods.
	IncludeHost bool
	// ExcludedNamespaces drops events from Pods in these namespaces.
	ExcludedNamespaces []string
}

type TetragonCollector struct {
	events     chan Event
	client     api.FineGuidanceSensorsClient
	conn       *grpc.ClientConn
	socketPath string
	options    TetragonOptions
	excluded   map[string]struct{}

	// making sure we only run the collector once.
	mu      sync.Mutex
	started bool
}

func NewTetragonCollector(socketPath string) *TetragonCollector {
	return NewTetragonCollectorWithOptions(socketPath, TetragonOptions{})
}

func NewTetragonCollectorWithOptions(
	socketPath string,
	options TetragonOptions,
) *TetragonCollector {
	excluded := make(map[string]struct{}, len(options.ExcludedNamespaces))
	for _, namespace := range options.ExcludedNamespaces {
		namespace = strings.TrimSpace(namespace)
		if namespace != "" {
			excluded[namespace] = struct{}{}
		}
	}

	return &TetragonCollector{
		socketPath: socketPath,
		options:    options,
		excluded:   excluded,
		events:     make(chan Event, 1024),
	}
}

func (t *TetragonCollector) Events() <-chan Event {
	return t.events
}

func (t *TetragonCollector) Start(ctx context.Context) error {
	t.mu.Lock()
	if t.started {
		t.mu.Unlock()
		return fmt.Errorf("the collector is already running")
	}
	t.started = true
	t.mu.Unlock()
	conn, err := grpc.NewClient(
		"passthrough:///tetragon",
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithContextDialer(
			func(ctx context.Context, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, "unix", t.socketPath)
			},
		),
	)
	if err != nil {
		t.resetStarted()
		return fmt.Errorf("creating tetragon connection: %w", err)
	}
	log.Print("Sucessfully established Tetragon connection.")
	t.conn = conn
	t.client = api.NewFineGuidanceSensorsClient(conn)
	stream, err := t.client.GetEvents(ctx, &api.GetEventsRequest{})
	if err != nil {
		conn.Close()
		t.resetStarted()
		return fmt.Errorf("subscribing to tetragon events: %w", err)
	}

	go func() {
		defer close(t.events)
		defer conn.Close()
		defer log.Print("Succesfully closed Tetragon connection.")
		defer t.resetStarted()

		if err := t.consumeEvents(ctx, stream); err != nil && ctx.Err() == nil {
			log.Printf("Tetragon event stream stopped: %v", err)
		}
	}()

	return nil
}

func (t *TetragonCollector) consumeEvents(
	ctx context.Context,
	stream grpc.ServerStreamingClient[api.GetEventsResponse],
) error {
	for {
		resp, err := stream.Recv()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return fmt.Errorf("receiving tetragon event: %w", err)
		}

		event, err := t.convertToEvent(resp)
		if err != nil {
			continue
		}

		select {
		case t.events <- event:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

// convertToEvent maps a Tetragon response to an Event. Responses that are
// not security-relevant, or that fall outside the configured scope, return
// an error and are dropped by the caller.
func (t *TetragonCollector) convertToEvent(
	resp *api.GetEventsResponse,
) (Event, error) {
	if resp == nil {
		return Event{}, errors.New("nil Tetragon response")
	}

	var (
		event Event
		err   error
	)

	switch {
	case resp.GetProcessExec() != nil:
		event, err = t.convertExec(resp.GetProcessExec())
	case resp.GetProcessExit() != nil:
		event, err = t.convertExit(resp.GetProcessExit())
	case resp.GetProcessKprobe() != nil:
		event, err = t.convertKprobe(resp.GetProcessKprobe())
	case resp.GetProcessTracepoint() != nil:
		event, err = t.convertTracepoint(resp.GetProcessTracepoint())
	default:
		return Event{}, errSkip
	}
	if err != nil {
		return Event{}, err
	}

	if !t.inScope(event) {
		return Event{}, errSkip
	}

	event.Source = "tetragon"
	event.NodeName = resp.GetNodeName()
	if ts := resp.GetTime(); ts != nil {
		event.Timestamp = ts.AsTime()
	}

	return event, nil
}

func (t *TetragonCollector) inScope(event Event) bool {
	if event.PodName == "" {
		return t.options.IncludeHost
	}

	_, excluded := t.excluded[event.PodNamespace]
	return !excluded
}

func (t *TetragonCollector) convertExec(exec *api.ProcessExec) (Event, error) {
	event := Event{EventType: EventProcessExec}
	fillProcess(&event, exec.GetProcess(), exec.GetParent())
	return event, nil
}

func (t *TetragonCollector) convertExit(exit *api.ProcessExit) (Event, error) {
	event := Event{
		EventType:  EventProcessExit,
		ExitStatus: exit.GetStatus(),
		Signal:     exit.GetSignal(),
	}
	fillProcess(&event, exit.GetProcess(), exit.GetParent())
	return event, nil
}

func (t *TetragonCollector) convertTracepoint(
	tp *api.ProcessTracepoint,
) (Event, error) {
	if tp.GetSubsys() != "raw_syscalls" || tp.GetEvent() != "sys_enter" {
		return Event{}, errSkip
	}

	args := tp.GetArgs()
	if len(args) == 0 || args[0] == nil {
		return Event{}, errors.New("syscall ID argument missing")
	}

	syscallID := args[0].GetLongArg()
	if syscallID < 0 || syscallID > int64(^uint32(0)) {
		return Event{}, fmt.Errorf("invalid syscall ID: %d", syscallID)
	}

	event := Event{
		EventType:  EventSyscall,
		Function:   "raw_syscalls/sys_enter",
		PolicyName: tp.GetPolicyName(),
		SyscallID:  uint32(syscallID),
		Phase:      "enter",
	}
	fillProcess(&event, tp.GetProcess(), tp.GetParent())

	return event, nil
}

func (t *TetragonCollector) convertKprobe(kp *api.ProcessKprobe) (Event, error) {
	function := normalizeFunction(kp.GetFunctionName())

	event := Event{
		Function:   function,
		PolicyName: kp.GetPolicyName(),
	}
	fillProcess(&event, kp.GetProcess(), kp.GetParent())

	args := kp.GetArgs()

	switch {
	case function == "tcp_connect":
		sock := firstSock(args)
		if sock == nil {
			return Event{}, errors.New("tcp_connect without socket argument")
		}
		event.EventType = EventNetConnect
		event.Protocol = strings.ToLower(sock.GetProtocol())
		event.SrcIP = sock.GetSaddr()
		event.SrcPort = sock.GetSport()
		event.DstIP = sock.GetDaddr()
		event.DstPort = sock.GetDport()
		event.DestClass = t.options.Classifier.Classify(event.DstIP)

	case function == "inet_csk_accept":
		// Accepted socket is the return value: the remote peer is the
		// destination address from the socket's point of view.
		sock := kp.GetReturn().GetSockArg()
		if sock == nil {
			return Event{}, errors.New("inet_csk_accept without socket return value")
		}
		event.EventType = EventNetAccept
		event.Protocol = strings.ToLower(sock.GetProtocol())
		event.SrcIP = sock.GetDaddr()
		event.SrcPort = sock.GetDport()
		event.DstIP = sock.GetSaddr()
		event.DstPort = sock.GetSport()
		event.DestClass = t.options.Classifier.Classify(event.SrcIP)

	case strings.HasPrefix(function, "security_file") ||
		strings.HasPrefix(function, "security_path") ||
		strings.HasPrefix(function, "security_mmap"):
		path := firstPath(args)
		if path == "" {
			return Event{}, errors.New("file hook without path argument")
		}
		event.EventType = EventFileAccess
		event.FilePath = path
		event.FileAccess = fileAccess(function, args)

	case isPrivilegeSyscall(function):
		event.EventType = EventPrivChange
		event.Metadata = map[string]any{"args": argumentValues(args)}

	default:
		event.EventType = EventSyscall
		event.Metadata = map[string]any{"args": argumentValues(args)}
	}

	return event, nil
}

// fillProcess copies process, parent and Pod details into the event.
func fillProcess(event *Event, process, parent *api.Process) {
	if process != nil {
		event.ProcessExecID = process.GetExecId()
		event.ParentExecID = process.GetParentExecId()
		event.Binary = process.GetBinary()
		event.Arguments = process.GetArguments()
		event.Cwd = process.GetCwd()

		if v := process.GetPid(); v != nil {
			event.PID = v.GetValue()
		}
		if v := process.GetTid(); v != nil {
			event.TID = v.GetValue()
		}
		if v := process.GetUid(); v != nil {
			event.UID = v.GetValue()
			event.EUID = v.GetValue()
		}
		if creds := process.GetProcessCredentials(); creds != nil {
			if v := creds.GetEuid(); v != nil {
				event.EUID = v.GetValue()
			}
		}
		if v := process.GetInInitTree(); v != nil {
			event.InInitTree = v.GetValue()
		}
		if props := process.GetBinaryProperties(); props != nil {
			event.SetuidBinary = props.GetSetuid() != nil
		}
		if start := process.GetStartTime(); start != nil {
			event.ProcessStart = start.AsTime()
		}

		if pod := process.GetPod(); pod != nil {
			event.PodName = pod.GetName()
			event.PodNamespace = pod.GetNamespace()
			event.PodUID = pod.GetUid()
			event.WorkloadName = pod.GetWorkload()
			event.WorkloadKind = pod.GetWorkloadKind()

			if container := pod.GetContainer(); container != nil {
				event.ContainerID = container.GetId()
				event.ContainerName = container.GetName()
				event.MaybeExecProbe = container.GetMaybeExecProbe()
				if image := container.GetImage(); image != nil {
					event.ContainerImage = image.GetName()
				}
				if start := container.GetStartTime(); start != nil {
					event.ContainerStart = start.AsTime()
				}
				if sc := container.GetSecurityContext(); sc != nil {
					event.Privileged = sc.GetPrivileged()
				}
			}
		}
	}

	if parent != nil {
		event.ParentBinary = parent.GetBinary()
		event.ParentArgs = parent.GetArguments()
		if v := parent.GetPid(); v != nil {
			event.ParentPID = v.GetValue()
		}
	}

	event.MetadataComplete = process != nil &&
		event.ProcessExecID != "" &&
		event.PodName != "" &&
		event.PodNamespace != "" &&
		event.ContainerID != ""
}

// normalizeFunction strips architecture prefixes from syscall symbols,
// e.g. "__x64_sys_setuid" becomes "sys_setuid".
func normalizeFunction(name string) string {
	for _, prefix := range []string{"__x64_", "__arm64_", "__ia32_", "__se_", "__do_"} {
		if strings.HasPrefix(name, prefix) {
			return strings.TrimPrefix(name, prefix)
		}
	}
	return name
}

func isPrivilegeSyscall(function string) bool {
	switch function {
	case "sys_setuid", "sys_setgid", "sys_setreuid", "sys_setregid",
		"sys_setresuid", "sys_setresgid", "sys_setfsuid", "sys_setfsgid",
		"sys_capset":
		return true
	}
	return false
}

func firstSock(args []*api.KprobeArgument) *api.KprobeSock {
	for _, arg := range args {
		if sock := arg.GetSockArg(); sock != nil {
			return sock
		}
	}
	return nil
}

func firstPath(args []*api.KprobeArgument) string {
	for _, arg := range args {
		if file := arg.GetFileArg(); file != nil && file.GetPath() != "" {
			return file.GetPath()
		}
		if path := arg.GetPathArg(); path != nil && path.GetPath() != "" {
			return path.GetPath()
		}
		if binprm := arg.GetLinuxBinprmArg(); binprm != nil && binprm.GetPath() != "" {
			return binprm.GetPath()
		}
	}
	return ""
}

// fileAccess derives read/write intent. security_file_permission carries
// the kernel MAY_* mask as its second (int) argument.
func fileAccess(function string, args []*api.KprobeArgument) string {
	if function == "security_path_truncate" {
		return "write"
	}

	for _, arg := range args {
		if _, ok := arg.GetArg().(*api.KprobeArgument_IntArg); !ok {
			continue
		}
		mask := arg.GetIntArg()
		read := mask&mayRead != 0
		write := mask&mayWrite != 0
		switch {
		case read && write:
			return "read_write"
		case write:
			return "write"
		case read:
			return "read"
		case mask&mayExec != 0:
			return "exec"
		}
	}

	return "unknown"
}

// argumentValues turns scalar kprobe arguments into JSON-friendly values.
func argumentValues(args []*api.KprobeArgument) []any {
	values := make([]any, 0, len(args))

	for _, arg := range args {
		switch value := arg.GetArg().(type) {
		case *api.KprobeArgument_IntArg:
			values = append(values, value.IntArg)
		case *api.KprobeArgument_UintArg:
			values = append(values, value.UintArg)
		case *api.KprobeArgument_LongArg:
			values = append(values, value.LongArg)
		case *api.KprobeArgument_SizeArg:
			values = append(values, value.SizeArg)
		case *api.KprobeArgument_StringArg:
			values = append(values, value.StringArg)
		case *api.KprobeArgument_FileArg:
			values = append(values, value.FileArg.GetPath())
		case *api.KprobeArgument_PathArg:
			values = append(values, value.PathArg.GetPath())
		default:
			values = append(values, nil)
		}
	}

	return values
}

func (t *TetragonCollector) resetStarted() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.started = false
}
