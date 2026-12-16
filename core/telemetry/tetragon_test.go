package telemetry

import (
	"bufio"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	api "github.com/cilium/tetragon/api/v1/tetragon"
	"google.golang.org/protobuf/types/known/timestamppb"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

var testTime = time.Date(2026, 12, 11, 10, 0, 0, 0, time.UTC)

func testProcess(binary, args string, inInit bool) *api.Process {
	return &api.Process{
		ExecId:       "exec-" + binary,
		ParentExecId: "exec-parent",
		Pid:          wrapperspb.UInt32(42),
		Uid:          wrapperspb.UInt32(1000),
		Binary:       binary,
		Arguments:    args,
		Cwd:          "/app",
		StartTime:    timestamppb.New(testTime),
		InInitTree:   wrapperspb.Bool(inInit),
		Pod: &api.Pod{
			Namespace:    "shop",
			Name:         "api-7d9",
			Uid:          "pod-uid",
			Workload:     "api",
			WorkloadKind: "Deployment",
			Container: &api.Container{
				Id:             "containerd://abc",
				Name:           "api",
				Image:          &api.Image{Name: "shop/api:1.0"},
				StartTime:      timestamppb.New(testTime.Add(-time.Minute)),
				MaybeExecProbe: false,
			},
		},
	}
}

func testParent() *api.Process {
	return &api.Process{
		Binary:    "/usr/local/bin/python3.12",
		Arguments: "-m uvicorn app.main:app",
		Pid:       wrapperspb.UInt32(1),
	}
}

func newTestCollector() *TetragonCollector {
	cidrs, _ := ParseCIDRList("10.42.0.0/16,10.43.0.0/16")
	return NewTetragonCollectorWithOptions("", TetragonOptions{
		Classifier:         DestinationClassifier{ClusterCIDRs: cidrs},
		ExcludedNamespaces: []string{"kube-system"},
	})
}

func TestConvertExec(t *testing.T) {
	collector := newTestCollector()

	event, err := collector.convertToEvent(&api.GetEventsResponse{
		NodeName: "node-a",
		Time:     timestamppb.New(testTime),
		Event: &api.GetEventsResponse_ProcessExec{ProcessExec: &api.ProcessExec{
			Process: testProcess("/bin/sh", "-c id", true),
			Parent:  testParent(),
		}},
	})
	if err != nil {
		t.Fatalf("convert exec: %v", err)
	}

	if event.EventType != EventProcessExec ||
		event.Binary != "/bin/sh" ||
		event.Arguments != "-c id" ||
		event.ParentBinary != "/usr/local/bin/python3.12" ||
		!event.InInitTree ||
		event.ContainerImage != "shop/api:1.0" ||
		event.NodeName != "node-a" ||
		!event.Timestamp.Equal(testTime) ||
		!event.MetadataComplete {
		t.Fatalf("unexpected exec event: %+v", event)
	}
}

func TestConvertExitAndExecProbe(t *testing.T) {
	collector := newTestCollector()
	process := testProcess("/bin/pg_isready", "", false)
	process.Pod.Container.MaybeExecProbe = true

	event, err := collector.convertToEvent(&api.GetEventsResponse{
		Event: &api.GetEventsResponse_ProcessExit{ProcessExit: &api.ProcessExit{
			Process: process,
			Status:  1,
		}},
	})
	if err != nil {
		t.Fatalf("convert exit: %v", err)
	}

	if event.EventType != EventProcessExit || event.ExitStatus != 1 ||
		!event.MaybeExecProbe || event.InInitTree {
		t.Fatalf("unexpected exit event: %+v", event)
	}
}

func TestConvertTCPConnect(t *testing.T) {
	collector := newTestCollector()

	cases := map[string]string{
		"10.43.0.10":      DestCluster,
		"169.254.169.254": DestMetadata,
		"93.184.216.34":   DestWorld,
		"127.0.0.1":       DestLoopback,
		"192.168.1.5":     DestPrivate,
	}

	for daddr, class := range cases {
		event, err := collector.convertToEvent(&api.GetEventsResponse{
			Event: &api.GetEventsResponse_ProcessKprobe{ProcessKprobe: &api.ProcessKprobe{
				Process:      testProcess("/usr/local/bin/python3.12", "", true),
				FunctionName: "tcp_connect",
				Args: []*api.KprobeArgument{{Arg: &api.KprobeArgument_SockArg{
					SockArg: &api.KprobeSock{
						Protocol: "TCP", Saddr: "10.42.0.7", Sport: 40000,
						Daddr: daddr, Dport: 5432,
					},
				}}},
			}},
		})
		if err != nil {
			t.Fatalf("convert connect to %s: %v", daddr, err)
		}
		if event.EventType != EventNetConnect || event.DstIP != daddr ||
			event.DstPort != 5432 || event.Protocol != "tcp" ||
			event.DestClass != class {
			t.Fatalf("connect to %s: unexpected event %+v", daddr, event)
		}
	}
}

func TestConvertAccept(t *testing.T) {
	collector := newTestCollector()

	event, err := collector.convertToEvent(&api.GetEventsResponse{
		Event: &api.GetEventsResponse_ProcessKprobe{ProcessKprobe: &api.ProcessKprobe{
			Process:      testProcess("/usr/lib/postgresql/16/bin/postgres", "", true),
			FunctionName: "inet_csk_accept",
			Return: &api.KprobeArgument{Arg: &api.KprobeArgument_SockArg{
				SockArg: &api.KprobeSock{
					Protocol: "TCP", Saddr: "10.42.0.9", Sport: 5432,
					Daddr: "10.42.0.7", Dport: 40000,
				},
			}},
		}},
	})
	if err != nil {
		t.Fatalf("convert accept: %v", err)
	}

	// For an accept, the peer (remote client) is reported as the source and
	// classified, while the local listening address is the destination.
	if event.EventType != EventNetAccept || event.SrcIP != "10.42.0.7" ||
		event.DstPort != 5432 || event.DestClass != DestCluster {
		t.Fatalf("unexpected accept event: %+v", event)
	}
}

func TestConvertFilePermission(t *testing.T) {
	collector := newTestCollector()

	cases := []struct {
		mask int32
		want string
	}{
		{mayRead, "read"},
		{mayWrite, "write"},
		{mayRead | mayWrite, "read_write"},
	}

	for _, tc := range cases {
		event, err := collector.convertToEvent(&api.GetEventsResponse{
			Event: &api.GetEventsResponse_ProcessKprobe{ProcessKprobe: &api.ProcessKprobe{
				Process:      testProcess("/bin/cat", "/app/.env", false),
				FunctionName: "security_file_permission",
				Args: []*api.KprobeArgument{
					{Arg: &api.KprobeArgument_FileArg{FileArg: &api.KprobeFile{Path: "/app/.env"}}},
					{Arg: &api.KprobeArgument_IntArg{IntArg: tc.mask}},
				},
			}},
		})
		if err != nil {
			t.Fatalf("convert file access: %v", err)
		}
		if event.EventType != EventFileAccess || event.FilePath != "/app/.env" ||
			event.FileAccess != tc.want {
			t.Fatalf("mask %d: unexpected event %+v", tc.mask, event)
		}
	}
}

func TestConvertPrivilegeAndOtherSyscalls(t *testing.T) {
	collector := newTestCollector()

	convert := func(function string) Event {
		event, err := collector.convertToEvent(&api.GetEventsResponse{
			Event: &api.GetEventsResponse_ProcessKprobe{ProcessKprobe: &api.ProcessKprobe{
				Process:      testProcess("/bin/x", "", true),
				FunctionName: function,
				Args: []*api.KprobeArgument{
					{Arg: &api.KprobeArgument_IntArg{IntArg: 0}},
				},
			}},
		})
		if err != nil {
			t.Fatalf("convert %s: %v", function, err)
		}
		return event
	}

	if event := convert("__x64_sys_setuid"); event.EventType != EventPrivChange ||
		event.Function != "sys_setuid" {
		t.Fatalf("unexpected setuid event: %+v", event)
	}

	if event := convert("__arm64_sys_unshare"); event.EventType != EventSyscall ||
		event.Function != "sys_unshare" {
		t.Fatalf("unexpected unshare event: %+v", event)
	}
}

func TestScopeFiltering(t *testing.T) {
	collector := newTestCollector()

	excluded := testProcess("/bin/sh", "", true)
	excluded.Pod.Namespace = "kube-system"

	if _, err := collector.convertToEvent(&api.GetEventsResponse{
		Event: &api.GetEventsResponse_ProcessExec{ProcessExec: &api.ProcessExec{Process: excluded}},
	}); err == nil {
		t.Fatal("expected excluded namespace to be dropped")
	}

	host := testProcess("/usr/sbin/sshd", "", true)
	host.Pod = nil

	if _, err := collector.convertToEvent(&api.GetEventsResponse{
		Event: &api.GetEventsResponse_ProcessExec{ProcessExec: &api.ProcessExec{Process: host}},
	}); err == nil {
		t.Fatal("expected host process to be dropped by default")
	}
}

func TestJSONLExporterRotation(t *testing.T) {
	dir := t.TempDir()

	exporter, err := NewJSONLExporter(dir, "node-a", 300)
	if err != nil {
		t.Fatalf("new exporter: %v", err)
	}

	for i := 0; i < 5; i++ {
		if err := exporter.Write(Event{EventType: EventProcessExec, Binary: "/bin/sh", PID: uint32(i)}); err != nil {
			t.Fatalf("write: %v", err)
		}
	}
	if err := exporter.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	files, _ := filepath.Glob(filepath.Join(dir, "events-node-a-*.jsonl"))
	if len(files) < 2 {
		t.Fatalf("expected rotation into several files, got %d", len(files))
	}

	lines := 0
	for _, path := range files {
		file, err := os.Open(path)
		if err != nil {
			t.Fatalf("open: %v", err)
		}
		scanner := bufio.NewScanner(file)
		for scanner.Scan() {
			var event map[string]any
			if err := json.Unmarshal(scanner.Bytes(), &event); err != nil {
				t.Fatalf("invalid JSON line: %v", err)
			}
			if event["event_type"] != EventProcessExec {
				t.Fatalf("unexpected line: %v", event)
			}
			lines++
		}
		file.Close()
	}

	if lines != 5 {
		t.Fatalf("expected 5 exported events, got %d", lines)
	}
}
