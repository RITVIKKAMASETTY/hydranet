package telemetry

import (
	"context"
	"time"
)

// Event types emitted by collectors.
const (
	EventProcessExec = "process_exec"
	EventProcessExit = "process_exit"
	EventFileAccess  = "file_access"
	EventNetConnect  = "net_connect"
	EventNetAccept   = "net_accept"
	EventPrivChange  = "priv_change"
	EventSyscall     = "syscall"
)

// Destination classes for network events. The collector only knows
// addresses, so it assigns a coarse class; the detection pipeline can
// refine "cluster" using Kubernetes Service and Pod information.
const (
	DestLoopback  = "loopback"
	DestMetadata  = "metadata"
	DestCluster   = "cluster"
	DestPrivate   = "private"
	DestWorld     = "world"
	DestLinkLocal = "link_local"
	DestUnknown   = "unknown"
)

// This is a high level event object, we would want to make the event not locked to
// a particular telemetry collector or a detection engine. So this type acts as a bridge between
// both the modules so we try to include all the necessary fields.
type Event struct {
	Timestamp time.Time `json:"ts"`
	Source    string    `json:"source"`
	EventType string    `json:"event_type"`
	NodeName  string    `json:"node"`

	// Process.
	ProcessExecID string    `json:"exec_id,omitempty"`
	ParentExecID  string    `json:"parent_exec_id,omitempty"`
	PID           uint32    `json:"pid,omitempty"`
	ParentPID     uint32    `json:"ppid,omitempty"`
	TID           uint32    `json:"tid,omitempty"`
	UID           uint32    `json:"uid"`
	EUID          uint32    `json:"euid"`
	ProcessStart  time.Time `json:"process_start"`
	Binary        string    `json:"binary,omitempty"`
	Arguments     string    `json:"args,omitempty"`
	Cwd           string    `json:"cwd,omitempty"`
	ParentBinary  string    `json:"parent_binary,omitempty"`
	ParentArgs    string    `json:"parent_args,omitempty"`
	// InInitTree is true when the process descends from the container's
	// entrypoint, false for processes started by `kubectl exec` or probes.
	InInitTree bool `json:"in_init_tree"`
	// MaybeExecProbe marks processes Tetragon believes were started by a
	// kubelet exec probe.
	MaybeExecProbe bool `json:"maybe_exec_probe"`
	SetuidBinary   bool `json:"setuid_binary"`

	// Workload.
	ContainerID    string    `json:"container_id,omitempty"`
	ContainerName  string    `json:"container,omitempty"`
	ContainerImage string    `json:"image,omitempty"`
	ContainerStart time.Time `json:"container_start"`
	Privileged     bool      `json:"privileged"`
	PodName        string    `json:"pod,omitempty"`
	PodNamespace   string    `json:"namespace,omitempty"`
	PodUID         string    `json:"pod_uid,omitempty"`
	WorkloadName   string    `json:"workload,omitempty"`
	WorkloadKind   string    `json:"workload_kind,omitempty"`

	// Exit.
	ExitStatus uint32 `json:"exit_status,omitempty"`
	Signal     string `json:"signal,omitempty"`

	// Kernel hook (kprobe / tracepoint).
	Function   string `json:"function,omitempty"`
	PolicyName string `json:"policy,omitempty"`
	SyscallID  uint32 `json:"syscall_id,omitempty"`
	Phase      string `json:"phase,omitempty"`
	Arch       string `json:"arch,omitempty"`

	// File access.
	FilePath   string `json:"file_path,omitempty"`
	FileAccess string `json:"file_access,omitempty"` // read, write, read_write

	// Network.
	Protocol  string `json:"protocol,omitempty"`
	SrcIP     string `json:"src_ip,omitempty"`
	SrcPort   uint32 `json:"src_port,omitempty"`
	DstIP     string `json:"dst_ip,omitempty"`
	DstPort   uint32 `json:"dst_port,omitempty"`
	DestClass string `json:"dest_class,omitempty"`

	// Hook-specific values that have no dedicated field.
	Metadata map[string]any `json:"metadata,omitempty"`

	MetadataComplete bool `json:"metadata_complete"`
}

type TelemetryCollector interface {
	Start(ctx context.Context) error
	Events() <-chan Event
}
