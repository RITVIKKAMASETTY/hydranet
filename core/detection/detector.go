package detection

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/sathwikshetty33/hydranet/core/telemetry"
)

// The rules, envelope and decision policy mirror detection/model/rules.py,
// envelope.py and model.py (decide).

const (
	Benign  = "benign"
	Anomaly = "anomaly"
)

// classPriority orders attack classes most severe first (features.py CLASS_PRIORITY).
var classPriority = []string{
	"privesc_escape", "reverse_shell_c2", "exfiltration", "resource_hijack", "persistence",
	"lateral_movement", "rce_shell", "secret_access", "ssrf", "file_read_traversal", "discovery",
}

// Severity added by a rule hit (rules.py). A weak rule describes behaviour with
// common legitimate uses: together with one very unusual event it does not
// reach the isolation threshold.
const (
	weak   = 4
	strong = 8
)

const startupSeconds = 60

// Rule is a deterministic detection rule over one event. A hit alerts, names
// the attack class and raises the Pod's severity; no rule isolates a Pod on its
// own (see score).
type Rule struct {
	Name   string
	Label  string
	Weight float64
	Match  func(e telemetry.Event, ctx eventContext) bool
}

func isExec(e telemetry.Event) bool { return e.EventType == telemetry.EventProcessExec }

func isShell(binary string) bool { return shells[basename(binary)] }

func runsShell(e telemetry.Event) bool { return shells[program(e)] }

// inRunningApp excludes exec probes and container start-up, when image
// entrypoints run shells.
func inRunningApp(e telemetry.Event, ctx eventContext) bool {
	return e.InInitTree && !e.MaybeExecProbe && ctx.sinceStart >= startupSeconds
}

// Rules is the rule set of rules.py, in the same order.
var Rules = []Rule{
	{"cloud_metadata_access", "ssrf", weak, func(e telemetry.Event, _ eventContext) bool {
		return e.EventType == telemetry.EventNetConnect && e.DestClass == telemetry.DestMetadata
	}},
	{"kernel_module_or_bpf", "privesc_escape", weak, func(e telemetry.Event, _ eventContext) bool {
		return kernelCalls[e.Function]
	}},
	{"namespace_manipulation", "privesc_escape", weak, func(e telemetry.Event, _ eventContext) bool {
		return namespaceCalls[e.Function]
	}},
	{"persistence_write", "persistence", weak, func(e telemetry.Event, _ eventContext) bool {
		return pathCategory(e.FilePath) == "persistence" && (e.FileAccess == "write" || e.FileAccess == "read_write")
	}},
	{"exec_from_temp", "rce_shell", weak, func(e telemetry.Event, _ eventContext) bool {
		return isExec(e) && hasAnyPrefix(e.Binary, tempDirs)
	}},
	{"ptrace", "privesc_escape", strong, func(e telemetry.Event, _ eventContext) bool {
		return e.Function == "sys_ptrace"
	}},
	{"fileless_exec", "rce_shell", strong, func(e telemetry.Event, ctx eventContext) bool {
		// PHP itself does it once at start-up, for the lock of its opcode cache.
		phpStart := ctx.runtime == "php" && runtimeOf(program(e)) == "php" && ctx.sinceStart < startupSeconds
		return e.Function == "sys_memfd_create" && !phpStart
	}},
	{"shell_from_app_runtime", "rce_shell", strong, func(e telemetry.Event, ctx eventContext) bool {
		return isExec(e) && runsShell(e) && !isShell(e.ParentBinary) && inRunningApp(e, ctx) &&
			(ctx.runtime == "python" || ctx.runtime == "nginx" || ctx.runtime == "node" || ctx.runtime == "php")
	}},
	{"secret_read_by_app_shell", "secret_access", strong, func(e telemetry.Event, ctx eventContext) bool {
		return pathCategory(e.FilePath) == "secret" && (runsShell(e) || isShell(e.ParentBinary)) &&
			inRunningApp(e, ctx)
	}},
	{"setuid_exec_in_app", "privesc_escape", strong, func(e telemetry.Event, _ eventContext) bool {
		return isExec(e) && e.SetuidBinary && !e.MaybeExecProbe
	}},
}

// Policy is policy.json from detection/model/train.py.
type Policy struct {
	FeatureColumns []string `json:"feature_columns"`
	SurpriseFloor  float64  `json:"surprise_floor"`   // events above it raise the severity
	EventCap       float64  `json:"event_cap"`        // the most one event's surprise can add
	Decay          float64  `json:"decay"`            // the most a normal event takes away
	DecayPerSecond float64  `json:"decay_per_second"` // the most all normal events of a second take away
	TauEvent       float64  `json:"tau_event"`        // surprise of one event that alerts
	TauAlert       float64  `json:"tau_alert"`        // severity that alerts
	TauIsolate     float64  `json:"tau_isolate"`      // severity that isolates, with a rule hit
	TauAnomaly     float64  `json:"tau_anomaly"`      // envelope score that alerts
	StrideS        int      `json:"stride_s"`
	WindowS        int      `json:"window_s"`
}

// Envelope is envelope.json: per-workload maxima of behavioural features
// over benign training windows ("*" is pooled over all workloads).
type Envelope struct {
	Features []string                      `json:"features"`
	Limits   map[string]map[string]float64 `json:"limits"`
	index    []int
}

func (e *Envelope) prepare() error {
	e.index = make([]int, len(e.Features))
	for i, name := range e.Features {
		j, ok := featureIndex[name]
		if !ok {
			return fmt.Errorf("envelope feature %q is not a model feature", name)
		}
		e.index[i] = j
	}
	if _, ok := e.Limits["*"]; !ok {
		return fmt.Errorf("envelope has no pooled (\"*\") limits")
	}
	return nil
}

func (e *Envelope) limits(workload string) map[string]float64 {
	if l, ok := e.Limits[workload]; ok && workload != "*" {
		return l
	}
	return e.Limits["*"]
}

// Score is the summed scaled excess over the benign envelope; the returned
// strings describe the largest excesses.
func (e *Envelope) Score(workload string, f []float64, top int) (float64, []string) {
	limits := e.limits(workload)
	type excess struct {
		name         string
		value, limit float64
		score        float64
	}
	var over []excess
	total := 0.0
	for i, name := range e.Features {
		limit := limits[name]
		if v := f[e.index[i]]; v > limit {
			s := (v - limit) / (1 + limit)
			total += s
			over = append(over, excess{name, v, limit, s})
		}
	}
	sort.SliceStable(over, func(a, b int) bool { return over[a].score > over[b].score })
	var text []string
	for i := 0; i < len(over) && i < top; i++ {
		text = append(text, fmt.Sprintf("%s=%g > benign max %g", over[i].name, over[i].value, over[i].limit))
	}
	return total, text
}

// Decision is the detector's verdict on one event or, from the envelope, on one
// window.
type Decision struct {
	Namespace string `json:"namespace"`
	Pod       string `json:"pod"`
	PodUID    string `json:"pod_uid,omitempty"`
	Workload  string `json:"workload"`
	// Time is the event's time. For an envelope decision it is the window's end.
	Time         time.Time `json:"time"`
	Surprise     float64   `json:"surprise"`
	Severity     float64   `json:"severity"`
	AnomalyScore float64   `json:"anomaly_score,omitempty"`
	Class        string    `json:"class"`
	RuleHits     []string  `json:"rule_hits,omitempty"` // rules this event hit
	Alert        bool      `json:"alert"`
	Isolate      bool      `json:"isolate"`
	Explanation  string    `json:"explanation,omitempty"`
}

// Detector consumes telemetry events and emits decisions. It lets the agent
// depend on the detection behaviour rather than a concrete implementation, so
// the engine can be stubbed in tests or swapped (e.g. another model)
// without touching the wiring. *Engine is the built-in implementation.
type Detector interface {
	// Observe ingests one event and returns the decision on it, plus decisions
	// on windows that closed as a result.
	Observe(e telemetry.Event) []Decision
	// Tick closes windows by wall-clock time when events stop arriving.
	Tick(now time.Time) []Decision
}

var _ Detector = (*Engine)(nil)

// Engine turns telemetry events into decisions. Rules and the sequence model
// score each event as it arrives; the envelope counts events per window.
type Engine struct {
	Model    *Model
	Policy   Policy
	Envelope *Envelope
	Windower *Windower
	Lateness time.Duration

	maxEvent time.Time
	// severity holds each Pod's severity and model state, by podKey.
	severity map[string]*podSeverity
}

// Load reads model.json (or model.json.gz), policy.json, envelope.json and
// baseline.json from dir and checks they fit this build's features.
func Load(dir string, lateness time.Duration) (*Engine, error) {
	var policy Policy
	if err := readJSON(filepath.Join(dir, "policy.json"), &policy); err != nil {
		return nil, err
	}
	modelPath := filepath.Join(dir, "model.json")
	if _, err := os.Stat(modelPath); err != nil {
		modelPath += ".gz"
	}
	model, err := LoadModel(modelPath)
	if err != nil {
		return nil, err
	}
	envelope := &Envelope{}
	if err := readJSON(filepath.Join(dir, "envelope.json"), envelope); err != nil {
		return nil, err
	}
	baseline := &Baseline{}
	if err := readJSON(filepath.Join(dir, "baseline.json"), baseline); err != nil {
		if !os.IsNotExist(err) {
			return nil, err
		}
		baseline = nil // no baseline: every item counts as known, so novelty features stay 0
	}
	return New(model, policy, envelope, baseline, lateness)
}

func readJSON(path string, v any) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(data, v); err != nil {
		return fmt.Errorf("parse %s: %w", path, err)
	}
	return nil
}

// New validates the artifacts and builds a detector.
func New(model *Model, policy Policy, envelope *Envelope, baseline *Baseline, lateness time.Duration) (*Engine, error) {
	if !slices.Equal(policy.FeatureColumns, FeatureColumns) {
		return nil, fmt.Errorf("policy features differ from this build's features: retrain or update core/detection")
	}
	if model == nil {
		return nil, fmt.Errorf("no sequence model")
	}
	if min(policy.SurpriseFloor, policy.EventCap, policy.Decay, policy.DecayPerSecond, policy.TauEvent,
		policy.TauAlert, policy.TauIsolate, policy.TauAnomaly) <= 0 {
		return nil, fmt.Errorf("policy lacks a severity setting: retrain with this version of detection/model")
	}
	if policy.StrideS <= 0 || policy.WindowS <= 0 || policy.WindowS%policy.StrideS != 0 {
		return nil, fmt.Errorf("invalid window %ds / stride %ds", policy.WindowS, policy.StrideS)
	}
	if err := envelope.prepare(); err != nil {
		return nil, err
	}
	if baseline != nil {
		baseline.index()
	}
	return &Engine{
		Model: model, Policy: policy, Envelope: envelope, Lateness: lateness,
		Windower: NewWindower(time.Duration(policy.WindowS)*time.Second, time.Duration(policy.StrideS)*time.Second,
			baseline),
		severity: map[string]*podSeverity{},
	}, nil
}

// Observe scores an event at once. It also returns envelope decisions for
// windows that end more than Lateness before the newest event seen.
func (d *Engine) Observe(e telemetry.Event) []Decision {
	ctx := d.Windower.Add(e)
	if e.Timestamp.After(d.maxEvent) {
		d.maxEvent = e.Timestamp
	}
	var out []Decision
	if e.PodName != "" {
		out = append(out, d.score(e, ctx))
	}
	return append(out, d.close(d.maxEvent.Add(-d.Lateness))...)
}

// Tick closes windows by wall-clock time when events stop arriving, and
// forgets Pods without events for more than ten minutes.
func (d *Engine) Tick(now time.Time) []Decision {
	d.Windower.Forget(now.Add(-10 * time.Minute))
	for key, pod := range d.severity {
		if pod.lastSeen.Before(now.Add(-10 * time.Minute)) {
			delete(d.severity, key)
		}
	}
	return d.close(now.Add(-d.Lateness - d.Windower.window))
}

func (d *Engine) close(watermark time.Time) []Decision {
	windows := d.Windower.Close(watermark)
	out := make([]Decision, 0, len(windows))
	for _, w := range windows {
		out = append(out, d.compareWithEnvelope(w))
	}
	return out
}

// compareWithEnvelope alerts on counts beyond the workload's benign maximum.
// It never isolates.
func (d *Engine) compareWithEnvelope(w Window) Decision {
	score, text := d.Envelope.Score(w.Workload, w.Features, 3)
	dec := Decision{Namespace: w.Namespace, Pod: w.Pod, PodUID: w.UID, Workload: w.Workload, Time: w.End,
		AnomalyScore: score, Class: Benign}
	if score >= d.Policy.TauAnomaly {
		dec.Alert, dec.Class = true, Anomaly
		dec.Explanation = fmt.Sprintf("anomaly: %s; score=%.2f", strings.Join(text, ", "), score)
	}
	return dec
}

func rank(label string) int {
	if i := slices.Index(classPriority, label); i >= 0 {
		return i
	}
	return len(classPriority)
}
