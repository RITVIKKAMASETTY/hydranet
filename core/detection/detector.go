package detection

import (
	"encoding/json"
	"fmt"
	"math"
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

// Rule is a deterministic detection rule over window features.
type Rule struct {
	Name    string
	Label   string
	Isolate bool
	// Immediate marks a rule that depends only on a single event's own flags
	// (a pure count>0 over a per-event boolean). For such a rule, "it fired in
	// the window" is equivalent to "some event set its flag", so it can be
	// evaluated the instant that event arrives instead of waiting for the
	// window to close (design doc Sec 6, 11: high-confidence event rules run
	// immediately). Rules that read window aggregates (e.g. noProbe) are not
	// immediate and stay at window close.
	Immediate bool
	Match     func(f []float64) bool
}

func gt0(name string) func([]float64) bool {
	i := fi(name)
	return func(f []float64) bool { return f[i] > 0 }
}

func noProbe(f []float64) bool      { return f[fi("n_exec_probe")] == 0 }
func afterStartup(f []float64) bool { return f[fi("in_startup")] == 0 }

// Rules is the rule set of rules.py, in the same order.
var Rules = []Rule{
	{"cloud_metadata_access", "ssrf", true, true, gt0("n_dst_metadata")},
	{"kernel_module_or_bpf", "privesc_escape", true, true, gt0("n_kernel_ops")},
	{"namespace_manipulation", "privesc_escape", true, true, gt0("n_ns_ops")},
	{"persistence_write", "persistence", true, true, gt0("n_persistence_write")},
	{"exec_from_temp", "rce_shell", true, true, gt0("n_exec_from_temp")},
	{"ptrace", "privesc_escape", false, true, gt0("n_ptrace")},
	{"fileless_exec", "rce_shell", false, true, gt0("n_memfd")},
	{"shell_from_app_runtime", "rce_shell", false, false, func(f []float64) bool {
		return f[fi("n_shell_from_app")] > 0 && noProbe(f) && afterStartup(f) &&
			f[fi("rt_python")]+f[fi("rt_nginx")]+f[fi("rt_node")] > 0
	}},
	{"secret_read_by_app_shell", "secret_access", false, false, func(f []float64) bool {
		return f[fi("n_secret_access_by_shell")] > 0 && noProbe(f) && afterStartup(f)
	}},
	{"setuid_exec_in_app", "privesc_escape", false, false, func(f []float64) bool {
		return f[fi("n_setuid_exec")] > 0 && noProbe(f)
	}},
}

// Policy is policy.json from detection/model/train.py.
type Policy struct {
	Classes        []string `json:"classes"`
	FeatureColumns []string `json:"feature_columns"`
	TauAlert       float64  `json:"tau_alert"`
	TauIsolate     float64  `json:"tau_isolate"`
	TauAnomaly     float64  `json:"tau_anomaly"`
	StrideS        int      `json:"stride_s"`
	WindowS        int      `json:"window_s"`
	Consecutive    int      `json:"consecutive"`
}

func (p Policy) benignOnly() bool {
	return len(p.Classes) == 1 && p.Classes[0] == Benign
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

// Decision is the detector's verdict on one window.
type Decision struct {
	Namespace    string    `json:"namespace"`
	Pod          string    `json:"pod"`
	Workload     string    `json:"workload"`
	WindowStart  time.Time `json:"window_start"`
	WindowEnd    time.Time `json:"window_end"`
	PAttack      float64   `json:"p_attack"`
	AnomalyScore float64   `json:"anomaly_score"`
	Class        string    `json:"class"`
	RuleHits     []string  `json:"rule_hits,omitempty"`
	Alert        bool      `json:"alert"`
	Isolate      bool      `json:"isolate"`
	Explanation  string    `json:"explanation,omitempty"`
	// Immediate is set when a high-confidence single-event rule fired on the
	// event itself, without waiting for its window to close. WindowStart and
	// WindowEnd then both hold that event's timestamp. The event's window still
	// produces its own full decision at close.
	Immediate bool `json:"immediate,omitempty"`
}

type lastScore struct {
	start   time.Time
	pAttack float64
}

// Detector turns telemetry events into per-window decisions.
type Detector struct {
	Model    *Model
	Policy   Policy
	Envelope *Envelope
	Windower *Windower
	Lateness time.Duration

	benignIndex int
	maxEvent    time.Time
	previous    map[string]lastScore
	// fired records the last time each (pod, immediate-rule) fired, so an
	// immediate rule emits at most once per window span per pod instead of on
	// every matching event.
	fired map[string]time.Time
}

// Load reads model.txt (or model.txt.gz), policy.json, envelope.json and
// baseline.json from dir and checks they fit this build's features. A
// benign-only policy (classes ["benign"], from train.py --benign-only) needs
// no model: rules and the envelope decide alone.
func Load(dir string, lateness time.Duration) (*Detector, error) {
	var policy Policy
	if err := readJSON(filepath.Join(dir, "policy.json"), &policy); err != nil {
		return nil, err
	}
	var model *Model
	if !policy.benignOnly() {
		modelPath := filepath.Join(dir, "model.txt")
		if _, err := os.Stat(modelPath); err != nil {
			modelPath += ".gz"
		}
		var err error
		if model, err = LoadModel(modelPath); err != nil {
			return nil, err
		}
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
func New(model *Model, policy Policy, envelope *Envelope, baseline *Baseline, lateness time.Duration) (*Detector, error) {
	if !slices.Equal(policy.FeatureColumns, FeatureColumns) {
		return nil, fmt.Errorf("policy features differ from this build's features: retrain or update core/detection")
	}
	switch {
	case model == nil && !policy.benignOnly():
		return nil, fmt.Errorf("policy lists attack classes but there is no model")
	case model != nil && !slices.Equal(model.FeatureNames, FeatureColumns):
		return nil, fmt.Errorf("model features differ from this build's features")
	case model != nil && len(policy.Classes) != model.NumClass:
		return nil, fmt.Errorf("policy lists %d classes, model has %d", len(policy.Classes), model.NumClass)
	}
	benign := slices.Index(policy.Classes, Benign)
	if benign < 0 {
		return nil, fmt.Errorf("policy classes lack %q", Benign)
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
	return &Detector{
		Model: model, Policy: policy, Envelope: envelope, Lateness: lateness, benignIndex: benign,
		Windower: NewWindower(time.Duration(policy.WindowS)*time.Second, time.Duration(policy.StrideS)*time.Second,
			baseline),
		previous: map[string]lastScore{},
		fired:    map[string]time.Time{},
	}, nil
}

// Observe adds an event and returns decisions for windows it closes: those
// ending more than Lateness before the newest event seen.
func (d *Detector) Observe(e telemetry.Event) []Decision {
	d.Windower.Add(e)
	if e.Timestamp.After(d.maxEvent) {
		d.maxEvent = e.Timestamp
	}
	out := d.immediate(e)
	return append(out, d.close(d.maxEvent.Add(-d.Lateness))...)
}

// immediate evaluates the single-event (Immediate) rules on the event that has
// just arrived and returns a decision for each one that fires, without waiting
// for the window to close. It cuts containment latency for clear-cut, high-
// confidence activity (e.g. a write to a persistence path, an exec from /tmp, a
// connect to the cloud metadata IP) from up to a stride-plus-lateness wait down
// to the moment the event is seen. Each (pod, rule) fires at most once per
// window span; the event's window still yields its own full decision at close.
func (d *Detector) immediate(e telemetry.Event) []Decision {
	if e.PodName == "" {
		return nil
	}
	var flags []float64
	var out []Decision
	for _, r := range Rules {
		if !r.Immediate {
			continue
		}
		if flags == nil {
			flags = d.Windower.EventFlags(e)
		}
		if !r.Match(flags) {
			continue
		}
		key := e.PodNamespace + "/" + e.PodName + "|" + r.Name
		if last, ok := d.fired[key]; ok && e.Timestamp.Sub(last) < d.Windower.window {
			continue
		}
		d.fired[key] = e.Timestamp
		out = append(out, Decision{
			Namespace: e.PodNamespace, Pod: e.PodName, Workload: e.WorkloadName,
			WindowStart: e.Timestamp, WindowEnd: e.Timestamp,
			Class: r.Label, RuleHits: []string{r.Name}, Alert: true, Isolate: r.Isolate,
			Immediate: true, Explanation: "immediate rule: " + r.Name,
		})
	}
	return out
}

// Tick closes windows by wall-clock time when events stop arriving, and
// forgets state idle for more than ten minutes.
func (d *Detector) Tick(now time.Time) []Decision {
	d.Windower.Forget(now.Add(-10 * time.Minute))
	for key, last := range d.previous {
		if last.start.Before(now.Add(-10 * time.Minute)) {
			delete(d.previous, key)
		}
	}
	for key, t := range d.fired {
		if t.Before(now.Add(-10 * time.Minute)) {
			delete(d.fired, key)
		}
	}
	return d.close(now.Add(-d.Lateness - d.Windower.window))
}

func (d *Detector) close(watermark time.Time) []Decision {
	windows := d.Windower.Close(watermark)
	out := make([]Decision, 0, len(windows))
	for _, w := range windows {
		out = append(out, d.Decide(w))
	}
	return out
}

// Decide scores one window. Windows of one Pod must be passed in time order
// for the consecutive-window confirmation.
func (d *Detector) Decide(w Window) Decision {
	f := w.Features
	proba := []float64{1} // benign-only policy: no classifier
	if d.Model != nil {
		proba = d.Model.Predict(f)
	}
	pAttack := 1 - proba[d.benignIndex]
	modelIdx, best := -1, math.Inf(-1)
	for i, p := range proba {
		if i != d.benignIndex && p > best {
			modelIdx, best = i, p
		}
	}
	modelClass := Benign
	if modelIdx >= 0 {
		modelClass = d.Policy.Classes[modelIdx]
	}

	var hits []string
	ruleIsolate := false
	ruleLabel := ""
	for _, r := range Rules {
		if !r.Match(f) {
			continue
		}
		hits = append(hits, r.Name)
		ruleIsolate = ruleIsolate || r.Isolate
		if ruleLabel == "" || rank(r.Label) < rank(ruleLabel) {
			ruleLabel = r.Label
		}
	}

	key := w.Namespace + "/" + w.Pod
	prev := 0.0
	if last, ok := d.previous[key]; ok && w.Start.Sub(last.start) == d.Windower.stride {
		prev = last.pAttack
	}
	d.previous[key] = lastScore{start: w.Start, pAttack: pAttack}

	anomalyScore, anomalyText := d.Envelope.Score(w.Workload, f, 3)
	modelAlert := pAttack >= d.Policy.TauAlert
	anomaly := anomalyScore >= d.Policy.TauAnomaly
	modelIsolate := math.Min(pAttack, prev) >= d.Policy.TauIsolate

	dec := Decision{
		Namespace: w.Namespace, Pod: w.Pod, Workload: w.Workload, WindowStart: w.Start, WindowEnd: w.End,
		PAttack: pAttack, AnomalyScore: anomalyScore, RuleHits: hits, Class: Benign,
		Alert: len(hits) > 0 || modelAlert || anomaly, Isolate: ruleIsolate || modelIsolate,
	}
	switch {
	case len(hits) > 0:
		dec.Class = ruleLabel
		dec.Explanation = "rules: " + strings.Join(hits, ", ")
	case modelAlert:
		dec.Class = modelClass
		var terms []string
		for _, c := range d.Model.Contributions(f, modelIdx, 3) {
			terms = append(terms, fmt.Sprintf("%s=%g (+%.2f)", c.Feature, c.Value, c.Score))
		}
		dec.Explanation = fmt.Sprintf("model: %s; p_attack=%.3f", strings.Join(terms, ", "), pAttack)
	case anomaly:
		dec.Class = Anomaly
		dec.Explanation = fmt.Sprintf("anomaly: %s; score=%.2f", strings.Join(anomalyText, ", "), anomalyScore)
	}
	if dec.Isolate && dec.Explanation == "" {
		// Two-window confirmation below the alert threshold cannot happen
		// (tau_isolate >= tau_alert), but never isolate without a reason.
		dec.Explanation = fmt.Sprintf("model: p_attack=%.3f in 2 consecutive windows", pAttack)
		dec.Class = modelClass
	}
	return dec
}

func rank(label string) int {
	if i := slices.Index(classPriority, label); i >= 0 {
		return i
	}
	return len(classPriority)
}
