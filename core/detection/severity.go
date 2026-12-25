package detection

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/sathwikshetty33/hydranet/core/telemetry"
)

// evidenceEvents is how many events are kept to explain a decision.
const evidenceEvents = 5

// Surprise is one event token and how unexpected it was.
type Surprise struct {
	Token string
	Value float64
}

// podSeverity is how dangerous one Pod's recent events look together. Every
// event updates it as it arrives: unusual events and rule hits raise it, normal
// events slowly lower it. It does not depend on how long an attack takes.
type podSeverity struct {
	stream    *Stream
	severity  float64
	allowance float64    // how much the severity may still decay now
	hits      []Rule     // rules hit since the severity was last 0
	evidence  []Surprise // latest events that raised it
	lastSeen  time.Time
}

// add updates the severity with one event (model.py track). It returns the
// rules hit for the first time in this rise, and whether the event raised it.
func (s *podSeverity) add(at time.Time, token string, surprise float64, hits []Rule, p *Policy) (fresh []Rule, raised bool) {
	if at.After(s.lastSeen) {
		s.allowance = min(p.DecayPerSecond, s.allowance+at.Sub(s.lastSeen).Seconds()*p.DecayPerSecond)
		s.lastSeen = at
	}
	change := min(max(surprise-p.SurpriseFloor, -min(p.Decay, s.allowance)), p.EventCap)
	s.allowance += min(change, 0)
	s.severity = max(0, s.severity+change)
	if s.severity == 0 {
		s.hits, s.evidence = nil, nil
	}
	for _, r := range hits {
		if !slices.ContainsFunc(s.hits, func(seen Rule) bool { return seen.Name == r.Name }) {
			s.hits = append(s.hits, r)
			fresh = append(fresh, r)
			s.severity += r.Weight
		}
	}
	s.severity = min(s.severity, 2*p.TauIsolate) // so that a Pod can calm down again
	if change > 0 {
		s.evidence = append(s.evidence, Surprise{token, surprise})
		if len(s.evidence) > evidenceEvents {
			s.evidence = s.evidence[1:]
		}
	}
	return fresh, change > 0 || len(fresh) > 0
}

// score updates the Pod's severity with an event and decides on it.
func (d *Engine) score(e telemetry.Event, ctx eventContext) Decision {
	key := podKey(e.PodNamespace, e.PodName, e.PodUID)
	pod := d.severity[key]
	if pod == nil {
		pod = &podSeverity{stream: d.Model.NewStream()}
		d.severity[key] = pod
	}
	var matched []Rule
	for _, r := range Rules {
		if r.Match(e, ctx) {
			matched = append(matched, r)
		}
	}
	token := eventToken(e)
	surprise := pod.stream.Surprise(token)
	fresh, raised := pod.add(e.Timestamp, token, surprise, matched, &d.Policy)

	p := &d.Policy
	dec := Decision{
		Namespace: e.PodNamespace, Pod: e.PodName, PodUID: e.PodUID, Workload: e.WorkloadName, Time: e.Timestamp,
		Surprise: surprise, Severity: pod.severity, RuleHits: ruleNames(fresh), Class: Benign,
		Alert: len(fresh) > 0 || raised && (pod.severity >= p.TauAlert || surprise >= p.TauEvent),
	}
	if !dec.Alert {
		return dec
	}
	// Unusual behaviour alone only alerts: a database's first start or an
	// operator's debug session is unusual too.
	dec.Isolate = len(pod.hits) > 0 && pod.severity >= p.TauIsolate
	dec.Class = Anomaly // the model says "unusual", not which attack
	var reasons []string
	if len(pod.hits) > 0 {
		dec.Class = mostSevere(pod.hits)
		reasons = append(reasons, "rules: "+strings.Join(ruleNames(pod.hits), ", "))
	}
	if len(pod.evidence) > 0 {
		terms := make([]string, len(pod.evidence))
		for i, s := range pod.evidence {
			terms[i] = fmt.Sprintf("%s (%.1f)", s.Token, s.Value)
		}
		reasons = append(reasons, "sequence: "+strings.Join(terms, ", "))
	}
	dec.Explanation = fmt.Sprintf("%s; severity=%.1f", strings.Join(reasons, " | "), pod.severity)
	return dec
}

func ruleNames(rules []Rule) []string {
	var names []string
	for _, r := range rules {
		names = append(names, r.Name)
	}
	return names
}

func mostSevere(rules []Rule) string {
	label := rules[0].Label
	for _, r := range rules[1:] {
		if rank(r.Label) < rank(label) {
			label = r.Label
		}
	}
	return label
}
