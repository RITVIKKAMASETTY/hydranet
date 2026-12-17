package detection

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"strings"
	"sync"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/sathwikshetty33/hydranet/core/isolator"
)

// Mode says what the agent does with decisions.
type Mode string

const (
	// ModeObserve logs decisions and never isolates.
	ModeObserve Mode = "observe"
	// ModeEnforce also isolates Pods on isolate decisions.
	ModeEnforce Mode = "enforce"
)

// ParseMode accepts "observe" (also the default for "") and "enforce".
func ParseMode(s string) (Mode, error) {
	switch Mode(strings.ToLower(strings.TrimSpace(s))) {
	case "", ModeObserve:
		return ModeObserve, nil
	case ModeEnforce:
		return ModeEnforce, nil
	}
	return "", fmt.Errorf("unknown detection mode %q (want observe or enforce)", s)
}

// Responder logs decisions and, in enforce mode, isolates Pods. Isolation
// runs on its own goroutine so the event loop never waits on the API server.
type Responder struct {
	Mode     Mode
	LogAll   bool // log every window, not only alerts
	Isolator isolator.Isolator
	Client   client.Client

	queue chan Decision
	mu    sync.Mutex
	done  map[string]bool // namespace/pod already isolated or in progress
}

// NewResponder creates a responder; Start must be called in enforce mode.
func NewResponder(mode Mode, logAll bool, iso isolator.Isolator, c client.Client) *Responder {
	return &Responder{Mode: mode, LogAll: logAll, Isolator: iso, Client: c,
		queue: make(chan Decision, 256), done: map[string]bool{}}
}

// Start runs the isolation worker until ctx ends.
func (r *Responder) Start(ctx context.Context) {
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case d := <-r.queue:
				r.isolate(ctx, d)
			}
		}
	}()
}

// Handle logs a decision and queues isolation when enforcing.
func (r *Responder) Handle(d Decision) {
	if d.Alert || d.Isolate || r.LogAll {
		line, err := json.Marshal(d)
		if err == nil {
			log.Printf("detection: %s", line)
		}
	}
	if !d.Isolate || r.Mode != ModeEnforce {
		return
	}
	key := d.Namespace + "/" + d.Pod
	r.mu.Lock()
	if r.done[key] {
		r.mu.Unlock()
		return
	}
	r.done[key] = true
	r.mu.Unlock()
	select {
	case r.queue <- d:
	default:
		log.Printf("detection: isolation queue full, dropping isolation of %s", key)
		r.forget(key)
	}
}

func (r *Responder) forget(key string) {
	r.mu.Lock()
	delete(r.done, key)
	r.mu.Unlock()
}

func (r *Responder) isolate(ctx context.Context, d Decision) {
	key := d.Namespace + "/" + d.Pod
	callCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	pod := &corev1.Pod{}
	if err := r.Client.Get(callCtx, types.NamespacedName{Namespace: d.Namespace, Name: d.Pod}, pod); err != nil {
		log.Printf("detection: cannot isolate %s: get Pod: %v", key, err)
		r.forget(key) // allow a retry on the next isolate decision
		return
	}
	if err := r.Isolator.Isolate(callCtx, pod); err != nil {
		log.Printf("detection: isolating %s failed: %v", key, err)
		r.forget(key)
		return
	}
	log.Printf("detection: isolated %s (class %s; %s)", key, d.Class, d.Explanation)
}
