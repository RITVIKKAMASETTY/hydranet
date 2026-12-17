package detection

import (
	"context"
	"encoding/json"
	"errors"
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
	LogAll   bool // log every decision, not only alerts
	Isolator isolator.Isolator
	Client   client.Client

	// IsolateAttempts is how many times one isolation is tried before giving
	// up; IsolateBackoff is the wait between tries.
	IsolateAttempts int
	IsolateBackoff  time.Duration

	queue chan Decision
	mu    sync.Mutex
	done  map[string]bool // Pod (by podKey) already isolated or in progress
}

// NewResponder creates a responder; Start must be called in enforce mode.
func NewResponder(mode Mode, logAll bool, iso isolator.Isolator, c client.Client) *Responder {
	return &Responder{Mode: mode, LogAll: logAll, Isolator: iso, Client: c,
		IsolateAttempts: 3, IsolateBackoff: 2 * time.Second,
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
	key := podKey(d.Namespace, d.Pod, d.PodUID)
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
	key := podKey(d.Namespace, d.Pod, d.PodUID)
	var err error
	for attempt := 1; attempt <= r.IsolateAttempts; attempt++ {
		if err = r.tryIsolate(ctx, d); err == nil {
			log.Printf("detection: isolated %s (class %s; %s)", key, d.Class, d.Explanation)
			return
		}
		if errors.Is(err, errPodReplaced) {
			log.Printf("detection: not isolating %s/%s: %v", d.Namespace, d.Pod, err)
			return
		}
		log.Printf("detection: isolating %s failed (attempt %d/%d): %v", key, attempt, r.IsolateAttempts, err)
		if attempt < r.IsolateAttempts {
			select {
			case <-ctx.Done():
				r.forget(key) // shutting down; let a later run retry
				return
			case <-time.After(r.IsolateBackoff):
			}
		}
	}
	// Every attempt failed: log it loudly and forget the Pod so a later isolate
	// decision can try again, rather than leaving it silently uncontained.
	log.Printf("detection: GAVE UP isolating %s after %d attempts: %v", key, r.IsolateAttempts, err)
	r.forget(key)
}

// errPodReplaced means the Pod the decision is about is gone and another Pod
// now has its name; isolating that one would hit the wrong Pod.
var errPodReplaced = errors.New("the Pod was replaced by another one of the same name")

// tryIsolate performs one isolation attempt against the API server.
func (r *Responder) tryIsolate(ctx context.Context, d Decision) error {
	callCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	pod := &corev1.Pod{}
	if err := r.Client.Get(callCtx, types.NamespacedName{Namespace: d.Namespace, Name: d.Pod}, pod); err != nil {
		return fmt.Errorf("get Pod: %w", err)
	}
	if d.PodUID != "" && pod.UID != "" && string(pod.UID) != d.PodUID {
		return errPodReplaced
	}
	if err := r.Isolator.Isolate(callCtx, pod); err != nil {
		return fmt.Errorf("isolate: %w", err)
	}
	return nil
}
