package detection

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
)

type fakeIsolator struct {
	mu    sync.Mutex
	calls []string
	fail  bool
}

func (f *fakeIsolator) Start(context.Context) error { return nil }

func (f *fakeIsolator) Isolate(_ context.Context, pod *corev1.Pod) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, pod.Namespace+"/"+pod.Name)
	if f.fail {
		return errors.New("api unavailable")
	}
	return nil
}

func (f *fakeIsolator) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.calls)
}

func newTestResponder(t *testing.T, mode Mode, iso *fakeIsolator) *Responder {
	t.Helper()
	scheme := runtime.NewScheme()
	if err := corev1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	pod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "backend-1", Namespace: "shop", UID: "u1"}}
	c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(pod).Build()
	r := NewResponder(mode, false, iso, c)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	r.Start(ctx)
	return r
}

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatal("condition not met in time")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func isolateDecision(pod string) Decision {
	return Decision{Namespace: "shop", Pod: pod, Alert: true, Isolate: true, Class: "rce_shell",
		Explanation: "rules: exec_from_temp"}
}

func TestObserveNeverIsolates(t *testing.T) {
	iso := &fakeIsolator{}
	r := newTestResponder(t, ModeObserve, iso)
	r.Handle(isolateDecision("backend-1"))
	time.Sleep(50 * time.Millisecond)
	if iso.count() != 0 {
		t.Fatal("observe mode isolated a Pod")
	}
}

func TestEnforceIsolatesOncePerPod(t *testing.T) {
	iso := &fakeIsolator{}
	r := newTestResponder(t, ModeEnforce, iso)
	for i := 0; i < 3; i++ {
		r.Handle(isolateDecision("backend-1"))
	}
	r.Handle(Decision{Namespace: "shop", Pod: "backend-1", Alert: true}) // alert only
	waitFor(t, func() bool { return iso.count() == 1 })
	time.Sleep(50 * time.Millisecond)
	if iso.count() != 1 {
		t.Fatalf("isolated %d times, want 1", iso.count())
	}
}

func TestFailedIsolationCanBeRetried(t *testing.T) {
	iso := &fakeIsolator{fail: true}
	r := newTestResponder(t, ModeEnforce, iso)
	r.Handle(isolateDecision("backend-1"))
	waitFor(t, func() bool { return iso.count() == 1 })
	waitFor(t, func() bool {
		r.mu.Lock()
		defer r.mu.Unlock()
		return !r.done["shop/backend-1"]
	})
	r.Handle(isolateDecision("backend-1"))
	waitFor(t, func() bool { return iso.count() == 2 })
}

func TestMissingPodIsNotIsolated(t *testing.T) {
	iso := &fakeIsolator{}
	r := newTestResponder(t, ModeEnforce, iso)
	r.Handle(isolateDecision("gone-1"))
	time.Sleep(100 * time.Millisecond)
	if iso.count() != 0 {
		t.Fatal("isolated a Pod that does not exist")
	}
}

func TestParseMode(t *testing.T) {
	for in, want := range map[string]Mode{"": ModeObserve, "observe": ModeObserve, " Enforce ": ModeEnforce} {
		got, err := ParseMode(in)
		if err != nil || got != want {
			t.Errorf("ParseMode(%q) = %q, %v", in, got, err)
		}
	}
	if _, err := ParseMode("isolate-everything"); err == nil {
		t.Error("accepted an unknown mode")
	}
}
