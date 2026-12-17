package app

import (
	"context"
	"testing"

	"zteplus/internal/model"
)

// TestSetModeIsTransactional proves that a failed switch never persists the
// target mode and never leaves capture rules attached.
func TestSetModeIsTransactional(t *testing.T) {
	a := newTestApp(t)
	plane := a.dp.(*fakePlane)

	// Force the dataplane to fail, then ask for tun_only.
	plane.mu.Lock()
	plane.err = errPlane
	plane.mu.Unlock()

	err := a.SetMode(context.Background(), model.ModeTunOnly)
	if err == nil {
		t.Fatal("expected dataplane failure to abort the switch")
	}
	if got := a.Store().Get().Proxy.Mode; got != model.ModeHybrid {
		t.Fatalf("mode persisted after failure: %s", got)
	}
	plane.mu.Lock()
	bypass := plane.bypass
	plane.err = nil
	plane.mu.Unlock()
	if bypass == 0 {
		t.Fatal("failed switch did not restore the stock direct path")
	}
}

// TestSetModeBypassAlwaysPersists verifies the emergency path works even when
// the core never starts.
func TestSetModeBypassAlwaysPersists(t *testing.T) {
	a := newTestApp(t)
	if err := a.SetMode(context.Background(), model.ModeBypass); err != nil {
		t.Fatalf("bypass: %v", err)
	}
	if got := a.Store().Get().Proxy.Mode; got != model.ModeBypass {
		t.Fatalf("mode=%s", got)
	}
	if got := a.dp.Mode(); got != model.ModeBypass {
		t.Fatalf("plane mode=%s", got)
	}
	// Repeating the same mode is a no-op.
	if err := a.SetMode(context.Background(), model.ModeBypass); err != nil {
		t.Fatal(err)
	}
	if got := a.Store().Get().Proxy.LastActiveMode; got != model.ModeHybrid {
		t.Fatalf("last_active_mode=%q, want hybrid", got)
	}
	if got := a.Status().PreferredMode; got != model.ModeHybrid {
		t.Fatalf("preferred_mode=%q, want hybrid", got)
	}
}

func TestSetModeRejectsInvalidAndSafeMode(t *testing.T) {
	a := newTestApp(t)
	if err := a.SetMode(context.Background(), model.Mode("nope")); err == nil {
		t.Fatal("invalid mode accepted")
	}
	for i := 0; i < 3; i++ {
		a.SimulateCrash(context.Background())
	}
	if !a.sup.SafeMode() {
		t.Fatal("not in safe mode")
	}
	if err := a.SetMode(context.Background(), model.ModeHybrid); err == nil {
		t.Fatal("mode change allowed in safe mode")
	}
	if err := a.SetMode(context.Background(), model.ModeBypass); err != nil {
		t.Fatalf("bypass must stay available in safe mode: %v", err)
	}
}

type planeError string

func (e planeError) Error() string { return string(e) }

const errPlane = planeError("injected dataplane failure")
