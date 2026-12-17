package supervisor

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"zteplus/internal/model"
)

type recorder struct {
	mu    sync.Mutex
	order []string
}

func (r *recorder) add(s string) {
	r.mu.Lock()
	r.order = append(r.order, s)
	r.mu.Unlock()
}

func (r *recorder) get() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.order...)
}

func (r *recorder) clear() {
	r.mu.Lock()
	r.order = nil
	r.mu.Unlock()
}

type fakeRuntime struct {
	rec *recorder

	mu          sync.Mutex
	active      []byte
	running     bool
	validateErr error
	startErr    error
	probeCalls  map[string]int
	probeFailAt map[string]int // config substring -> fail from N-th probe (1-based); 0 = always
	probeAlways map[string]bool
	probeFirst  map[string]int // config substring -> fail only the first N probes
	alive       bool
	probeHook   func()
	aliveHook   func()
}

func newFakeRuntime(rec *recorder) *fakeRuntime {
	return &fakeRuntime{rec: rec, probeCalls: map[string]int{}, probeFailAt: map[string]int{}, probeAlways: map[string]bool{}, probeFirst: map[string]int{}, alive: true}
}

func (f *fakeRuntime) Start(_ context.Context, cfg []byte) error {
	f.rec.add("start:" + string(cfg))
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.startErr != nil {
		return f.startErr
	}
	f.active = append([]byte(nil), cfg...)
	f.running = true
	f.alive = true
	return nil
}

func (f *fakeRuntime) Stop(context.Context) error {
	f.rec.add("stop")
	f.mu.Lock()
	f.running = false
	f.mu.Unlock()
	return nil
}

func (f *fakeRuntime) Validate(context.Context, []byte) error {
	f.rec.add("validate")
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.validateErr
}

func (f *fakeRuntime) Probe(context.Context) error {
	f.mu.Lock()
	active := string(f.active)
	f.probeCalls[active]++
	n := f.probeCalls[active]
	fail := f.probeAlways[active]
	if at := f.probeFailAt[active]; at > 0 && n >= at {
		fail = true
	}
	if first := f.probeFirst[active]; first > 0 && n <= first {
		fail = true
	}
	hook := f.probeHook
	f.mu.Unlock()
	if hook != nil {
		hook()
	}
	if fail {
		return os.ErrDeadlineExceeded
	}
	return nil
}

func (f *fakeRuntime) Alive() bool {
	f.mu.Lock()
	hook := f.aliveHook
	f.mu.Unlock()
	if hook != nil {
		hook()
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.running && f.alive
}

func (f *fakeRuntime) activeConfig() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return string(f.active)
}

func (f *fakeRuntime) setProbeAlways(substr string, fail bool) {
	f.mu.Lock()
	f.probeAlways[substr] = fail
	f.mu.Unlock()
}

type fakeDP struct {
	rec      *recorder
	mu       sync.Mutex
	bypass   int
	attaches int
	err      error
}

func (d *fakeDP) Bypass(context.Context) error {
	d.rec.add("bypass")
	d.mu.Lock()
	d.bypass++
	err := d.err
	d.mu.Unlock()
	return err
}

func (d *fakeDP) Attach(context.Context) error {
	d.rec.add("attach")
	d.mu.Lock()
	d.attaches++
	err := d.err
	d.mu.Unlock()
	return err
}

func (d *fakeDP) bypassCount() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.bypass
}

func (d *fakeDP) attachCount() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.attaches
}

type fakeNotify struct {
	mu     sync.Mutex
	events []model.Event
}

func (n *fakeNotify) Notify(e model.Event) {
	n.mu.Lock()
	n.events = append(n.events, e)
	n.mu.Unlock()
}

func newTest(t *testing.T, confirm time.Duration) (*Supervisor, *fakeRuntime, *fakeDP, *fakeNotify, *time.Time) {
	t.Helper()
	dir := t.TempDir()
	rec := &recorder{}
	rt := newFakeRuntime(rec)
	dp := &fakeDP{rec: rec}
	nt := &fakeNotify{}
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	s := New(Options{
		Runtime: rt, Dataplane: dp, Notifier: nt,
		RuntimeDir: dir, ConfigDir: filepath.Join(dir, "cfg"),
		ConfirmWindow: confirm, ProbeInterval: 5 * time.Millisecond,
		CrashWindow: 120 * time.Second, MaxCrashes: 3,
		Now: func() time.Time { return now }, CoreVersion: "v0.31.1",
		SkipInitialLKG: true,
	})
	t.Cleanup(func() { _ = s.Stop(context.Background()) })
	return s, rt, dp, nt, &now
}

func waitUntil(t *testing.T, timeout time.Duration, desc string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", desc)
}

func TestStartProbesThenAttaches(t *testing.T) {
	s, rt, dp, _, _ := newTest(t, 50*time.Millisecond)
	if err := s.Start(context.Background(), []byte("A")); err != nil {
		t.Fatal(err)
	}
	if rt.activeConfig() != "A" || !rt.Alive() {
		t.Fatal("runtime not started")
	}
	if dp.attaches != 1 {
		t.Fatalf("attaches=%d", dp.attaches)
	}
	order := dp.rec.get()
	want := []string{"start:A", "attach"}
	if strings.Join(order, ",") != strings.Join(want, ",") {
		t.Fatalf("order=%v want=%v", order, want)
	}
	if s.State() != "running" {
		t.Fatalf("state=%s", s.State())
	}
}

func TestStartWaitsForProbeReadiness(t *testing.T) {
	s, rt, dp, _, _ := newTest(t, 50*time.Millisecond)
	rt.mu.Lock()
	rt.probeFirst["A"] = 3 // the REST listener is not up on the first 3 calls
	rt.mu.Unlock()
	if err := s.Start(context.Background(), []byte("A")); err != nil {
		t.Fatalf("Start should ride out the listener race: %v", err)
	}
	if dp.attaches != 1 {
		t.Fatalf("attaches=%d", dp.attaches)
	}
	if got := rt.probeCalls["A"]; got < 4 {
		t.Fatalf("probe calls=%d, want >=4", got)
	}
}

func TestFirstCrashBypassesBeforeRestart(t *testing.T) {
	s, rt, dp, nt, _ := newTest(t, 50*time.Millisecond)
	if err := s.Start(context.Background(), []byte("A")); err != nil {
		t.Fatal(err)
	}
	dp.rec.clear()
	rt.mu.Lock()
	rt.running = false // simulate exit
	rt.mu.Unlock()
	s.SimulateFailure(context.Background(), "core exited")
	order := dp.rec.get()
	if len(order) < 3 || order[0] != "bypass" || order[1] != "stop" || order[2] != "start:A" {
		t.Fatalf("first-crash order wrong: %v", order)
	}
	if dp.bypass == 0 {
		t.Fatal("capture was not torn down")
	}
	if s.State() != "running" {
		t.Fatalf("state=%s", s.State())
	}
	nt.mu.Lock()
	defer nt.mu.Unlock()
	found := false
	for _, e := range nt.events {
		if e.Type == model.EventCoreCrash {
			found = true
		}
	}
	if !found {
		t.Fatal("crash notification missing")
	}
}

func TestThreeCrashesIn120sEnterSafeMode(t *testing.T) {
	s, _, dp, nt, now := newTest(t, 30*time.Millisecond)
	if err := s.Start(context.Background(), []byte("A")); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		s.SimulateFailure(context.Background(), "crash")
		*now = now.Add(time.Second)
	}
	if !s.SafeMode() {
		t.Fatal("safe mode not entered after 3 crashes")
	}
	if s.State() != "safe_mode" {
		t.Fatalf("state=%s", s.State())
	}
	if _, err := os.Stat(filepath.Join(s.runtime, ".safe-mode")); err != nil {
		t.Fatalf("safe-mode file missing: %v", err)
	}
	// The third failure must not attempt another restart.
	order := dp.rec.get()
	starts := 0
	for _, o := range order {
		if strings.HasPrefix(o, "start:") {
			starts++
		}
	}
	if starts != 3 { // initial + failure 1 restart + failure 2 restart
		t.Fatalf("starts=%d order=%v", starts, order)
	}
	nt.mu.Lock()
	safeEvents := 0
	for _, e := range nt.events {
		if e.Type == model.EventSafeMode {
			safeEvents++
		}
	}
	nt.mu.Unlock()
	if safeEvents != 1 {
		t.Fatalf("safe mode notifications=%d", safeEvents)
	}
	if err := s.ExitSafeMode(context.Background()); err != nil {
		t.Fatal(err)
	}
	if s.SafeMode() {
		t.Fatal("safe mode not cleared")
	}
	if _, err := os.Stat(filepath.Join(s.runtime, ".safe-mode")); !os.IsNotExist(err) {
		t.Fatal("safe-mode file not removed")
	}
	if dp.attaches == 0 {
		t.Fatal("did not attach after leaving safe mode")
	}
}

func TestCrashesOutsideWindowDoNotLock(t *testing.T) {
	s, _, _, _, now := newTest(t, 30*time.Millisecond)
	if err := s.Start(context.Background(), []byte("A")); err != nil {
		t.Fatal(err)
	}
	s.SimulateFailure(context.Background(), "one")
	*now = now.Add(121 * time.Second)
	s.SimulateFailure(context.Background(), "two")
	*now = now.Add(1 * time.Second)
	s.SimulateFailure(context.Background(), "three")
	if s.SafeMode() {
		t.Fatal("old crashes must fall out of the 120 s window")
	}
	if s.Status().Crashes != 2 {
		t.Fatalf("crashes=%d", s.Status().Crashes)
	}
}

func TestLKGValidateFailureLeavesEverythingUntouched(t *testing.T) {
	s, rt, _, _, _ := newTest(t, 30*time.Millisecond)
	if err := s.Start(context.Background(), []byte("OLD")); err != nil {
		t.Fatal(err)
	}
	if _, err := s.LKGStore().Save([]byte("GOOD"), "v1"); err != nil {
		t.Fatal(err)
	}
	rt.mu.Lock()
	rt.validateErr = os.ErrInvalid
	rt.mu.Unlock()
	err := s.UpdateConfig(context.Background(), []byte("BAD"))
	if err == nil || !strings.Contains(err.Error(), "candidate rejected") {
		t.Fatalf("err=%v", err)
	}
	if rt.activeConfig() != "OLD" {
		t.Fatalf("active changed to %q", rt.activeConfig())
	}
	got, _, err := s.LKGStore().Load()
	if err != nil || string(got) != "GOOD" {
		t.Fatalf("LKG changed: %q %v", got, err)
	}
}

func TestLKGImmediateRollbackOnCandidateProbeFailure(t *testing.T) {
	s, rt, dp, _, _ := newTest(t, 30*time.Millisecond)
	if err := s.Start(context.Background(), []byte("OLD")); err != nil {
		t.Fatal(err)
	}
	if _, err := s.LKGStore().Save([]byte("GOOD"), "v1"); err != nil {
		t.Fatal(err)
	}
	rt.setProbeAlways("CANDIDATE", true)
	dp.rec.clear()
	err := s.UpdateConfig(context.Background(), []byte("CANDIDATE"))
	var rb *RollbackError
	if err == nil || !errors.As(err, &rb) {
		t.Fatalf("expected RollbackError, got %v", err)
	}
	if rt.activeConfig() != "GOOD" {
		t.Fatalf("did not roll back to LKG: %q", rt.activeConfig())
	}
	got, _, _ := s.LKGStore().Load()
	if string(got) != "GOOD" {
		t.Fatalf("LKG overwritten: %q", got)
	}
	order := dp.rec.get()
	bypassAt, candidateAt := -1, -1
	for i, o := range order {
		if o == "bypass" && bypassAt < 0 {
			bypassAt = i
		}
		if o == "start:CANDIDATE" && candidateAt < 0 {
			candidateAt = i
		}
	}
	if bypassAt < 0 || candidateAt < 0 || bypassAt > candidateAt {
		t.Fatalf("rollback order: %v", order)
	}
	if s.State() != "running" {
		t.Fatalf("state=%s", s.State())
	}
}

func TestConfirmationWindowRollsBackAfterRepeatedProbeFailure(t *testing.T) {
	s, rt, _, nt, _ := newTest(t, 300*time.Millisecond)
	if err := s.Start(context.Background(), []byte("OLD")); err != nil {
		t.Fatal(err)
	}
	if _, err := s.LKGStore().Save([]byte("GOOD"), "v1"); err != nil {
		t.Fatal(err)
	}
	// Candidate passes start probe and the first confirmation tick, then fails.
	rt.setProbeAlways("CANDIDATE", false)
	rt.mu.Lock()
	rt.probeFailAt["CANDIDATE"] = 3
	rt.mu.Unlock()
	start := time.Now()
	if err := s.UpdateConfig(context.Background(), []byte("CANDIDATE")); err != nil {
		t.Fatalf("UpdateConfig should return once healthy & attached: %v", err)
	}
	if elapsed := time.Since(start); elapsed >= 150*time.Millisecond {
		t.Fatalf("UpdateConfig blocked during confirmation window: %s", elapsed)
	}
	waitUntil(t, 2*time.Second, "async confirmation rollback", func() bool {
		st := s.Status()
		nt.mu.Lock()
		hasEvent := len(nt.events) > 0
		nt.mu.Unlock()
		return rt.activeConfig() == "GOOD" && !st.Updating && strings.Contains(st.LastError, "confirmation") && hasEvent
	})
	if s.State() != "running" {
		t.Fatalf("state=%s", s.State())
	}
	if s.Status().Updating {
		t.Fatal("updating flag left set after async rollback")
	}
	got, _, err := s.LKGStore().Load()
	if err != nil || string(got) != "GOOD" {
		t.Fatalf("LKG corrupted after async rollback: %q %v", got, err)
	}
	nt.mu.Lock()
	notified := len(nt.events) > 0
	nt.mu.Unlock()
	if !notified {
		t.Fatal("async rollback did not emit a notification event")
	}
}

func TestSuccessfulConfirmationPromotesLKG(t *testing.T) {
	s, rt, dp, _, _ := newTest(t, 120*time.Millisecond)
	if err := s.Start(context.Background(), []byte("OLD")); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	if err := s.UpdateConfig(context.Background(), []byte("NEW")); err != nil {
		t.Fatal(err)
	}
	if elapsed := time.Since(start); elapsed >= 80*time.Millisecond {
		t.Fatalf("UpdateConfig blocked for confirmation window: %s", elapsed)
	}
	if rt.activeConfig() != "NEW" {
		t.Fatalf("active=%q", rt.activeConfig())
	}
	if s.State() != "running" {
		t.Fatalf("state=%s, want running right after UpdateConfig", s.State())
	}
	if s.Status().Updating {
		t.Fatal("updating flag left set")
	}
	if _, _, err := s.LKGStore().Load(); !os.IsNotExist(err) {
		t.Fatalf("LKG promoted prematurely before confirmation window elapsed: err=%v", err)
	}
	waitUntil(t, 2*time.Second, "async LKG promotion", func() bool {
		got, _, err := s.LKGStore().Load()
		return err == nil && string(got) == "NEW"
	})
	got, info, err := s.LKGStore().Load()
	if err != nil || string(got) != "NEW" {
		t.Fatalf("LKG=%q err=%v", got, err)
	}
	if info.Version != "v0.31.1" {
		t.Fatalf("version=%q", info.Version)
	}
	if dp.bypassCount() == 0 || dp.attachCount() < 2 {
		t.Fatalf("bypass=%d attaches=%d", dp.bypassCount(), dp.attachCount())
	}
	if s.Status().Updating {
		t.Fatal("updating flag left set")
	}
}

func TestSafeModeFileOnRestart(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "cfg"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, ".safe-mode"), []byte("reason"), 0o600); err != nil {
		t.Fatal(err)
	}
	rec := &recorder{}
	s := New(Options{
		Runtime: newFakeRuntime(rec), Dataplane: &fakeDP{rec: rec},
		RuntimeDir: dir, ConfigDir: filepath.Join(dir, "cfg"),
		Now: time.Now,
	})
	if !s.SafeMode() || s.State() != "safe_mode" {
		t.Fatal("existing .safe-mode was not honored")
	}
	if err := s.Start(context.Background(), []byte("A")); err != ErrSafeMode {
		t.Fatalf("start in safe mode err=%v", err)
	}
}

func TestLKGStoreRejectsTamper(t *testing.T) {
	dir := t.TempDir()
	st := &LKGStore{Path: filepath.Join(dir, "lkg.json")}
	if _, err := st.Save([]byte("config"), "v1"); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(st.Path)
	tampered := strings.Replace(string(b), `"sha256"`, `"sha256_old"`, 1)
	_ = os.WriteFile(st.Path, []byte(tampered), 0o600)
	if _, _, err := st.Load(); err == nil {
		t.Fatal("tampered LKG accepted")
	}
}

func TestBypassDetachesWithoutStoppingCore(t *testing.T) {
	s, rt, dp, _, _ := newTest(t, 30*time.Millisecond)
	if err := s.Start(context.Background(), []byte("A")); err != nil {
		t.Fatal(err)
	}
	dp.rec.clear()
	if err := s.Bypass(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !rt.Alive() {
		t.Fatal("bypass stopped the core")
	}
	if s.State() != "bypass" {
		t.Fatalf("state=%s", s.State())
	}
	if got := dp.rec.get(); len(got) != 1 || got[0] != "bypass" {
		t.Fatalf("order=%v", got)
	}
}

// TestRollbackIgnoresCancelledRequest proves a browser disconnect cannot stop
// the iptables revert or the fallback restart.
func TestRollbackIgnoresCancelledRequest(t *testing.T) {
	s, rt, dp, _, _ := newTest(t, 5*time.Second)
	if err := s.Start(context.Background(), []byte("OLD")); err != nil {
		t.Fatal(err)
	}
	if _, err := s.LKGStore().Save([]byte("GOOD"), "v1"); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	var rb *RollbackError
	if err := s.UpdateConfig(ctx, []byte("CANDIDATE")); !errors.As(err, &rb) {
		t.Fatalf("expected rollback, got %v", err)
	}
	if rt.activeConfig() != "GOOD" {
		t.Fatalf("fallback not started after a cancelled request: %q", rt.activeConfig())
	}
	if s.State() != "running" {
		t.Fatalf("state=%s", s.State())
	}
	order := dp.rec.get()
	bypass, stop := -1, -1
	for i, o := range order {
		if o == "bypass" && bypass < 0 {
			bypass = i
		}
		if o == "stop" && bypass >= 0 && stop < 0 {
			stop = i
		}
	}
	if bypass < 0 || stop < 0 || bypass > stop {
		t.Fatalf("rollback must bypass before stopping: %v", order)
	}
}

func TestFailedRollbackSchedulesWatchRetry(t *testing.T) {
	s, rt, _, _, now := newTest(t, 30*time.Millisecond)
	if err := s.Start(context.Background(), []byte("OLD")); err != nil {
		t.Fatal(err)
	}
	rt.mu.Lock()
	rt.startErr = os.ErrInvalid // even the fallback cannot start
	rt.mu.Unlock()
	var rb *RollbackError
	if err := s.UpdateConfig(context.Background(), []byte("CANDIDATE")); !errors.As(err, &rb) {
		t.Fatalf("expected rollback, got %v", err)
	}
	if s.State() != "degraded" {
		t.Fatalf("state=%s", s.State())
	}
	if s.shouldRetry() {
		t.Fatal("retry fired before the 2 s backoff")
	}
	*now = now.Add(3 * time.Second)
	if !s.shouldRetry() {
		t.Fatal("degraded state did not schedule a Watch retry")
	}
}

func TestConfirmInitialSurvivesRequestCancel(t *testing.T) {
	s, _, _, _, _ := newTest(t, 120*time.Millisecond)
	s.skipInitial = false
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := s.Start(ctx, []byte("A")); err != nil {
		t.Fatal(err)
	}
	cancel() // the HTTP request that started the core goes away
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if cfg, _, err := s.LKGStore().Load(); err == nil && string(cfg) == "A" {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("initial config was not promoted to LKG after the request was cancelled")
}

func TestActiveConfigPersistsAcrossRestart(t *testing.T) {
	dir := t.TempDir()
	rec := &recorder{}
	s := New(Options{
		Runtime: newFakeRuntime(rec), Dataplane: &fakeDP{rec: rec},
		RuntimeDir: dir, ConfigDir: filepath.Join(dir, "cfg"), Now: time.Now,
		SkipInitialLKG: true,
	})
	if err := s.Start(context.Background(), []byte("EDITOR-YAML")); err != nil {
		t.Fatal(err)
	}
	s.SetActiveMode("hybrid")
	s2 := New(Options{
		Runtime: newFakeRuntime(rec), Dataplane: &fakeDP{rec: rec},
		RuntimeDir: dir, ConfigDir: filepath.Join(dir, "cfg"), Now: time.Now,
		SkipInitialLKG: true,
	})
	if got := string(s2.ActiveConfig()); got != "EDITOR-YAML" {
		t.Fatalf("active YAML lost after restart: %q", got)
	}
	if s2.ActiveMode() != "hybrid" {
		t.Fatalf("mode tag lost: %q", s2.ActiveMode())
	}
}

func TestUpdateConfigAsyncConfirmationSurvivesRequestCancel(t *testing.T) {
	s, _, _, _, _ := newTest(t, 100*time.Millisecond)
	if err := s.Start(context.Background(), []byte("OLD")); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	if err := s.UpdateConfig(ctx, []byte("NEW")); err != nil {
		t.Fatal(err)
	}
	cancel() // browser closes immediately after HTTP 200
	waitUntil(t, 2*time.Second, "LKG promotion after request cancel", func() bool {
		cfg, _, err := s.LKGStore().Load()
		return err == nil && string(cfg) == "NEW"
	})
}

func TestUpdateConfigAsyncRollbackOnCandidateExit(t *testing.T) {
	s, rt, _, _, _ := newTest(t, 500*time.Millisecond)
	if err := s.Start(context.Background(), []byte("OLD")); err != nil {
		t.Fatal(err)
	}
	if _, err := s.LKGStore().Save([]byte("GOOD"), "v1"); err != nil {
		t.Fatal(err)
	}
	if err := s.UpdateConfig(context.Background(), []byte("CANDIDATE")); err != nil {
		t.Fatal(err)
	}
	// Candidate exits during background confirmation window.
	rt.mu.Lock()
	rt.running = false
	rt.mu.Unlock()
	waitUntil(t, 2*time.Second, "rollback on candidate exit", func() bool {
		return rt.activeConfig() == "GOOD" && rt.Alive() && strings.Contains(s.Status().LastError, "exited")
	})
	if s.SafeMode() {
		t.Fatal("candidate crash during confirmation must roll back, not enter safe mode")
	}
}

func TestUpdateConfigSupersededCancelsOldConfirmation(t *testing.T) {
	s, rt, _, _, _ := newTest(t, 120*time.Millisecond)
	if err := s.Start(context.Background(), []byte("OLD")); err != nil {
		t.Fatal(err)
	}
	if err := s.UpdateConfig(context.Background(), []byte("V1")); err != nil {
		t.Fatal(err)
	}
	// Immediately supersede V1 before its confirmation completes.
	if err := s.UpdateConfig(context.Background(), []byte("V2")); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, 2*time.Second, "V2 LKG promotion", func() bool {
		cfg, _, err := s.LKGStore().Load()
		return err == nil && string(cfg) == "V2"
	})
	if rt.activeConfig() != "V2" {
		t.Fatalf("active=%q want V2", rt.activeConfig())
	}
}

func TestConfirmationCancelledByBypassAndStop(t *testing.T) {
	s, _, _, _, _ := newTest(t, 120*time.Millisecond)
	if err := s.Start(context.Background(), []byte("OLD")); err != nil {
		t.Fatal(err)
	}
	if err := s.UpdateConfig(context.Background(), []byte("CANDIDATE")); err != nil {
		t.Fatal(err)
	}
	if err := s.Bypass(context.Background()); err != nil {
		t.Fatal(err)
	}
	time.Sleep(180 * time.Millisecond)
	if _, _, err := s.LKGStore().Load(); !os.IsNotExist(err) {
		t.Fatalf("cancelled confirmation promoted LKG after Bypass: err=%v", err)
	}
	if s.State() != "bypass" {
		t.Fatalf("state=%s want bypass", s.State())
	}

	if err := s.UpdateConfig(context.Background(), []byte("CANDIDATE2")); err != nil {
		t.Fatal(err)
	}
	if err := s.Stop(context.Background()); err != nil {
		t.Fatal(err)
	}
	time.Sleep(180 * time.Millisecond)
	if _, _, err := s.LKGStore().Load(); !os.IsNotExist(err) {
		t.Fatalf("cancelled confirmation promoted LKG after Stop: err=%v", err)
	}
	if s.State() != "stopped" {
		t.Fatalf("state=%s want stopped", s.State())
	}
}

func TestConfirmActivePromotesAndRollsBack(t *testing.T) {
	s, rt, _, _, _ := newTest(t, 80*time.Millisecond)
	if err := s.Start(context.Background(), []byte("OLD")); err != nil {
		t.Fatal(err)
	}
	if _, err := s.LKGStore().Save([]byte("GOOD"), "v1"); err != nil {
		t.Fatal(err)
	}
	// Simulate an in-place hot-reload that stays healthy -> promotes to LKG.
	rt.mu.Lock()
	rt.active = []byte("HOT-OK")
	rt.mu.Unlock()
	s.ConfirmActive([]byte("HOT-OK"))
	waitUntil(t, 2*time.Second, "hot-reload LKG promotion", func() bool {
		cfg, _, err := s.LKGStore().Load()
		return err == nil && string(cfg) == "HOT-OK"
	})

	// Simulate an in-place hot-reload that becomes unhealthy -> rolls back to HOT-OK (now LKG).
	rt.mu.Lock()
	rt.active = []byte("HOT-BAD")
	rt.probeFailAt["HOT-BAD"] = 2
	rt.mu.Unlock()
	s.ConfirmActive([]byte("HOT-BAD"))
	waitUntil(t, 2*time.Second, "hot-reload rollback", func() bool {
		return rt.activeConfig() == "HOT-OK" && strings.Contains(s.Status().LastError, "confirmation")
	})
}

func TestConcurrentUpdateConfigAndWatchRaceFree(t *testing.T) {
	s, _, _, _, _ := newTest(t, 60*time.Millisecond)
	if err := s.Start(context.Background(), []byte("INIT")); err != nil {
		t.Fatal(err)
	}
	watchCtx, watchCancel := context.WithCancel(context.Background())
	watchDone := make(chan struct{})
	go func() {
		defer close(watchDone)
		s.Watch(watchCtx)
	}()
	defer func() {
		watchCancel()
		<-watchDone
	}()

	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			cfg := []byte("CFG-" + string(rune('A'+id)))
			_ = s.UpdateConfig(context.Background(), cfg)
			_ = s.Status()
			s.ConfirmActive(cfg)
		}(i)
	}
	wg.Wait()
	if err := s.Stop(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestDeleteLKGAndSyncActiveCancelPendingConfirmation(t *testing.T) {
	s, _, _, _, _ := newTest(t, 60*time.Millisecond)
	if err := s.Start(context.Background(), []byte("OLD")); err != nil {
		t.Fatal(err)
	}
	if err := s.UpdateConfig(context.Background(), []byte("CANDIDATE")); err != nil {
		t.Fatal(err)
	}
	// SyncActive must supersede and serialize with the pending confirmation.
	s.SyncActive([]byte("SYNCED"))
	time.Sleep(100 * time.Millisecond)
	if _, _, err := s.LKGStore().Load(); !os.IsNotExist(err) {
		t.Fatalf("superseded confirmation promoted LKG after SyncActive: err=%v", err)
	}
	if got := string(s.ActiveConfig()); got != "SYNCED" {
		t.Fatalf("active=%q want SYNCED", got)
	}

	// DeleteLKG must cancel and drain any pending confirmation so LKG stays deleted.
	if err := s.UpdateConfig(context.Background(), []byte("CANDIDATE2")); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteLKG(); err != nil {
		t.Fatal(err)
	}
	time.Sleep(100 * time.Millisecond)
	if _, _, err := s.LKGStore().Load(); !os.IsNotExist(err) {
		t.Fatalf("deleted LKG resurrected after DeleteLKG: err=%v", err)
	}
	if s.Status().LKG {
		t.Fatal("status still reports LKG available after DeleteLKG")
	}
}

func TestClearSafeModeWithoutStartingCore(t *testing.T) {
	s, rt, dp, _, now := newTest(t, 30*time.Millisecond)
	if err := s.Start(context.Background(), []byte("A")); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		s.SimulateFailure(context.Background(), "crash")
		*now = now.Add(time.Second)
	}
	if !s.SafeMode() || s.State() != "safe_mode" {
		t.Fatalf("expected safe_mode, got safe=%v state=%s", s.SafeMode(), s.State())
	}
	if _, err := os.Stat(filepath.Join(s.runtime, ".safe-mode")); err != nil {
		t.Fatalf(".safe-mode missing: %v", err)
	}
	dp.rec.clear()
	if err := s.ClearSafeMode(); err != nil {
		t.Fatalf("ClearSafeMode: %v", err)
	}
	if s.SafeMode() {
		t.Fatal("safe mode not cleared")
	}
	if s.State() != "stopped" {
		t.Fatalf("state=%s, want stopped", s.State())
	}
	if s.Status().Crashes != 0 {
		t.Fatalf("crashes=%d, want 0", s.Status().Crashes)
	}
	if rt.Alive() {
		t.Fatal("ClearSafeMode unexpectedly started core")
	}
	if _, err := os.Stat(filepath.Join(s.runtime, ".safe-mode")); !os.IsNotExist(err) {
		t.Fatalf(".safe-mode file still present: err=%v", err)
	}
	if order := dp.rec.get(); len(order) != 0 {
		t.Fatalf("ClearSafeMode touched runtime/dataplane: %v", order)
	}
	// Idempotent when already out of safe mode.
	if err := s.ClearSafeMode(); err != nil {
		t.Fatalf("second ClearSafeMode: %v", err)
	}
}

// TestWatchHandleFailureRaceWithStopAndBypass proves an in-flight Alive()/Probe()
// failure in Watch() racing with user Stop() or Bypass() cannot restart the core.
func TestWatchHandleFailureRaceWithStopAndBypass(t *testing.T) {
	cases := []struct {
		name      string
		action    func(*Supervisor) error
		wantState string
	}{
		{
			name:      "race_with_stop",
			action:    func(s *Supervisor) error { return s.Stop(context.Background()) },
			wantState: "stopped",
		},
		{
			name:      "race_with_bypass",
			action:    func(s *Supervisor) error { return s.Bypass(context.Background()) },
			wantState: "bypass",
		},
	}

	for _, tc := range cases {
		t.Run("probe_"+tc.name, func(t *testing.T) {
			s, rt, dp, _, _ := newTest(t, 50*time.Millisecond)
			if err := s.Start(context.Background(), []byte("A")); err != nil {
				t.Fatal(err)
			}
			dp.rec.clear()

			entered := make(chan struct{})
			release := make(chan struct{})
			var once sync.Once
			rt.mu.Lock()
			rt.probeAlways["A"] = true
			// Seed 2 prior probe failures so the next failing Probe() immediately
			// reaches n==3 and calls handleFailure(ctx, ..., gen).
			s.mu.Lock()
			s.consecutive = 2
			s.mu.Unlock()
			rt.probeHook = func() {
				once.Do(func() {
					close(entered)
					<-release
				})
			}
			rt.mu.Unlock()

			watchCtx, watchCancel := context.WithCancel(context.Background())
			watchDone := make(chan struct{})
			go func() {
				defer close(watchDone)
				s.Watch(watchCtx)
			}()
			defer func() {
				watchCancel()
				<-watchDone
			}()

			// Wait until Watch() has read state=="running" + gen and is inside Probe().
			<-entered
			// User invokes Stop() or Bypass() while Probe() is in flight.
			if err := tc.action(s); err != nil {
				t.Fatalf("action failed: %v", err)
			}
			dp.rec.clear()
			// Release Probe() so Watch() receives the 3rd failure and tries handleFailure.
			close(release)
			time.Sleep(40 * time.Millisecond)

			if s.State() != tc.wantState {
				t.Fatalf("state=%q want %q", s.State(), tc.wantState)
			}
			for _, ev := range dp.rec.get() {
				if strings.HasPrefix(ev, "start:") || ev == "attach" {
					t.Fatalf("stale handleFailure restarted/attached core after %s: %v", tc.name, dp.rec.get())
				}
			}
		})

		t.Run("alive_"+tc.name, func(t *testing.T) {
			s, rt, dp, _, _ := newTest(t, 50*time.Millisecond)
			if err := s.Start(context.Background(), []byte("A")); err != nil {
				t.Fatal(err)
			}

			// Capture the active generation BEFORE user issues Stop/Bypass,
			// simulating Watch() reading st=="running" + gen right before Alive() returns false.
			s.mu.Lock()
			staleGen := s.gen
			s.mu.Unlock()

			rt.mu.Lock()
			rt.running = false
			rt.mu.Unlock()

			if err := tc.action(s); err != nil {
				t.Fatalf("action failed: %v", err)
			}
			dp.rec.clear()

			// In-flight Watch() now calls handleFailure with the stale generation.
			s.handleFailure(context.Background(), "core exited", staleGen)

			if s.State() != tc.wantState {
				t.Fatalf("state=%q want %q", s.State(), tc.wantState)
			}
			if got := dp.rec.get(); len(got) != 0 {
				t.Fatalf("stale Alive() handleFailure touched runtime/dataplane after %s: %v", tc.name, got)
			}
		})
	}
}

func TestExplicitModeSupervisedCrashRecoveryWithoutAttach(t *testing.T) {
	dir := t.TempDir()
	rec := &recorder{}
	rt := newFakeRuntime(rec)
	dp := &fakeDP{rec: rec}
	nt := &fakeNotify{}
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	readyCalls := 0
	s := New(Options{
		Runtime: rt, Dataplane: dp, Notifier: nt,
		RuntimeDir: dir, ConfigDir: filepath.Join(dir, "cfg"),
		ConfirmWindow: 50 * time.Millisecond, ProbeInterval: 5 * time.Millisecond,
		CrashWindow: 120 * time.Second, MaxCrashes: 3,
		Now:            func() time.Time { return now },
		OnReady:        func(context.Context) { readyCalls++ },
		CoreVersion:    "v0.31.1",
		SkipInitialLKG: true,
	})
	t.Cleanup(func() { _ = s.Stop(context.Background()) })

	s.SetActiveMode(string(model.ModeExplicit))
	if err := s.Start(context.Background(), []byte("EXPLICIT-A")); err != nil {
		t.Fatalf("Start explicit: %v", err)
	}
	if s.State() != "running" || !rt.Alive() {
		t.Fatalf("explicit start state=%q alive=%v", s.State(), rt.Alive())
	}
	if dp.attachCount() != 0 {
		t.Fatalf("explicit Start unexpectedly called dp.Attach (%d times)", dp.attachCount())
	}
	if readyCalls != 1 {
		t.Fatalf("OnReady calls=%d want 1", readyCalls)
	}

	// Simulate first crash: Supervisor restarts and probes core WITHOUT calling dp.Attach.
	dp.rec.clear()
	rt.mu.Lock()
	rt.running = false
	rt.mu.Unlock()
	s.mu.Lock()
	gen := s.gen
	s.mu.Unlock()
	s.handleFailure(context.Background(), "core exited", gen)

	if s.State() != "running" || !rt.Alive() {
		t.Fatalf("explicit crash recovery failed: state=%q alive=%v", s.State(), rt.Alive())
	}
	if dp.attachCount() != 0 {
		t.Fatalf("explicit crash recovery called dp.Attach (%d times)", dp.attachCount())
	}
	if readyCalls != 2 {
		t.Fatalf("OnReady calls after recovery=%d want 2", readyCalls)
	}

	// Two more crashes within 120s trigger safe mode even in explicit mode.
	now = now.Add(time.Second)
	s.handleFailure(context.Background(), "crash 2", gen)
	now = now.Add(time.Second)
	s.handleFailure(context.Background(), "crash 3", gen)
	if !s.SafeMode() || s.State() != "safe_mode" {
		t.Fatalf("explicit 3-in-120s did not enter safe mode: safe=%v state=%q", s.SafeMode(), s.State())
	}
	if dp.attachCount() != 0 {
		t.Fatalf("explicit safe mode transition called dp.Attach (%d times)", dp.attachCount())
	}

	// ExitSafeMode in explicit mode restarts core WITHOUT calling dp.Attach.
	if err := s.ExitSafeMode(context.Background()); err != nil {
		t.Fatalf("ExitSafeMode explicit: %v", err)
	}
	if s.SafeMode() || s.State() != "running" || !rt.Alive() {
		t.Fatalf("ExitSafeMode explicit state wrong: safe=%v state=%q alive=%v", s.SafeMode(), s.State(), rt.Alive())
	}
	if dp.attachCount() != 0 {
		t.Fatalf("ExitSafeMode explicit called dp.Attach (%d times)", dp.attachCount())
	}
}
