package stocktune

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestAuditP0_EarlyConfirmRejectedInWaitingReady(t *testing.T) {
	dir := t.TempDir()
	fs := newMemFS()
	fs.files["/proc/zte/verinfo/softVersion"] = "V1.0.0.4B8.8000\n"
	writeValidAttestation(t, dir, "V1.0.0.4B8.8000")
	cmd := newFakeCSP()

	eng := NewEngine(Options{
		ConfigDir: dir, FS: fs, Cmd: cmd, SkipProbe: true,
		Capabilities: &Capabilities{HasSendcmd: true, HasWlanMgr: true, WiFiApplyMode: "wlan_mgr_hot", CSPTables: map[string]bool{"WLANBase": true}},
		Timing:       &TimingPolicy{PollInterval: 50 * time.Millisecond, WiFiReadyGuard: 5 * time.Second, WiFiConfirmWindow: 5 * time.Second, FastConfirmWindow: 5 * time.Second},
		ReadyProbe:   func(context.Context, int) bool { return false },
	})
	defer eng.Close()

	ch := 149
	res, err := eng.WiFiTune(context.Background(), WiFiTuneRequest{Band: "5g", Channel: &ch})
	if err != nil {
		t.Fatalf("WiFiTune: %v", err)
	}
	if res.Stage != "waiting_ready" {
		t.Fatalf("stage=%q want waiting_ready", res.Stage)
	}
	if _, err := eng.Confirm(context.Background(), res.TransactionID); err == nil {
		t.Fatal("Confirm succeeded while stage=waiting_ready")
	}
	if _, err := eng.Confirm(context.Background(), ""); err == nil {
		t.Fatal("Confirm succeeded with empty txID")
	}
	cmd.mu.Lock()
	saves := cmd.dbSaves
	cmd.mu.Unlock()
	if saves != 0 {
		t.Fatalf("DB save invoked %d times during rejected early confirm", saves)
	}
}

func TestAuditP0_ConfirmPersistsJournalBeforeDBSave(t *testing.T) {
	dir := t.TempDir()
	fs := newMemFS()
	fs.files["/proc/zte/verinfo/softVersion"] = "V1.0.0.4B8.8000\n"
	writeValidAttestation(t, dir, "V1.0.0.4B8.8000")
	cmd := newFakeCSP()

	// Free space exactly at 2.5 MiB floor leaves zero headroom for journal write.
	eng := NewEngine(Options{
		ConfigDir: dir, FS: fs, Cmd: cmd, SkipProbe: true,
		Capabilities: &Capabilities{HasSendcmd: true, WiFiApplyMode: "unsupported", CSPTables: map[string]bool{"LEDCfg": true}},
		FreeSpace:    func(string) (int64, error) { return 2_621_440, nil },
		Timing:       &TimingPolicy{PollInterval: 50 * time.Millisecond, FastConfirmWindow: 5 * time.Second},
	})
	defer eng.Close()

	off := false
	res, err := eng.SystemPrefs(context.Background(), SystemPrefsRequest{LEDEnabled: &off})
	if err != nil {
		t.Fatalf("SystemPrefs: %v", err)
	}
	if _, err := eng.Confirm(context.Background(), res.TransactionID); err == nil {
		t.Fatal("Confirm must fail when journal cannot be persisted before DB save")
	}
	cmd.mu.Lock()
	saves := cmd.dbSaves
	cmd.mu.Unlock()
	if saves != 0 {
		t.Fatalf("DB save ran %d times despite journal persistence failure", saves)
	}
	if st := eng.Status(); st.Pending == nil || st.Pending.ID != res.TransactionID {
		t.Fatalf("pending tx lost after journal failure: %+v", st.Pending)
	}
}

func TestAuditP0_CancelFailureKeepsPendingRetryable(t *testing.T) {
	dir := t.TempDir()
	fs := newMemFS()
	fs.files["/proc/zte/verinfo/softVersion"] = "V1.0.0.4B8.8000\n"
	writeValidAttestation(t, dir, "V1.0.0.4B8.8000")
	cmd := newFakeCSP()

	eng := NewEngine(Options{
		ConfigDir: dir, FS: fs, Cmd: cmd, SkipProbe: true,
		Capabilities: &Capabilities{HasSendcmd: true, WiFiApplyMode: "unsupported", CSPTables: map[string]bool{"LEDCfg": true}},
		Timing:       &TimingPolicy{PollInterval: 50 * time.Millisecond, FastConfirmWindow: 5 * time.Second},
	})
	defer eng.Close()

	off := false
	res, err := eng.SystemPrefs(context.Background(), SystemPrefsRequest{LEDEnabled: &off})
	if err != nil {
		t.Fatalf("SystemPrefs: %v", err)
	}
	cmd.mu.Lock()
	cmd.failSetField = "EnableLEDCfg"
	cmd.mu.Unlock()

	canRes, canErr := eng.Cancel(context.Background(), res.TransactionID)
	if canErr == nil || canRes.RolledBack || canRes.OK {
		t.Fatalf("expected partial failure from Cancel, got res=%+v err=%v", canRes, canErr)
	}
	if st := eng.Status(); st.Pending == nil || len(st.Pending.Changes) != 1 {
		t.Fatalf("failed rollback item must stay pending for retry: %+v", st.Pending)
	}

	cmd.mu.Lock()
	cmd.failSetField = ""
	cmd.mu.Unlock()
	canRes2, canErr2 := eng.Cancel(context.Background(), res.TransactionID)
	if canErr2 != nil || !canRes2.RolledBack {
		t.Fatalf("retry Cancel failed: res=%+v err=%v", canRes2, canErr2)
	}
	if st := eng.Status(); st.Pending != nil {
		t.Fatalf("pending tx should be cleared after successful retry: %+v", st.Pending)
	}
}

func TestAuditP0_CloseRollsBackPendingTx(t *testing.T) {
	dir := t.TempDir()
	fs := newMemFS()
	fs.files["/proc/zte/verinfo/softVersion"] = "V1.0.0.4B8.8000\n"
	writeValidAttestation(t, dir, "V1.0.0.4B8.8000")
	cmd := newFakeCSP()

	eng := NewEngine(Options{
		ConfigDir: dir, FS: fs, Cmd: cmd, SkipProbe: true,
		Capabilities: &Capabilities{HasSendcmd: true, WiFiApplyMode: "unsupported", CSPTables: map[string]bool{"LEDCfg": true}},
		Timing:       &TimingPolicy{PollInterval: 50 * time.Millisecond, FastConfirmWindow: 5 * time.Second},
	})
	off := false
	if _, err := eng.SystemPrefs(context.Background(), SystemPrefsRequest{LEDEnabled: &off}); err != nil {
		t.Fatalf("SystemPrefs: %v", err)
	}
	eng.Close()
	cmd.mu.Lock()
	got := cmd.tables["LEDCfg"][0]["EnableLEDCfg"]
	cmd.mu.Unlock()
	if got != "1" {
		t.Fatalf("expected Close() to restore EnableLEDCfg=1, got %q", got)
	}
}

func TestAuditP0_UnknownLiveFirmwareLocksProductionWrites(t *testing.T) {
	dir := t.TempDir()
	fs := newMemFS()
	writeValidAttestation(t, dir, "V1.0.0.4B8.8000")
	eng := NewEngine(Options{
		ConfigDir:        dir,
		FallbackFirmware: "V1.0.0.4B8.8000", // ignored unless AllowFallbackFirmware=true
		FS:               fs,
		SkipProbe:        true,
	})
	defer eng.Close()
	att := eng.Attestation()
	if att.Valid || att.CurrentFirmware != "" {
		t.Fatalf("expected locked attestation when live firmware missing, got %+v", att)
	}
}

func TestAuditP0_CorruptJournalPreservedAndFailClosed(t *testing.T) {
	dir := t.TempDir()
	fs := newMemFS()
	corrupt := `{"schema_version": 1, "baseline": BROKEN`
	jPath := filepath.Join(dir, JournalFilename)
	if err := os.WriteFile(jPath, []byte(corrupt), 0o600); err != nil {
		t.Fatal(err)
	}
	fs.files["/proc/zte/verinfo/softVersion"] = "V1.0.0.4B8.8000\n"
	writeValidAttestation(t, dir, "V1.0.0.4B8.8000")

	eng := NewEngine(Options{ConfigDir: dir, FS: fs, SkipProbe: true})
	defer eng.Close()
	st := eng.Status()
	if st.JournalError == "" {
		t.Fatal("expected Status.JournalError on corrupt journal")
	}
	if _, err := eng.RollbackAll(context.Background()); err == nil {
		t.Fatal("RollbackAll must fail closed on corrupt journal")
	}
	got, err := os.ReadFile(jPath)
	if err != nil || string(got) != corrupt {
		t.Fatalf("corrupt journal was overwritten: got %q err=%v", got, err)
	}
}

func TestAuditP0_UnfinishedJournalVisibleOnStartup(t *testing.T) {
	dir := t.TempDir()
	fs := newMemFS()
	raw, _ := json.Marshal(Journal{
		SchemaVersion: 1,
		Unfinished:    &PendingTx{ID: "stx-crash", Stage: "waiting_confirm", Summary: "LED off"},
		Baseline:      map[string]BaselineEntry{},
		Entries:       []JournalEntry{},
	})
	if err := os.WriteFile(filepath.Join(dir, JournalFilename), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	eng := NewEngine(Options{ConfigDir: dir, FS: fs, SkipProbe: true})
	defer eng.Close()
	st := eng.Status()
	if st.UnfinishedTx == nil || st.UnfinishedTx.ID != "stx-crash" {
		t.Fatalf("expected UnfinishedTx surfaced on startup, got %+v", st.UnfinishedTx)
	}
}

func waitStage(t *testing.T, eng *Engine, want string) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if st := eng.Status(); st.Pending != nil && st.Pending.Stage == want {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for pending stage %q, got %+v", want, eng.Status().Pending)
}
