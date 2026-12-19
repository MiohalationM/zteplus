package mobile

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"zteplus-companion/core/workflow"
	"zteplus-companion/core/ztecfg"
)

// recordingListener captures OnEvent payloads.
type recordingListener struct {
	mu     sync.Mutex
	events []workflow.Event
	raw    []string
}

func (l *recordingListener) OnEvent(eventJSON string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.raw = append(l.raw, eventJSON)
	var e workflow.Event
	if err := json.Unmarshal([]byte(eventJSON), &e); err == nil {
		l.events = append(l.events, e)
	}
}

func (l *recordingListener) count() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.events)
}

// fakeTransport is a minimal offline shell for the facade tests.
type fakeTransport struct {
	files map[string][]byte
	seen  []string
}

func newFakeTransport() *fakeTransport {
	return &fakeTransport{files: map[string][]byte{}}
}

func (f *fakeTransport) Run(ctx context.Context, command string) (string, string, int, error) {
	f.seen = append(f.seen, command)
	switch {
	case strings.Contains(command, "softVersion"):
		return "V1.0.0.4B8.8000\n", "", 0, nil
	case strings.Contains(command, "bad_blocks"):
		return "0\n", "", 0, nil
	case strings.HasPrefix(command, "df -k "):
		return "Filesystem 1K-blocks Used Available Use% Mounted on\n/dev/x 30720 20000 10720 65% /Plugin\n", "", 0, nil
	case command == "sendcmd 1 DB p PluginInfo 2>/dev/null":
		return "<Tbl name=\"PluginInfo\" RowCount=\"1\">\n<Row No=\"0\"><DM name=\"ID\" val=\"uu\"/></Row>\n</Tbl>\n", "", 0, nil
	case strings.HasPrefix(command, "test -e "), strings.HasPrefix(command, "test -d "):
		return "no\n", "", 0, nil
	case strings.HasPrefix(command, "rc=0; if n=$(iptables -t nat -S"):
		return "iptables=0\nip6tables=0\npkg=0\napp=0\nmount=0\n", "", 0, nil
	}
	return "", "", 0, nil
}

func (f *fakeTransport) UploadBytes(ctx context.Context, remotePath string, data []byte, perm uint32) error {
	f.files[remotePath] = append([]byte(nil), data...)
	return nil
}

func (f *fakeTransport) DownloadBytes(ctx context.Context, remotePath string) ([]byte, error) {
	data, ok := f.files[remotePath]
	if !ok {
		return nil, fmt.Errorf("missing %s", remotePath)
	}
	return data, nil
}

func (f *fakeTransport) Close() error { return nil }

// fakeWeb implements workflow.WebAPI.
type fakeWeb struct {
	password string
	blob     []byte
	model    string
	firmware string
}

func (w *fakeWeb) Login(ctx context.Context, password string) error {
	if password != w.password {
		return errors.New("bad password")
	}
	return nil
}

func (w *fakeWeb) DeviceInfo(ctx context.Context) (workflow.WebDeviceInfo, error) {
	model := w.model
	if model == "" {
		model = "ZXSLC SR7100"
	}
	fw := w.firmware
	if fw == "" {
		fw = "V1.0.0.4B8.8000"
	}
	return workflow.WebDeviceInfo{Model: model, Firmware: fw}, nil
}

func (w *fakeWeb) DownloadConfig(ctx context.Context) ([]byte, error) {
	return append([]byte(nil), w.blob...), nil
}

func (w *fakeWeb) UploadConfig(ctx context.Context, blob []byte) error { return nil }

func (w *fakeWeb) WaitForReboot(ctx context.Context, checkPort int, progress func(string)) error {
	return nil
}

func (w *fakeWeb) CloseIdleConnections() {}

func stockConfig(t *testing.T) []byte {
	t.Helper()
	xml := []byte(`<DB><Tbl name="TelnetCfg" RowCount="1"><Row No="0">` +
		`<DM name="TS_Enable" val="0"/><DM name="Wan_Enable" val="0"/>` +
		`<DM name="Lan_Enable" val="0"/><DM name="TS_Port" val="23"/>` +
		`<DM name="TS_UName" val="root"/><DM name="TS_UPwd" val=""/>` +
		`</Row></Tbl></DB>`)
	blob, err := ztecfg.Encode(xml, ztecfg.DefaultProfiles()[0].Keys[0], 65536)
	if err != nil {
		t.Fatal(err)
	}
	return blob
}

func newTestManager(t *testing.T) (*Manager, *fakeTransport, *fakeWeb, *recordingListener) {
	t.Helper()
	cfg := Config{Host: "192.168.5.1", WebPassword: "admin-pw", WorkDir: t.TempDir()}
	data, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	m, err := NewManager(string(data))
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	tr := newFakeTransport()
	web := &fakeWeb{password: cfg.WebPassword, blob: stockConfig(t)}
	m.setDeps(workflow.Deps{
		NewWeb: func(req workflow.Request) workflow.WebAPI { return web },
		OpenSSH: func(ctx context.Context, req workflow.Request) (workflow.Transport, error) {
			return tr, nil
		},
		OpenTelnet: func(ctx context.Context, req workflow.Request) (workflow.Transport, error) {
			return tr, nil
		},
		Probe: func(ctx context.Context, host string, port int, timeout time.Duration) bool {
			return false
		},
	})
	return m, tr, web, &recordingListener{}
}

func TestNewManagerDefaults(t *testing.T) {
	m, err := NewManager("")
	if err != nil {
		t.Fatalf("NewManager(\"\"): %v", err)
	}
	if m == nil {
		t.Fatal("nil manager")
	}
	out, err := m.Configure(`{"host":"10.0.0.1"}`)
	if err != nil {
		t.Fatalf("Configure: %v", err)
	}
	if !strings.Contains(out, `"ok":true`) {
		t.Fatalf("Configure envelope = %s", out)
	}
}

func TestNewManagerRejectsBadJSON(t *testing.T) {
	if _, err := NewManager("{not json"); err == nil {
		t.Fatal("NewManager accepted invalid JSON")
	}
}

func TestConfigureRejectsBadJSON(t *testing.T) {
	m, err := NewManager("")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.Configure("{oops"); err == nil {
		t.Fatal("Configure accepted invalid JSON")
	}
}

func TestProfilesJSON(t *testing.T) {
	m, err := NewManager("")
	if err != nil {
		t.Fatal(err)
	}
	out, err := m.ProfilesJSON()
	if err != nil {
		t.Fatalf("ProfilesJSON: %v", err)
	}
	var env struct {
		OK   bool `json:"ok"`
		Data []struct {
			ID          string `json:"id"`
			DisplayName string `json:"display_name"`
			BoardType   string `json:"board_type"`
			FirmwareMin string `json:"firmware_min"`
		} `json:"data"`
	}
	if err := json.Unmarshal([]byte(out), &env); err != nil {
		t.Fatalf("ProfilesJSON output is not valid JSON: %v (%s)", err, out)
	}
	if !env.OK || len(env.Data) < 2 {
		t.Fatalf("envelope = %s", out)
	}
	if env.Data[0].ID != "be5100" || env.Data[0].BoardType != "SR7100" {
		t.Fatalf("first profile = %+v", env.Data[0])
	}
	foundSR7410 := false
	for _, p := range env.Data {
		if p.ID == "sr7410" && p.BoardType == "SR7410" && p.FirmwareMin == "V1.0.0.7B4.8000" {
			foundSR7410 = true
		}
	}
	if !foundSR7410 {
		t.Fatalf("sr7410 profile missing or incomplete in %s", out)
	}
}

func TestVersionJSON(t *testing.T) {
	m, err := NewManager("")
	if err != nil {
		t.Fatal(err)
	}
	out, err := m.VersionJSON()
	if err != nil {
		t.Fatalf("VersionJSON: %v", err)
	}
	if !strings.Contains(out, Version) {
		t.Fatalf("version missing: %s", out)
	}
}

func TestInspectJSON(t *testing.T) {
	m, _, _, listener := newTestManager(t)
	out, err := m.InspectJSON(listener)
	if err != nil {
		t.Fatalf("InspectJSON: %v", err)
	}
	var env struct {
		OK   bool `json:"ok"`
		Data struct {
			Host     string `json:"host"`
			Firmware string `json:"firmware"`
			SSH      struct {
				Authenticated bool `json:"authenticated"`
			} `json:"ssh"`
		} `json:"data"`
	}
	if err := json.Unmarshal([]byte(out), &env); err != nil {
		t.Fatalf("InspectJSON output is not valid JSON: %v (%s)", err, out)
	}
	if !env.OK {
		t.Fatalf("ok=false: %s", out)
	}
	if env.Data.Host != "192.168.5.1" {
		t.Fatalf("host = %q", env.Data.Host)
	}
	if !env.Data.SSH.Authenticated {
		t.Fatal("ssh not authenticated")
	}
	if listener.count() == 0 {
		t.Fatal("no progress events were delivered")
	}
	// Every delivered event must be valid JSON with the documented fields.
	for _, raw := range listener.raw {
		var e map[string]any
		if err := json.Unmarshal([]byte(raw), &e); err != nil {
			t.Fatalf("event is not valid JSON: %v (%s)", err, raw)
		}
		for _, key := range []string{"step", "total", "title", "level", "percent", "timestamp"} {
			if _, ok := e[key]; !ok {
				t.Fatalf("event missing %q: %s", key, raw)
			}
		}
	}
}

func TestBackupStockJSON(t *testing.T) {
	m, _, _, listener := newTestManager(t)
	out, err := m.BackupStockJSON(listener)
	if err != nil {
		t.Fatalf("BackupStockJSON: %v", err)
	}
	if !strings.Contains(out, `"verified":true`) {
		t.Fatalf("backup not verified: %s", out)
	}
	if listener.count() == 0 {
		t.Fatal("no progress events")
	}
}

func TestSetTelnetJSON(t *testing.T) {
	m, tr, _, listener := newTestManager(t)
	out, err := m.SetTelnetJSON(true, listener)
	if err != nil {
		t.Fatalf("SetTelnetJSON: %v", err)
	}
	if !strings.Contains(out, `"path":"sendcmd"`) {
		t.Fatalf("unexpected path: %s", out)
	}
	found := false
	for _, cmd := range tr.seen {
		if strings.Contains(cmd, "TS_Enable 1") {
			found = true
		}
	}
	if !found {
		t.Fatalf("the enable command did not run: %v", tr.seen)
	}
}

func TestSetupSSHJSONRejectsBadOptions(t *testing.T) {
	m, _, _, _ := newTestManager(t)
	if _, err := m.SetupSSHJSON("{bad", nil); err == nil {
		t.Fatal("SetupSSHJSON accepted invalid options")
	}
}

func TestInstallZTEPlusJSONRejectsBadOptions(t *testing.T) {
	m, _, _, _ := newTestManager(t)
	if _, err := m.InstallZTEPlusJSON("{bad", nil); err == nil {
		t.Fatal("InstallZTEPlusJSON accepted invalid options")
	}
}

func TestRestoreStockJSONRejectsBadOptions(t *testing.T) {
	m, _, _, _ := newTestManager(t)
	if _, err := m.RestoreStockJSON("{bad", nil); err == nil {
		t.Fatal("RestoreStockJSON accepted invalid options")
	}
}

func TestRestoreStockJSONRequiresConfirmation(t *testing.T) {
	m, _, _, _ := newTestManager(t)
	out, err := m.RestoreStockJSON(`{"tier":"full"}`, nil)
	if err == nil {
		t.Fatalf("RestoreStockJSON(full) ran without confirmation: %s", out)
	}
	var env struct {
		OK    bool   `json:"ok"`
		Error string `json:"error"`
	}
	if jsonErr := json.Unmarshal([]byte(out), &env); jsonErr != nil {
		t.Fatalf("error envelope is not JSON: %v (%s)", jsonErr, out)
	}
	if env.OK || env.Error == "" {
		t.Fatalf("error envelope = %s", out)
	}
}

func TestRestoreStockJSONStandard(t *testing.T) {
	m, _, _, listener := newTestManager(t)
	out, err := m.RestoreStockJSON(`{"tier":"standard"}`, listener)
	if err != nil {
		t.Fatalf("RestoreStockJSON: %v", err)
	}
	if !strings.Contains(out, `"tier":"standard"`) {
		t.Fatalf("output = %s", out)
	}
}

func TestErrorsAreJSONEnvelopes(t *testing.T) {
	m, err := NewManager(`{"host":"192.168.5.1"}`)
	if err != nil {
		t.Fatal(err)
	}
	// No deps installed: every workflow must fail cleanly with a JSON envelope.
	out, runErr := m.InspectJSON(nil)
	if runErr == nil {
		// Inspect is read-only and may succeed with an empty deps set; either
		// way the output must be valid JSON.
		if !strings.Contains(out, `"ok":`) {
			t.Fatalf("output = %s", out)
		}
		return
	}
	var env map[string]any
	if jsonErr := json.Unmarshal([]byte(out), &env); jsonErr != nil {
		t.Fatalf("error output is not JSON: %v (%s)", jsonErr, out)
	}
	if env["ok"] != false {
		t.Fatalf("error envelope = %s", out)
	}
}

func TestCancelIsSafeWithoutRun(t *testing.T) {
	m, err := NewManager("")
	if err != nil {
		t.Fatal(err)
	}
	m.Cancel() // must not panic
}

func TestListenerNilIsSafe(t *testing.T) {
	m, _, _, _ := newTestManager(t)
	if _, err := m.InspectJSON(nil); err != nil {
		t.Fatalf("InspectJSON(nil listener): %v", err)
	}
}

func TestNoSecretsInEnvelopes(t *testing.T) {
	m, _, _, _ := newTestManager(t)
	out, _ := m.InspectJSON(nil)
	if strings.Contains(out, "admin-pw") {
		t.Fatalf("envelope leaked the web password: %s", out)
	}
}

func TestLockUpgradeSwitchesJSON(t *testing.T) {
	m, tr, _, listener := newTestManager(t)
	out, err := m.LockUpgradeSwitchesJSON(listener)
	if err != nil {
		t.Fatalf("LockUpgradeSwitchesJSON: %v", err)
	}
	if !strings.Contains(out, `"ok":true`) || !strings.Contains(out, `"total":4`) {
		t.Fatalf("unexpected LockUpgradeSwitchesJSON output: %s", out)
	}
	if listener.count() == 0 {
		t.Fatal("no progress events emitted")
	}
	found := false
	for _, cmd := range tr.seen {
		if strings.Contains(cmd, "AutoUpgrade 0") {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("AutoUpgrade lock command did not run: %v", tr.seen)
	}
}

type stockTuningMobileTransport struct {
	*fakeTransport
	boardType string
	firmware  string
	journal   string
}

func (s *stockTuningMobileTransport) Run(ctx context.Context, command string) (string, string, int, error) {
	s.seen = append(s.seen, command)
	switch {
	case strings.Contains(command, "test -d "+workflow.ConfigDir):
		return "yes\n", "", 0, nil
	case strings.Contains(command, "softVersion"):
		return s.firmware + "\n", "", 0, nil
	case strings.Contains(command, "boardtype"):
		return s.boardType + "\n", "", 0, nil
	case strings.Contains(command, "stock-tuning-journal.json"):
		if s.journal != "" {
			return s.journal + "\n", "", 0, nil
		}
		return "", "", 1, nil
	default:
		return s.fakeTransport.Run(ctx, command)
	}
}

func TestAuthorizeAndRollbackStockTuningJSON(t *testing.T) {
	sr7410, ok := ztecfg.ProfileByID("sr7410")
	if !ok {
		t.Fatal("sr7410 profile missing")
	}
	xml := []byte(`<DB><Tbl name="TelnetCfg" RowCount="1"><Row No="0"><DM name="TS_Enable" val="0"/></Row></Tbl></DB>`)
	srBlob, err := ztecfg.Encode(xml, sr7410.Keys[0], sr7410.ChunkSize)
	if err != nil {
		t.Fatal(err)
	}

	cfg := Config{Host: "192.168.5.1", WebPassword: "admin-pw", WorkDir: t.TempDir()}
	rawCfg, _ := json.Marshal(cfg)
	m, err := NewManager(string(rawCfg))
	if err != nil {
		t.Fatal(err)
	}

	journalJSON := `{"schema_version":1,"firmware":"V1.0.0.7B4.8000","baseline":{"sysctl:/proc/sys/net/netfilter/nf_conntrack_max":{"kind":"sysctl","path":"/proc/sys/net/netfilter/nf_conntrack_max","orig_value":"65536","recorded_at":"2026-12-18T00:00:00Z"}},"entries":[]}`
	tr := &stockTuningMobileTransport{
		fakeTransport: newFakeTransport(),
		boardType:     "SR7410",
		firmware:      "V1.0.0.7B4.8000",
		journal:       journalJSON,
	}
	web := &fakeWeb{
		password: cfg.WebPassword,
		blob:     srBlob,
		model:    "ZXSLC SR7410",
		firmware: "V1.0.0.7B4.8000",
	}
	m.setDeps(workflow.Deps{
		NewWeb: func(req workflow.Request) workflow.WebAPI { return web },
		OpenSSH: func(ctx context.Context, req workflow.Request) (workflow.Transport, error) {
			return tr, nil
		},
		Probe: func(ctx context.Context, host string, port int, timeout time.Duration) bool {
			return port == workflow.WebPort
		},
	})

	// 1) Invalid JSON options rejected cleanly.
	if _, err := m.AuthorizeStockTuningJSON("{bad", nil); err == nil {
		t.Fatal("AuthorizeStockTuningJSON accepted invalid JSON")
	}
	if _, err := m.RollbackStockTuningJSON("{bad", nil); err == nil {
		t.Fatal("RollbackStockTuningJSON accepted invalid JSON")
	}

	// 2) Android gate rejects when external_exported=false.
	out, err := m.AuthorizeStockTuningJSON(`{"platform":"android","external_exported":false}`, nil)
	if err == nil || !strings.Contains(out, `"ok":false`) {
		t.Fatalf("expected android external-export rejection, got out=%s err=%v", out, err)
	}

	// 3) Android authorize succeeds when external_exported=true, auto-detects sr7410, and emits events.
	listener := &recordingListener{}
	out, err = m.AuthorizeStockTuningJSON(`{"platform":"android","external_exported":true}`, listener)
	if err != nil {
		t.Fatalf("AuthorizeStockTuningJSON: %v (out=%s)", err, out)
	}
	if !strings.Contains(out, `"ok":true`) || !strings.Contains(out, `"profile_id":"sr7410"`) || !strings.Contains(out, `"external_exported":true`) {
		t.Fatalf("unexpected AuthorizeStockTuningJSON output: %s", out)
	}
	if listener.count() == 0 {
		t.Fatal("expected progress events from AuthorizeStockTuningJSON")
	}

	// 4) Rollback dry-run previews baseline key without mutating sysctl.
	out, err = m.RollbackStockTuningJSON(`{"dry_run":true}`, nil)
	if err != nil {
		t.Fatalf("RollbackStockTuningJSON(dry_run): %v (out=%s)", err, out)
	}
	if !strings.Contains(out, `"dry_run":true`) || !strings.Contains(out, `nf_conntrack_max`) {
		t.Fatalf("unexpected RollbackStockTuningJSON(dry_run) output: %s", out)
	}

	// 5) Live rollback executes restore cleanly.
	out, err = m.RollbackStockTuningJSON(`{"dry_run":false}`, nil)
	if err != nil {
		t.Fatalf("RollbackStockTuningJSON(live): %v (out=%s)", err, out)
	}
	if !strings.Contains(out, `"ok":true`) || !strings.Contains(out, `"restored_count":1`) {
		t.Fatalf("unexpected RollbackStockTuningJSON(live) output: %s", out)
	}
}
