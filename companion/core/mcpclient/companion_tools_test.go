package mcpclient

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"zteplus-companion/core/workflow"
	"zteplus-companion/core/ztecfg"
)

func encodeTestStockConfig(t *testing.T) []byte {
	t.Helper()
	xml := []byte(`<DB>
<Tbl name="PortControl" RowCount="1">
<Row No="0"><DM name="ServName" val="TELNET"/><DM name="ServIPMode" val="0"/></Row>
</Tbl>
<Tbl name="TelnetCfg" RowCount="1">
<Row No="0"><DM name="TS_Enable" val="0"/><DM name="Lan_Enable" val="0"/><DM name="Wan_Enable" val="0"/><DM name="TS_Port" val="23"/><DM name="TS_UName" val="root"/><DM name="TS_UPwd" val=""/></Row>
</Tbl>
</DB>
`)
	blob, err := ztecfg.Encode(xml, ztecfg.DefaultProfiles()[0].Keys[0], 65536)
	if err != nil {
		t.Fatalf("encode stock config: %v", err)
	}
	return blob
}

func seedVerifiedBackup(t *testing.T, workDir, name string, blob []byte) string {
	t.Helper()
	bdir := filepath.Join(workDir, "backups", name)
	if err := os.MkdirAll(bdir, 0o700); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(bdir, "config.bin")
	if err := os.WriteFile(cfgPath, blob, 0o600); err != nil {
		t.Fatal(err)
	}
	sum, sz, err := workflow.FileDigest(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := workflow.WriteManifest(bdir, workflow.Manifest{
		CreatedAt: time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC),
		Host:      "192.168.5.1",
		ProfileID: "be5100",
		Model:     "BE5100 (ZXSLC SR7100)",
		Firmware:  "V1.0.0.4B8.8000",
		Files:     []workflow.ManifestEntry{{Path: "config.bin", Size: sz, SHA256: sum}},
	}); err != nil {
		t.Fatal(err)
	}
	return cfgPath
}

func TestServeStdioOfflineCompanionOnlyMode(t *testing.T) {
	// Point client at a closed server so router MCP is completely unreachable.
	closedSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	closedURL := closedSrv.URL
	closedSrv.Close()

	workDir := t.TempDir()
	profDir := t.TempDir()
	stockBlob := encodeTestStockConfig(t)
	seedVerifiedBackup(t, workDir, "20261216-120000-stock", stockBlob)

	var transportCalled atomic.Bool
	tools := CompanionTools(CompanionToolConfig{
		WorkDir:    workDir,
		ProfileDir: profDir,
		Deps: func(workflow.Request) workflow.Deps {
			return workflow.Deps{
				NewWeb: func(workflow.Request) workflow.WebAPI {
					transportCalled.Store(true)
					return nil
				},
				OpenSSH: func(context.Context, workflow.Request) (workflow.Transport, error) {
					transportCalled.Store(true)
					return nil, errors.New("should not connect on dry_run")
				},
			}
		},
	})

	c := &Client{EndpointURL: closedURL, Token: "tok"}
	in := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"ping"}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/list","params":{}}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"companion_backups_list","arguments":{}}}`,
		`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"companion_restore_stock","arguments":{"tier":"full","confirm_full":true,"restore_config_bin":true,"config_bin_path":"20261216-120000-stock","dry_run":true}}}`,
		`{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"router_status","arguments":{}}}`,
	}, "\n") + "\n"

	var stdout, stderr bytes.Buffer
	err := ServeStdioWithOptions(context.Background(), c, StdioOptions{
		LocalTools:    tools,
		ServerName:    "zteplus-companion",
		ServerVersion: "1.0.0",
		ProbeTimeout:  time.Second,
	}, strings.NewReader(in), &stdout, &stderr)
	if err != nil {
		t.Fatalf("ServeStdioWithOptions offline: %v", err)
	}

	lines := strings.Split(strings.TrimSpace(stdout.String()), "\n")
	if len(lines) != 6 {
		t.Fatalf("got %d stdout lines, want 6 (notification suppressed):\n%s\nstderr:\n%s", len(lines), stdout.String(), stderr.String())
	}

	// 1) initialize succeeded locally with offline note.
	var r1 struct {
		ID     int              `json:"id"`
		Result InitializeResult `json:"result"`
	}
	if err := json.Unmarshal([]byte(lines[0]), &r1); err != nil {
		t.Fatalf("unmarshal initialize: %v (%s)", err, lines[0])
	}
	if r1.ID != 1 || r1.Result.ServerInfo.Name != "zteplus-companion" || !strings.Contains(r1.Result.Instructions, "companion-only") {
		t.Fatalf("unexpected offline initialize: %+v", r1)
	}

	// 2) ping succeeded locally.
	if !strings.Contains(lines[1], `"id":2`) || !strings.Contains(lines[1], `"result":{}`) {
		t.Fatalf("unexpected offline ping: %s", lines[1])
	}

	// 3) tools/list returned all 5 companion_* tools with offline note.
	var r3 struct {
		ID     int `json:"id"`
		Result struct {
			Tools []Tool `json:"tools"`
		} `json:"result"`
	}
	if err := json.Unmarshal([]byte(lines[2]), &r3); err != nil {
		t.Fatalf("unmarshal tools/list: %v (%s)", err, lines[2])
	}
	if len(r3.Result.Tools) != len(CompanionToolNames) {
		t.Fatalf("offline tool count = %d, want %d", len(r3.Result.Tools), len(CompanionToolNames))
	}
	gotNames := map[string]Tool{}
	for _, tool := range r3.Result.Tools {
		gotNames[tool.Name] = tool
		if !strings.Contains(tool.Description, "unreachable") {
			t.Errorf("offline tool %s missing offline note in description: %q", tool.Name, tool.Description)
		}
	}
	for _, want := range CompanionToolNames {
		if _, ok := gotNames[want]; !ok {
			t.Errorf("missing expected local tool %q", want)
		}
	}
	if !gotNames["companion_backups_list"].IsReadOnly() || !gotNames["companion_inspect"].IsReadOnly() {
		t.Fatal("companion_backups_list and companion_inspect must have ReadOnlyHint=true")
	}
	if gotNames["companion_install"].IsReadOnly() || gotNames["companion_restore_stock"].IsReadOnly() {
		t.Fatal("write companion tools must not have ReadOnlyHint=true")
	}

	// 4) companion_backups_list returned the seeded verified backup.
	var r4 struct {
		ID     int            `json:"id"`
		Result CallToolResult `json:"result"`
	}
	if err := json.Unmarshal([]byte(lines[3]), &r4); err != nil || r4.Result.IsError {
		t.Fatalf("companion_backups_list failed: err=%v raw=%s", err, lines[3])
	}
	var bkOut struct {
		Count   int `json:"count"`
		Backups []struct {
			DirName  string `json:"dir_name"`
			Model    string `json:"model"`
			Firmware string `json:"firmware"`
			Verified bool   `json:"verified"`
			Size     int64  `json:"size"`
		} `json:"backups"`
	}
	if err := json.Unmarshal([]byte(extractToolText(r4.Result.Content)), &bkOut); err != nil {
		t.Fatalf("parse backups list text: %v", err)
	}
	if bkOut.Count != 1 || bkOut.Backups[0].DirName != "20261216-120000-stock" || !bkOut.Backups[0].Verified || bkOut.Backups[0].Firmware != "V1.0.0.4B8.8000" {
		t.Fatalf("unexpected companion_backups_list result: %+v", bkOut)
	}

	// 5) companion_restore_stock(dry_run=true) verified the backup without touching router!
	var r5 struct {
		ID     int            `json:"id"`
		Result CallToolResult `json:"result"`
	}
	if err := json.Unmarshal([]byte(lines[4]), &r5); err != nil || r5.Result.IsError {
		t.Fatalf("companion_restore_stock dry_run failed: err=%v raw=%s", err, lines[4])
	}
	if transportCalled.Load() {
		t.Fatal("companion_restore_stock(dry_run=true) touched a router transport")
	}
	var dryOut struct {
		DryRun           bool     `json:"dry_run"`
		Tier             string   `json:"tier"`
		BackupVerified   bool     `json:"backup_verified"`
		ManifestVerified bool     `json:"manifest_verified"`
		PlannedSteps     []string `json:"planned_steps"`
	}
	if err := json.Unmarshal([]byte(extractToolText(r5.Result.Content)), &dryOut); err != nil {
		t.Fatalf("parse dry_run output: %v", err)
	}
	if !dryOut.DryRun || dryOut.Tier != "full" || !dryOut.BackupVerified || !dryOut.ManifestVerified || len(dryOut.PlannedSteps) < 6 {
		t.Fatalf("unexpected dry_run output: %+v", dryOut)
	}

	// 6) Calling remote router tool while offline returns graceful error envelope with id=6.
	var r6 struct {
		ID    int `json:"id"`
		Error struct {
			Code    int            `json:"code"`
			Message string         `json:"message"`
			Data    map[string]any `json:"data"`
		} `json:"error"`
	}
	if err := json.Unmarshal([]byte(lines[5]), &r6); err != nil {
		t.Fatalf("unmarshal remote offline error: %v (%s)", err, lines[5])
	}
	if r6.ID != 6 || r6.Error.Code == 0 || r6.Error.Data["router_offline"] != true || !strings.Contains(r6.Error.Message, "companion_inspect") {
		t.Fatalf("unexpected remote offline error envelope: %+v", r6)
	}
}

func TestServeStdioOnlineMergedMode(t *testing.T) {
	var remoteCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodDelete {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		raw, _ := io.ReadAll(r.Body)
		var req struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
			Params json.RawMessage `json:"params"`
		}
		_ = json.Unmarshal(raw, &req)
		if len(req.ID) == 0 {
			w.WriteHeader(http.StatusAccepted)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch req.Method {
		case "initialize":
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":` + string(req.ID) + `,"result":{"protocolVersion":"2025-03-26","serverInfo":{"name":"zteplus-router","version":"1.0.0"}}}`))
		case "tools/list":
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":` + string(req.ID) + `,"result":{"tools":[{"name":"router_status","description":"Router health","annotations":{"readOnlyHint":true}},{"name":"config_push","description":"Apply config","annotations":{"readOnlyHint":false}}]}}`))
		case "tools/call":
			remoteCalls.Add(1)
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":` + string(req.ID) + `,"result":{"content":[{"type":"text","text":"{\"mode\":\"hybrid\"}"}]}}`))
		}
	}))
	defer srv.Close()

	workDir := t.TempDir()
	seedVerifiedBackup(t, workDir, "20261216-120000-stock", encodeTestStockConfig(t))

	c := &Client{EndpointURL: srv.URL, Token: "tok", HTTPClient: srv.Client()}
	tools := CompanionTools(CompanionToolConfig{WorkDir: workDir, ProfileDir: t.TempDir()})

	in := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"router_status","arguments":{}}}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"companion_backups_list","arguments":{}}}`,
	}, "\n") + "\n"

	var stdout, stderr bytes.Buffer
	err := ServeStdioWithOptions(context.Background(), c, StdioOptions{
		LocalTools: tools,
	}, strings.NewReader(in), &stdout, &stderr)
	if err != nil {
		t.Fatalf("ServeStdioWithOptions online: %v", err)
	}

	lines := strings.Split(strings.TrimSpace(stdout.String()), "\n")
	if len(lines) != 4 {
		t.Fatalf("got %d lines, want 4:\n%s", len(lines), stdout.String())
	}
	if !strings.Contains(lines[0], "zteplus-router") || !strings.Contains(lines[0], "companion_*") {
		t.Fatalf("online initialize should preserve serverInfo and add companion hint: %s", lines[0])
	}

	var listResp struct {
		Result struct {
			Tools []Tool `json:"tools"`
		} `json:"result"`
	}
	if err := json.Unmarshal([]byte(lines[1]), &listResp); err != nil {
		t.Fatal(err)
	}
	if len(listResp.Result.Tools) != 2+len(CompanionToolNames) {
		t.Fatalf("merged tool count = %d, want %d", len(listResp.Result.Tools), 2+len(CompanionToolNames))
	}
	// Online mode must NOT append the offline unreachable suffix.
	for _, tool := range listResp.Result.Tools {
		if strings.Contains(tool.Description, "currently unreachable") {
			t.Errorf("online tool %s unexpectedly contains offline note", tool.Name)
		}
	}

	// router_status hit the remote mock once; companion_backups_list ran locally without hitting remote.
	if remoteCalls.Load() != 1 {
		t.Fatalf("remote tools/call count = %d, want 1", remoteCalls.Load())
	}
	if !strings.Contains(lines[2], "hybrid") || !strings.Contains(lines[3], "20261216-120000-stock") {
		t.Fatalf("unexpected call outputs:\n%s\n%s", lines[2], lines[3])
	}
}

type fakeMCPWeb struct {
	password string
	blob     []byte
}

func (w *fakeMCPWeb) Login(_ context.Context, pw string) error {
	if pw != w.password {
		return errors.New("wrong password")
	}
	return nil
}
func (w *fakeMCPWeb) DeviceInfo(context.Context) (workflow.WebDeviceInfo, error) {
	return workflow.WebDeviceInfo{Model: "ZXSLC SR7100", Firmware: "V1.0.0.4B8.8000"}, nil
}
func (w *fakeMCPWeb) DownloadConfig(context.Context) ([]byte, error) {
	return append([]byte(nil), w.blob...), nil
}
func (w *fakeMCPWeb) UploadConfig(context.Context, []byte) error             { return nil }
func (w *fakeMCPWeb) WaitForReboot(context.Context, int, func(string)) error { return nil }
func (w *fakeMCPWeb) CloseIdleConnections()                                  {}

type fakeMCPShell struct{}

func (fakeMCPShell) Run(_ context.Context, cmd string) (string, string, int, error) {
	switch {
	case strings.Contains(cmd, "softVersion"):
		return "V1.0.0.4B8.8000\n", "", 0, nil
	case strings.Contains(cmd, "bad_blocks"):
		return "0\n", "", 0, nil
	case strings.HasPrefix(cmd, "df -k"):
		return "Filesystem 1K-blocks Used Available Use% Mounted on\n/dev/mtd7 30720 10240 20480 33% /Plugin\n", "", 0, nil
	case strings.HasPrefix(cmd, "if [ -s ") && strings.Contains(cmd, "echo absent"):
		return "absent\n", "", 0, nil
	case strings.HasPrefix(cmd, "test -e "), strings.HasPrefix(cmd, "test -d "):
		return "no\n", "", 0, nil
	case strings.HasPrefix(cmd, "sendcmd 1 DB p PluginInfo"):
		return "<Tbl name=\"PluginInfo\" RowCount=\"1\">\n<Row No=\"0\"><DM name=\"ID\" val=\"uu\"/></Row>\n</Tbl>\n", "", 0, nil
	case strings.HasPrefix(cmd, "rc=0; if n=$(iptables -t nat -S"):
		return "iptables=0\nip6tables=0\npkg=0\napp=0\nmount=0\n", "", 0, nil
	}
	return "", "", 0, nil
}
func (fakeMCPShell) UploadBytes(context.Context, string, []byte, uint32) error { return nil }
func (fakeMCPShell) DownloadBytes(context.Context, string) ([]byte, error)     { return nil, nil }
func (fakeMCPShell) Close() error                                              { return nil }

func TestCompanionToolsInspectBackupAndDryRunValidation(t *testing.T) {
	workDir := t.TempDir()
	blob := encodeTestStockConfig(t)

	tools := CompanionTools(CompanionToolConfig{
		WorkDir:    workDir,
		ProfileDir: t.TempDir(),
		Deps: func(workflow.Request) workflow.Deps {
			return workflow.Deps{
				NewWeb: func(workflow.Request) workflow.WebAPI {
					return &fakeMCPWeb{password: "secret-pw", blob: blob}
				},
				OpenSSH: func(context.Context, workflow.Request) (workflow.Transport, error) {
					return fakeMCPShell{}, nil
				},
				Probe: func(context.Context, string, int, time.Duration) bool { return false },
				Sleep: func(context.Context, time.Duration) error { return nil },
			}
		},
	})
	byName := map[string]LocalTool{}
	for _, lt := range tools {
		byName[lt.Definition.Name] = lt
	}

	// 1) companion_inspect
	inspVal, err := byName["companion_inspect"].Handler(context.Background(), json.RawMessage(`{"host":"192.168.5.1","web_password":"secret-pw"}`))
	if err != nil {
		t.Fatalf("companion_inspect: %v", err)
	}
	inspRes := inspVal.(*workflow.InspectResult)
	if !inspRes.WebOK || !inspRes.SSH.Authenticated || inspRes.Firmware != "V1.0.0.4B8.8000" {
		t.Fatalf("unexpected inspect result: %+v", inspRes)
	}

	// 2) companion_backup_stock creates a verified backup visible to companion_backups_list
	bkVal, err := byName["companion_backup_stock"].Handler(context.Background(), json.RawMessage(`{"web_password":"secret-pw"}`))
	if err != nil {
		t.Fatalf("companion_backup_stock: %v", err)
	}
	bkRes := bkVal.(*workflow.BackupResult)
	if !bkRes.Verified || bkRes.Bytes != len(blob) {
		t.Fatalf("unexpected backup result: %+v", bkRes)
	}

	listVal, err := byName["companion_backups_list"].Handler(context.Background(), nil)
	if err != nil {
		t.Fatalf("companion_backups_list: %v", err)
	}
	listMap := listVal.(map[string]any)
	if listMap["count"].(int) != 1 {
		t.Fatalf("expected 1 backup after companion_backup_stock, got %+v", listMap)
	}

	// 3) companion_restore_stock(dry_run=true) rejects corrupt config.bin
	badBin := filepath.Join(workDir, "corrupt.bin")
	if err := os.WriteFile(badBin, []byte("not-a-valid-ztecfg"), 0o600); err != nil {
		t.Fatal(err)
	}
	badArgs, _ := json.Marshal(map[string]any{
		"tier":               "full",
		"confirm_full":       true,
		"restore_config_bin": true,
		"config_bin_path":    badBin,
		"dry_run":            true,
	})
	if _, err := byName["companion_restore_stock"].Handler(context.Background(), badArgs); err == nil {
		t.Fatal("dry_run accepted a corrupt config.bin")
	}

	// 4) companion_install runs cleanly and redacts ha_token from returned JSON
	daemonPath := filepath.Join(workDir, "zteplus.xz")
	corePath := filepath.Join(workDir, "meow-rs.xz")
	if err := os.WriteFile(daemonPath, []byte("\xfd7zXZ\x00daemon"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(corePath, []byte("\xfd7zXZ\x00core"), 0o600); err != nil {
		t.Fatal(err)
	}
	started := false
	installTools := CompanionTools(CompanionToolConfig{
		WorkDir:    workDir,
		ProfileDir: t.TempDir(),
		Deps: func(workflow.Request) workflow.Deps {
			return workflow.Deps{
				NewWeb: func(workflow.Request) workflow.WebAPI {
					return &fakeMCPWeb{password: "secret-pw", blob: blob}
				},
				OpenSSH: func(context.Context, workflow.Request) (workflow.Transport, error) {
					return &hookMCPShell{onStart: func() { started = true }}, nil
				},
				Probe: func(_ context.Context, _ string, port int, _ time.Duration) bool {
					return port == workflow.ConsolePort && started
				},
				Sleep: func(context.Context, time.Duration) error { return nil },
			}
		},
	})
	var installTool LocalTool
	for _, lt := range installTools {
		if lt.Definition.Name == "companion_install" {
			installTool = lt
		}
	}
	installArgs, _ := json.Marshal(map[string]any{
		"web_password": "secret-pw",
		"zteplus_xz":   daemonPath,
		"core_xz":      corePath,
	})
	instVal, err := installTool.Handler(context.Background(), installArgs)
	if err != nil {
		t.Fatalf("companion_install: %v", err)
	}
	instJSON, _ := json.Marshal(instVal)
	var instMap map[string]any
	if err := json.Unmarshal(instJSON, &instMap); err != nil {
		t.Fatal(err)
	}
	if instMap["installed"] != true || instMap["ha_token_set"] != true {
		t.Fatalf("unexpected companion_install result: %s", string(instJSON))
	}
	if _, leaked := instMap["ha_token"]; leaked {
		t.Fatalf("companion_install leaked ha_token into AI output: %s", string(instJSON))
	}

	// 5) companion_restore_stock(tier=standard) succeeds against fake shell
	restVal, err := byName["companion_restore_stock"].Handler(context.Background(), json.RawMessage(`{"tier":"standard"}`))
	if err != nil {
		t.Fatalf("companion_restore_stock(standard): %v", err)
	}
	restRes := restVal.(*workflow.RestoreResult)
	if !restRes.SSHKept || restRes.Tier != workflow.RestoreStandard {
		t.Fatalf("unexpected restore result: %+v", restRes)
	}
}

type hookMCPShell struct {
	fakeMCPShell
	files    map[string][]byte
	addedRow bool
	onStart  func()
}

func (h *hookMCPShell) UploadBytes(_ context.Context, remotePath string, data []byte, _ uint32) error {
	if h.files == nil {
		h.files = map[string][]byte{}
	}
	h.files[remotePath] = append([]byte(nil), data...)
	return nil
}

func (h *hookMCPShell) Run(ctx context.Context, cmd string) (string, string, int, error) {
	if strings.Contains(cmd, "sha256sum") {
		bestPath := ""
		var bestData []byte
		for p, data := range h.files {
			if strings.Contains(cmd, "'"+p+"'") && len(p) > len(bestPath) {
				bestPath = p
				bestData = data
			}
		}
		if bestPath != "" {
			sum := sha256.Sum256(bestData)
			return hex.EncodeToString(sum[:]) + "  " + bestPath + "\n", "", 0, nil
		}
		return "", "", 1, nil
	}
	if cmd == "sendcmd 1 DB addr PluginInfo" {
		h.addedRow = true
		return "", "", 0, nil
	}
	if strings.HasPrefix(cmd, "sendcmd 1 DB p PluginInfo") {
		if h.addedRow {
			return "<Tbl name=\"PluginInfo\" RowCount=\"2\">\n" +
				"<Row No=\"0\"><DM name=\"ID\" val=\"uu\"/></Row>\n" +
				"<Row No=\"1\"></Row>\n" +
				"</Tbl>\n", "", 0, nil
		}
		return "<Tbl name=\"PluginInfo\" RowCount=\"1\">\n<Row No=\"0\"><DM name=\"ID\" val=\"uu\"/></Row>\n</Tbl>\n", "", 0, nil
	}
	if strings.Contains(cmd, workflow.AppDir+"/start.sh") && h.onStart != nil {
		h.onStart()
	}
	return h.fakeMCPShell.Run(ctx, cmd)
}

type restoreSSHMCPShell struct {
	removedSSH32 bool
}

func (s *restoreSSHMCPShell) Run(_ context.Context, cmd string) (string, string, int, error) {
	switch {
	case strings.HasPrefix(cmd, "sendcmd 1 DB p PluginInfo"):
		return "<Tbl name=\"PluginInfo\" RowCount=\"1\">\n" +
			"<Row No=\"0\"><DM name=\"ID\" val=\"ssh32\"/><DM name=\"StartCMD\" val=\"/bin/sh /apps/apps/ssh32/start.sh\"/></Row>\n" +
			"</Tbl>\n", "", 0, nil
	case strings.HasPrefix(cmd, "rc=0; if n=$(iptables -t nat -S"):
		return "iptables=0\nip6tables=0\npkg=0\napp=0\nmount=0\n", "", 0, nil
	case strings.Contains(cmd, "rm -rf "+workflow.SSH32Dir):
		s.removedSSH32 = true
		return "", "", 0, nil
	default:
		return "", "", 0, nil
	}
}
func (*restoreSSHMCPShell) UploadBytes(context.Context, string, []byte, uint32) error { return nil }
func (*restoreSSHMCPShell) DownloadBytes(context.Context, string) ([]byte, error) {
	return nil, errors.New("not found")
}
func (*restoreSSHMCPShell) Close() error { return nil }

func TestCompanionRestoreStockDeletePreExistingSSH(t *testing.T) {
	// 1) Schema exposes delete_pre_existing_ssh.
	var restoreTool LocalTool
	for _, lt := range CompanionTools(CompanionToolConfig{WorkDir: t.TempDir(), ProfileDir: t.TempDir()}) {
		if lt.Definition.Name == "companion_restore_stock" {
			restoreTool = lt
		}
	}
	if !strings.Contains(string(restoreTool.Definition.InputSchema), `"delete_pre_existing_ssh"`) {
		t.Fatalf("companion_restore_stock schema missing delete_pre_existing_ssh: %s", string(restoreTool.Definition.InputSchema))
	}

	// 2) Dry run preview reflects delete_pre_existing_ssh.
	prevVal, err := restoreTool.Handler(context.Background(), json.RawMessage(`{"tier":"full","confirm_full":true,"delete_pre_existing_ssh":true,"dry_run":true}`))
	if err != nil {
		t.Fatalf("dry_run preview: %v", err)
	}
	prevMap := prevVal.(map[string]any)
	if prevMap["delete_pre_existing_ssh"] != true {
		t.Fatalf("dry_run preview did not echo delete_pre_existing_ssh=true: %+v", prevMap)
	}

	// 3) Live execution preserves unknown ssh32 by default and deletes it when explicitly requested.
	for _, tc := range []struct {
		name        string
		args        string
		wantSSHKept bool
		wantRemoved bool
	}{
		{
			name:        "default_false_preserves_unknown_ssh32",
			args:        `{"tier":"full","confirm_full":true}`,
			wantSSHKept: true,
			wantRemoved: false,
		},
		{
			name:        "explicit_true_deletes_unknown_ssh32",
			args:        `{"tier":"full","confirm_full":true,"delete_pre_existing_ssh":true}`,
			wantSSHKept: false,
			wantRemoved: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sh := &restoreSSHMCPShell{}
			var tool LocalTool
			for _, lt := range CompanionTools(CompanionToolConfig{
				WorkDir:    t.TempDir(),
				ProfileDir: t.TempDir(),
				Deps: func(workflow.Request) workflow.Deps {
					return workflow.Deps{
						OpenSSH: func(context.Context, workflow.Request) (workflow.Transport, error) { return sh, nil },
						Probe:   func(context.Context, string, int, time.Duration) bool { return false },
						Sleep:   func(context.Context, time.Duration) error { return nil },
					}
				},
			}) {
				if lt.Definition.Name == "companion_restore_stock" {
					tool = lt
				}
			}
			val, err := tool.Handler(context.Background(), json.RawMessage(tc.args))
			if err != nil {
				t.Fatalf("companion_restore_stock: %v", err)
			}
			res := val.(*workflow.RestoreResult)
			if res.SSHKept != tc.wantSSHKept || sh.removedSSH32 != tc.wantRemoved {
				t.Fatalf("SSHKept=%v (want %v) removedSSH32=%v (want %v)",
					res.SSHKept, tc.wantSSHKept, sh.removedSSH32, tc.wantRemoved)
			}
		})
	}
}

type fakeSR7410MCPWeb struct {
	password string
	blob     []byte
}

func (w *fakeSR7410MCPWeb) Login(_ context.Context, pw string) error {
	if pw != w.password {
		return errors.New("wrong password")
	}
	return nil
}
func (w *fakeSR7410MCPWeb) DeviceInfo(context.Context) (workflow.WebDeviceInfo, error) {
	return workflow.WebDeviceInfo{Model: "ZXSLC SR7410", Firmware: "V1.0.0.7B4.8000"}, nil
}
func (w *fakeSR7410MCPWeb) DownloadConfig(context.Context) ([]byte, error) {
	return append([]byte(nil), w.blob...), nil
}
func (w *fakeSR7410MCPWeb) UploadConfig(context.Context, []byte) error             { return nil }
func (w *fakeSR7410MCPWeb) WaitForReboot(context.Context, int, func(string)) error { return nil }
func (w *fakeSR7410MCPWeb) CloseIdleConnections()                                  {}

type fakeSR7410MCPShell struct{ fakeMCPShell }

func (s fakeSR7410MCPShell) Run(ctx context.Context, cmd string) (string, string, int, error) {
	switch {
	case strings.Contains(cmd, "softVersion"):
		return "V1.0.0.7B4.8000\n", "", 0, nil
	case strings.Contains(cmd, "boardtype"):
		return "SR7410\n", "", 0, nil
	default:
		return s.fakeMCPShell.Run(ctx, cmd)
	}
}

func TestCompanionToolsSR7410AutoDetectProfile(t *testing.T) {
	sr7410, ok := ztecfg.ProfileByID("sr7410")
	if !ok {
		t.Fatal("sr7410 profile missing")
	}
	xml := []byte(`<DB><Tbl name="TelnetCfg" RowCount="1"><Row No="0"><DM name="TS_Enable" val="0"/></Row></Tbl></DB>`)
	blob, err := ztecfg.Encode(xml, sr7410.Keys[0], sr7410.ChunkSize)
	if err != nil {
		t.Fatal(err)
	}
	workDir := t.TempDir()
	tools := CompanionTools(CompanionToolConfig{
		WorkDir:    workDir,
		ProfileDir: t.TempDir(),
		Deps: func(workflow.Request) workflow.Deps {
			return workflow.Deps{
				NewWeb: func(workflow.Request) workflow.WebAPI {
					return &fakeSR7410MCPWeb{password: "secret-pw", blob: blob}
				},
				OpenSSH: func(context.Context, workflow.Request) (workflow.Transport, error) {
					return fakeSR7410MCPShell{}, nil
				},
				Probe: func(context.Context, string, int, time.Duration) bool { return false },
				Sleep: func(context.Context, time.Duration) error { return nil },
			}
		},
	})
	byName := map[string]LocalTool{}
	for _, lt := range tools {
		byName[lt.Definition.Name] = lt
	}

	// Calling companion_inspect without profile_id must auto-detect sr7410 (not force be5100).
	inspVal, err := byName["companion_inspect"].Handler(context.Background(), json.RawMessage(`{"web_password":"secret-pw"}`))
	if err != nil {
		t.Fatalf("companion_inspect sr7410: %v", err)
	}
	inspRes := inspVal.(*workflow.InspectResult)
	if inspRes.ProfileID != "sr7410" || inspRes.Firmware != "V1.0.0.7B4.8000" {
		t.Fatalf("expected auto-detected sr7410 inspect result, got profile=%q fw=%q model=%q", inspRes.ProfileID, inspRes.Firmware, inspRes.Model)
	}

	// Calling companion_backup_stock without profile_id must also detect sr7410 and stamp it in the backup.
	bkVal, err := byName["companion_backup_stock"].Handler(context.Background(), json.RawMessage(`{"web_password":"secret-pw"}`))
	if err != nil {
		t.Fatalf("companion_backup_stock sr7410: %v", err)
	}
	bkRes := bkVal.(*workflow.BackupResult)
	if bkRes.ProfileID != "sr7410" || !bkRes.Verified {
		t.Fatalf("expected sr7410 verified backup, got %+v", bkRes)
	}
}

type rollbackStockMCPShell struct {
	journal string
	cmds    []string
}

func (s *rollbackStockMCPShell) Run(_ context.Context, cmd string) (string, string, int, error) {
	s.cmds = append(s.cmds, cmd)
	switch {
	case strings.Contains(cmd, "cat '"+workflow.StockTuningJournalPath+"'"):
		return s.journal, "", 0, nil
	case strings.HasPrefix(cmd, "df -k"):
		return "Filesystem 1K-blocks Used Available Use% Mounted on\n/dev/ubi 40960 10240 30720 25% /Plugin\n", "", 0, nil
	default:
		return "", "", 0, nil
	}
}
func (*rollbackStockMCPShell) UploadBytes(context.Context, string, []byte, uint32) error { return nil }
func (*rollbackStockMCPShell) DownloadBytes(context.Context, string) ([]byte, error) {
	return nil, errors.New("not found")
}
func (*rollbackStockMCPShell) Close() error { return nil }

func TestCompanionRollbackStockTuningCompatibilityAndWorkDirKeyResolution(t *testing.T) {
	workDir := t.TempDir()
	keyDir := filepath.Join(workDir, "keys")
	if err := os.MkdirAll(keyDir, 0o700); err != nil {
		t.Fatal(err)
	}
	expectedKey := filepath.Join(keyDir, "zteplus_ed25519")
	if err := os.WriteFile(expectedKey, []byte("-----BEGIN OPENSSH PRIVATE KEY-----\ntest\n-----END OPENSSH PRIVATE KEY-----\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	sh := &rollbackStockMCPShell{
		journal: `{"schema_version":1,"firmware":"V1.0.0.7B4.8000","baseline":{"sysfs:/sys/class/net/br0/queues/rx-0/rps_cpus":{"kind":"sysfs","path":"/sys/class/net/br0/queues/rx-0/rps_cpus","orig_value":"0"}}}`,
	}
	var seenKey string
	tools := CompanionTools(CompanionToolConfig{
		ProfileDir: t.TempDir(),
		Deps: func(req workflow.Request) workflow.Deps {
			seenKey = req.SSHKeyPath
			return workflow.Deps{
				OpenSSH: func(context.Context, workflow.Request) (workflow.Transport, error) { return sh, nil },
				Probe:   func(context.Context, string, int, time.Duration) bool { return false },
			}
		},
	})
	var rbTool LocalTool
	for _, lt := range tools {
		if lt.Definition.Name == "companion_rollback_stock_tuning" {
			rbTool = lt
		}
	}
	if rbTool.Handler == nil {
		t.Fatal("companion_rollback_stock_tuning tool not registered")
	}

	// Default dry_run=true previews without mutating and resolves key inside work_dir.
	dryArgs, _ := json.Marshal(map[string]any{"host": "192.168.5.1", "work_dir": workDir})
	dryVal, err := rbTool.Handler(context.Background(), dryArgs)
	if err != nil {
		t.Fatalf("companion_rollback_stock_tuning(default dry_run): %v", err)
	}
	dryRes := dryVal.(*workflow.RollbackStockTuningResult)
	if !dryRes.DryRun || dryRes.RestoredCount != 1 || len(dryRes.ChangedItems) != 1 || dryRes.ChangedItems[0] != "内核网络参数" {
		t.Fatalf("unexpected dry_run result: %+v", dryRes)
	}
	if seenKey != expectedKey {
		t.Fatalf("resolved SSHKeyPath = %q, want %q", seenKey, expectedKey)
	}

	// Live dry_run=false restores rps_cpus over SSH even while :9099 is down.
	liveArgs, _ := json.Marshal(map[string]any{"host": "192.168.5.1", "work_dir": workDir, "dry_run": false})
	liveVal, err := rbTool.Handler(context.Background(), liveArgs)
	if err != nil {
		t.Fatalf("companion_rollback_stock_tuning(live): %v", err)
	}
	liveRes := liveVal.(*workflow.RollbackStockTuningResult)
	if liveRes.DryRun || liveRes.RestoredCount != 1 || len(liveRes.Warnings) != 0 {
		t.Fatalf("unexpected live rollback result: %+v", liveRes)
	}
	if !strings.Contains(strings.Join(sh.cmds, "\n"), "rps_cpus") {
		t.Fatalf("expected rps_cpus restore command, got %v", sh.cmds)
	}
}
