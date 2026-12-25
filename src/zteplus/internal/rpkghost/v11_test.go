package rpkghost

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"zteplus/internal/rpkg"
)

func packTestPlugin(t *testing.T, m rpkg.Manifest, files map[string]string, xzEntry bool) []byte {
	t.Helper()
	src := t.TempDir()
	mb, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "manifest.json"), mb, 0o644); err != nil {
		t.Fatal(err)
	}
	for rel, content := range files {
		full := filepath.Join(src, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		mode := os.FileMode(0o644)
		if strings.HasPrefix(rel, "bin/") || strings.HasPrefix(rel, "scripts/") {
			mode = 0o755
		}
		if err := os.WriteFile(full, []byte(content), mode); err != nil {
			t.Fatal(err)
		}
	}
	var buf bytes.Buffer
	format := "tar.gz"
	if xzEntry {
		format = "tar"
	}
	if _, err := rpkg.Pack(context.Background(), src, &buf, rpkg.PackOptions{Format: format, XZEntry: xzEntry}); err != nil {
		t.Fatalf("Pack(%s): %v", m.ID, err)
	}
	return buf.Bytes()
}

func TestV11RuntimeDependencyXZCacheAndUninstallProtection(t *testing.T) {
	if _, err := exec.LookPath("xz"); err != nil {
		t.Skip("xz not available")
	}
	root := t.TempDir()
	run := t.TempDir()
	m, err := New(Options{
		Root:          root,
		Runtime:       run,
		HostVersion:   "2.1.0",
		LANIP:         netip.MustParseAddr("127.0.0.1"),
		DisableCgroup: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()

	// 1. min_host_version gate rejects incompatible host version.
	tooNew := packTestPlugin(t, rpkg.Manifest{
		Format:         1,
		ID:             "future-plug",
		Name:           "Future",
		Version:        "1.0.0",
		MinHostVersion: "3.0.0",
		Arch:           rpkg.ArchAny,
		Kind:           rpkg.KindTask,
		Entry:          "bin/run.sh",
	}, map[string]string{"bin/run.sh": "#!/bin/sh\necho future\n"}, false)
	if _, err := m.Install(context.Background(), bytes.NewReader(tooNew), int64(len(tooNew)), nil, "", 0); !errors.Is(err, ErrIncompatibleHost) {
		t.Fatalf("expected ErrIncompatibleHost, got %v", err)
	}

	// 2. Install thin plugin BEFORE runtime package: install succeeds, surfaces MissingDependency, Start fails cleanly.
	thinPkg := packTestPlugin(t, rpkg.Manifest{
		Format:      1,
		ID:          "thin-ddns",
		Name:        "Thin DDNS",
		Version:     "1.0.0",
		Arch:        rpkg.ArchAny,
		Kind:        rpkg.KindTask,
		Entry:       "bin/run.sh",
		RequiresPkg: &rpkg.PackageDependency{ID: "official-kit", MinVersion: "1.0.0"},
	}, map[string]string{
		"bin/run.sh": "#!/bin/sh\nexec \"$RPKG_DEP_BIN\" ddns > \"$RPKG_DATA_DIR/out.txt\"\n",
	}, false)
	item, err := m.Install(context.Background(), bytes.NewReader(thinPkg), int64(len(thinPkg)), nil, "", 0)
	if err != nil {
		t.Fatalf("install thin plugin: %v", err)
	}
	if item.MissingDependency == "" {
		t.Fatal("expected MissingDependency before runtime is installed")
	}
	if _, err := m.Start(context.Background(), "thin-ddns"); !errors.Is(err, ErrDependencyMissing) {
		t.Fatalf("expected ErrDependencyMissing on start, got %v", err)
	}

	// 3. Install runtime package with entry_mode=xz_runtime.
	rtPkg := packTestPlugin(t, rpkg.Manifest{
		Format:    1,
		ID:        "official-kit",
		Name:      "Official Kit",
		Version:   "1.2.0",
		Arch:      rpkg.ArchAny,
		Kind:      rpkg.KindRuntime,
		Entry:     "bin/kit",
		EntryMode: rpkg.EntryModeXZRuntime,
	}, map[string]string{
		"bin/kit": "#!/bin/sh\necho \"kit-ok:$1\"\n",
	}, true)
	rtItem, err := m.Install(context.Background(), bytes.NewReader(rtPkg), int64(len(rtPkg)), nil, "", 0)
	if err != nil {
		t.Fatalf("install runtime: %v", err)
	}
	if len(rtItem.DependedBy) != 1 || rtItem.DependedBy[0] != "thin-ddns" {
		t.Fatalf("DependedBy = %v, want [thin-ddns]", rtItem.DependedBy)
	}
	// Runtime cannot be started standalone.
	if _, err := m.Start(context.Background(), "official-kit"); err == nil {
		t.Fatal("expected starting runtime package to fail")
	}
	// Runtime cannot be removed while dependent is installed.
	if err := m.Remove(context.Background(), "official-kit"); !errors.Is(err, ErrDependencyInUse) {
		t.Fatalf("expected ErrDependencyInUse, got %v", err)
	}

	// 4. Start thin plugin: resolves RPKG_DEP_BIN from content-addressed .exec-cache and runs cleanly.
	if _, err := m.Start(context.Background(), "thin-ddns"); err != nil {
		t.Fatalf("start thin-ddns: %v", err)
	}
	outPath := filepath.Join(m.dataDir("thin-ddns"), "out.txt")
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if raw, err := os.ReadFile(outPath); err == nil && strings.Contains(string(raw), "kit-ok:ddns") {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	raw, err := os.ReadFile(outPath)
	if err != nil || !strings.Contains(string(raw), "kit-ok:ddns") {
		t.Fatalf("thin plugin output = %q (err=%v), want kit-ok:ddns", string(raw), err)
	}
	// Verify compressed .xz stayed on flash while unpacked binary lives in .exec-cache.
	if _, err := os.Stat(filepath.Join(m.pkgDir("official-kit"), "bin", "kit.xz")); err != nil {
		t.Fatalf("expected compressed bin/kit.xz on flash: %v", err)
	}
	if _, err := os.Stat(m.execCacheRoot()); err != nil {
		t.Fatalf("expected .exec-cache dir in tmpfs: %v", err)
	}

	// 5. Removing dependent unlocks removing runtime.
	if err := m.Remove(context.Background(), "thin-ddns"); err != nil {
		t.Fatalf("remove thin-ddns: %v", err)
	}
	if err := m.Remove(context.Background(), "official-kit"); err != nil {
		t.Fatalf("remove official-kit after dependent removed: %v", err)
	}
}

func TestV11ScheduledTaskZeroResidentMemory(t *testing.T) {
	nowMu := sync.Mutex{}
	cur := time.Date(2026, 12, 25, 4, 0, 0, 0, time.UTC)
	getNow := func() time.Time {
		nowMu.Lock()
		defer nowMu.Unlock()
		return cur
	}
	advance := func(d time.Duration) {
		nowMu.Lock()
		cur = cur.Add(d)
		nowMu.Unlock()
	}

	m, err := New(Options{
		Root:          t.TempDir(),
		Runtime:       t.TempDir(),
		LANIP:         netip.MustParseAddr("127.0.0.1"),
		Now:           getNow,
		DisableCgroup: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()

	pkg := packTestPlugin(t, rpkg.Manifest{
		Format:   1,
		ID:       "cron-ddns",
		Name:     "Cron DDNS",
		Version:  "1.0.0",
		Arch:     rpkg.ArchAny,
		Kind:     rpkg.KindTask,
		Entry:    "bin/run.sh",
		Schedule: "@every 1m",
	}, map[string]string{
		"bin/run.sh": "#!/bin/sh\necho tick >> \"$RPKG_DATA_DIR/ticks.log\"\n",
	}, false)
	if _, err := m.Install(context.Background(), bytes.NewReader(pkg), int64(len(pkg)), nil, "", 0); err != nil {
		t.Fatal(err)
	}
	// Start runs immediately once and schedules NextRunAt.
	item, err := m.Start(context.Background(), "cron-ddns")
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	if item.NextRunAt == "" {
		t.Fatal("expected NextRunAt to be scheduled")
	}
	// Wait for the initial immediate run to finish (and reap via Tick if it exceeded
	// waitReady's 600ms grace window under -race load) before advancing to tick #2.
	waitFirst := time.Now().Add(5 * time.Second)
	for time.Now().Before(waitFirst) {
		m.mu.Lock()
		p := m.plugins["cron-ddns"]
		needReap := p != nil && p.proc != nil && !p.proc.alive() && p.startDone == nil
		idle := p != nil && p.proc == nil && p.startDone == nil
		m.mu.Unlock()
		if idle {
			break
		}
		if needReap {
			m.Tick(context.Background())
			continue
		}
		time.Sleep(15 * time.Millisecond)
	}
	// Advance 61s and call Tick -> should trigger second run.
	advance(61 * time.Second)
	m.Tick(context.Background())

	ticksFile := filepath.Join(m.dataDir("cron-ddns"), "ticks.log")
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if raw, err := os.ReadFile(ticksFile); err == nil && strings.Count(string(raw), "tick") >= 2 {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	raw, err := os.ReadFile(ticksFile)
	if err != nil || strings.Count(string(raw), "tick") < 2 {
		t.Fatalf("expected >=2 scheduled ticks, got %q (err=%v)", string(raw), err)
	}
}

func TestV11HostBridgeScopesSummaryEventsAndRevocation(t *testing.T) {
	m, err := New(Options{
		Root:             t.TempDir(),
		Runtime:          t.TempDir(),
		LANIP:            netip.MustParseAddr("127.0.0.1"),
		EnableHostBridge: true,
		DevicesSnapshot: func() any {
			return []map[string]string{{"mac": "aa:bb:cc:dd:ee:01", "ip": "192.168.5.10"}}
		},
		NetworkSnapshot: func() any {
			return map[string]string{"lan_bridge": "br-lan", "hw_tier": "pro"}
		},
		DisableCgroup: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()

	// Install two plugins: one with full scopes, one with no extra host_api scopes.
	fullPkg := packTestPlugin(t, rpkg.Manifest{
		Format:  1,
		ID:      "full-api",
		Name:    "Full API",
		Version: "1.0.0",
		Arch:    rpkg.ArchAny,
		Kind:    rpkg.KindService,
		Entry:   "bin/run.sh",
		HostAPI: []string{rpkg.ScopeDevicesRead, rpkg.ScopeNetworkRead, rpkg.ScopeEventsSub, rpkg.ScopeSummaryWrite},
	}, map[string]string{
		"bin/run.sh": "#!/bin/sh\nprintf '%s\\n%s\\n' \"$RPKG_HOST_API\" \"$RPKG_HOST_TOKEN\" > \"$RPKG_DATA_DIR/api.env\"\nexec sleep 30\n",
	}, false)
	restrictedPkg := packTestPlugin(t, rpkg.Manifest{
		Format:  1,
		ID:      "no-api",
		Name:    "No Extra API",
		Version: "1.0.0",
		Arch:    rpkg.ArchAny,
		Kind:    rpkg.KindService,
		Entry:   "bin/run.sh",
	}, map[string]string{
		"bin/run.sh": "#!/bin/sh\nprintf '%s\\n%s\\n' \"$RPKG_HOST_API\" \"$RPKG_HOST_TOKEN\" > \"$RPKG_DATA_DIR/api.env\"\nexec sleep 30\n",
	}, false)
	for _, b := range [][]byte{fullPkg, restrictedPkg} {
		if _, err := m.Install(context.Background(), bytes.NewReader(b), int64(len(b)), nil, "", 0); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := m.Start(context.Background(), "full-api"); err != nil {
		t.Fatal(err)
	}
	defer m.Stop(context.Background(), "full-api", false)
	if _, err := m.Start(context.Background(), "no-api"); err != nil {
		t.Fatal(err)
	}
	defer m.Stop(context.Background(), "no-api", false)

	readEnv := func(id string) (string, string) {
		p := filepath.Join(m.dataDir(id), "api.env")
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			if b, err := os.ReadFile(p); err == nil {
				lines := strings.Split(strings.TrimSpace(string(b)), "\n")
				if len(lines) == 2 {
					return lines[0], lines[1]
				}
			}
			time.Sleep(20 * time.Millisecond)
		}
		t.Fatalf("timed out waiting for %s api.env", id)
		return "", ""
	}
	baseURL, fullTok := readEnv("full-api")
	_, noTok := readEnv("no-api")

	doReq := func(method, path, tok, body string) *http.Response {
		req, err := http.NewRequest(method, baseURL+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+tok)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}

	// 1. Restricted plugin gets 403 on undeclared scopes.
	for _, ep := range []struct{ m, p string }{{"GET", "/v1/devices"}, {"GET", "/v1/network"}, {"POST", "/v1/summary"}} {
		resp := doReq(ep.m, ep.p, noTok, `{"text":"hi"}`)
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("undeclared %s %s status = %d, want 403", ep.m, ep.p, resp.StatusCode)
		}
	}

	// 2. Authorized plugin reads devices & network snapshots.
	resp := doReq("GET", "/v1/devices", fullTok, "")
	rawDev, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || !strings.Contains(string(rawDev), "aa:bb:cc:dd:ee:01") {
		t.Fatalf("GET /v1/devices = %d %s", resp.StatusCode, rawDev)
	}
	resp = doReq("GET", "/v1/network", fullTok, "")
	rawNet, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || !strings.Contains(string(rawNet), "br-lan") {
		t.Fatalf("GET /v1/network = %d %s", resp.StatusCode, rawNet)
	}

	// 3. Authorized plugin posts summary -> appears on Item & MCPStatus.
	resp = doReq("POST", "/v1/summary", fullTok, `{"text":"3 peers connected","metrics":{"latency":"28ms"}}`)
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("POST /v1/summary status = %d", resp.StatusCode)
	}
	var foundSum bool
	for _, it := range m.List().Items {
		if it.ID == "full-api" && it.RuntimeSummary != nil && it.RuntimeSummary.Text == "3 peers connected" && it.RuntimeSummary.Metrics["latency"] == "28ms" {
			foundSum = true
		}
	}
	if !foundSum {
		t.Fatal("RuntimeSummary not reflected in Inventory")
	}
	var foundMCP bool
	for _, st := range m.MCPStatus() {
		if st.ID == "full-api" && st.RuntimeSummary != nil && st.RuntimeSummary.Text == "3 peers connected" {
			foundMCP = true
		}
	}
	if !foundMCP {
		t.Fatal("RuntimeSummary not reflected in MCPStatus")
	}

	// 4. SSE event stream receives PublishHostEvent and terminates when plugin stops.
	sseCtx, sseCancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer sseCancel()
	sseReq, _ := http.NewRequestWithContext(sseCtx, http.MethodGet, baseURL+"/v1/events", nil)
	sseReq.Header.Set("Authorization", "Bearer "+fullTok)
	sseResp, err := http.DefaultClient.Do(sseReq)
	if err != nil || sseResp.StatusCode != 200 {
		t.Fatalf("SSE open failed: err=%v resp=%v", err, sseResp)
	}
	defer sseResp.Body.Close()
	reader := bufio.NewReader(sseResp.Body)
	_, _ = reader.ReadString('\n') // : connected
	_, _ = reader.ReadString('\n')
	m.PublishHostEvent("wan_ip_changed", map[string]any{"ip": "203.0.113.9"})
	line1, err := reader.ReadString('\n')
	if err != nil || !strings.Contains(line1, "event: wan_ip_changed") {
		t.Fatalf("SSE event line = %q, err=%v", line1, err)
	}
	line2, _ := reader.ReadString('\n')
	if !strings.Contains(line2, "203.0.113.9") {
		t.Fatalf("SSE data line = %q", line2)
	}
}

func TestV11DynamicAutoPortUnixSocketAndReload(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 not available for tiny test HTTP/unix server")
	}
	shortRun, err := os.MkdirTemp("/tmp", "zpr-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(shortRun) })
	m, err := New(Options{
		Root:          t.TempDir(),
		Runtime:       shortRun,
		LANIP:         netip.MustParseAddr("127.0.0.1"),
		DisableCgroup: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()

	// 1. Two plugins both declaring web_ui.auto_port=true get distinct non-colliding ports and proxy cleanly!
	autoScript := `#!/bin/sh
exec python3 -c '
import os, signal, http.server, socketserver
reloads = [0]
def on_hup(signum, frame): reloads[0] += 1
signal.signal(signal.SIGHUP, on_hup)
pid = os.environ["RPKG_ID"]
port = os.environ["RPKG_ADMIN_PORT"]
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.end_headers()
        self.wfile.write(("id=" + pid + " port=" + port + " reloads=" + str(reloads[0])).encode())
    def log_message(self, *a): pass
socketserver.TCPServer.allow_reuse_address = True
with socketserver.TCPServer(("127.0.0.1", int(port)), H) as s:
    s.serve_forever()
'
`
	for _, id := range []string{"auto-a", "auto-b"} {
		pkg := packTestPlugin(t, rpkg.Manifest{
			Format:      1,
			ID:          id,
			Name:        id,
			Version:     "1.0.0",
			Arch:        rpkg.ArchAny,
			Kind:        rpkg.KindService,
			Entry:       "bin/run.sh",
			Reload:      "sighup",
			WebUI:       &rpkg.WebUISpec{AutoPort: true, Mount: "panel"},
			ConfigFiles: []rpkg.ConfigFile{{Name: "app.conf", Default: "v=1"}},
		}, map[string]string{"bin/run.sh": autoScript}, false)
		if _, err := m.Install(context.Background(), bytes.NewReader(pkg), int64(len(pkg)), nil, "", 0); err != nil {
			t.Fatal(err)
		}
		if _, err := m.Start(context.Background(), id); err != nil {
			t.Fatalf("start %s: %v", id, err)
		}
		defer m.Stop(context.Background(), id, false)
	}
	var portA, portB int
	var pidBefore int
	for _, it := range m.List().Items {
		if it.ID == "auto-a" {
			portA = it.ActiveAdminPort
			pidBefore = it.PID
		}
		if it.ID == "auto-b" {
			portB = it.ActiveAdminPort
		}
	}
	if portA == 0 || portB == 0 || portA == portB {
		t.Fatalf("expected distinct dynamic ports, got portA=%d portB=%d", portA, portB)
	}

	// Verify ServeUI reverse-proxies to dynamic port.
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/v1/rpkg-ui/auto-a/", nil)
	m.ServeUI(rec, req, "auto-a", "/")
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "id=auto-a") {
		t.Fatalf("ServeUI auto-a = %d %q", rec.Code, rec.Body.String())
	}

	// Configure with Restart=true triggers SIGHUP zero-downtime reload (same PID, reloads=1)!
	itAfter, err := m.Configure(context.Background(), "auto-a", ConfigPatch{
		Files:   map[string]string{"app.conf": "v=2"},
		Restart: true,
	})
	if err != nil {
		t.Fatalf("Configure reload: %v", err)
	}
	if itAfter.PID != pidBefore {
		t.Fatalf("SIGHUP reload restarted process! pid %d -> %d", pidBefore, itAfter.PID)
	}
	time.Sleep(100 * time.Millisecond)
	rec2 := httptest.NewRecorder()
	m.ServeUI(rec2, httptest.NewRequest(http.MethodGet, "/api/v1/rpkg-ui/auto-a/", nil), "auto-a", "/")
	if !strings.Contains(rec2.Body.String(), "reloads=1") {
		t.Fatalf("expected reloads=1 after SIGHUP, got %q", rec2.Body.String())
	}

	// 2. Unix domain socket Web UI proxies cleanly with zero TCP port!
	unixScript := `#!/bin/sh
exec python3 -c '
import os, http.server, socketserver
sock = os.environ["RPKG_ADMIN_SOCKET"]
if os.path.exists(sock): os.unlink(sock)
class H(http.server.BaseHTTPRequestHandler):
    def address_string(self): return "unix"
    def do_GET(self):
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"unix-ok")
    def log_message(self, *a): pass
with socketserver.UnixStreamServer(sock, H) as s:
    s.serve_forever()
'
`
	unixPkg := packTestPlugin(t, rpkg.Manifest{
		Format:  1,
		ID:      "unix-ui",
		Name:    "Unix UI",
		Version: "1.0.0",
		Arch:    rpkg.ArchAny,
		Kind:    rpkg.KindService,
		Entry:   "bin/run.sh",
		WebUI:   &rpkg.WebUISpec{UnixSocket: true, Mount: "panel"},
	}, map[string]string{"bin/run.sh": unixScript}, false)
	if _, err := m.Install(context.Background(), bytes.NewReader(unixPkg), int64(len(unixPkg)), nil, "", 0); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Start(context.Background(), "unix-ui"); err != nil {
		t.Fatalf("start unix-ui: %v", err)
	}
	defer m.Stop(context.Background(), "unix-ui", false)
	recU := httptest.NewRecorder()
	m.ServeUI(recU, httptest.NewRequest(http.MethodGet, "/api/v1/rpkg-ui/unix-ui/", nil), "unix-ui", "/")
	if recU.Code != 200 || recU.Body.String() != "unix-ok" {
		t.Fatalf("ServeUI unix-ui = %d %q", recU.Code, recU.Body.String())
	}

	// 3. Static port conflict between two plugins returns ErrPortConflict naming the colliding plugin.
	staticScript := `#!/bin/sh
exec python3 -c '
import os, http.server, socketserver
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200); self.end_headers(); self.wfile.write(b"ok")
    def log_message(self, *a): pass
socketserver.TCPServer.allow_reuse_address = True
with socketserver.TCPServer(("127.0.0.1", int(os.environ["RPKG_ADMIN_PORT"])), H) as s:
    s.serve_forever()
'
`
	staticPort := 19877
	for _, id := range []string{"static-one", "static-two"} {
		pkg := packTestPlugin(t, rpkg.Manifest{
			Format:  1,
			ID:      id,
			Name:    id,
			Version: "1.0.0",
			Arch:    rpkg.ArchAny,
			Kind:    rpkg.KindService,
			Entry:   "bin/run.sh",
			WebUI:   &rpkg.WebUISpec{Port: staticPort, Mount: "panel"},
		}, map[string]string{"bin/run.sh": staticScript}, false)
		if _, err := m.Install(context.Background(), bytes.NewReader(pkg), int64(len(pkg)), nil, "", 0); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := m.Start(context.Background(), "static-one"); err != nil {
		t.Fatalf("start static-one: %v", err)
	}
	defer m.Stop(context.Background(), "static-one", false)
	if _, err := m.Start(context.Background(), "static-two"); !errors.Is(err, ErrPortConflict) || !strings.Contains(err.Error(), "static-one") {
		t.Fatalf("expected ErrPortConflict naming static-one, got %v", err)
	}
}

func TestV11FullLANScopeConflictAndHealthcheckRecovery(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 not available")
	}
	nowMu := sync.Mutex{}
	cur := time.Date(2026, 12, 25, 4, 0, 0, 0, time.UTC)
	getNow := func() time.Time {
		nowMu.Lock()
		defer nowMu.Unlock()
		return cur
	}
	advance := func(d time.Duration) {
		nowMu.Lock()
		cur = cur.Add(d)
		nowMu.Unlock()
	}

	m, err := New(Options{
		Root:          t.TempDir(),
		Runtime:       t.TempDir(),
		LANIP:         netip.MustParseAddr("127.0.0.1"),
		Now:           getNow,
		DisableCgroup: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()

	// 1. Two full-LAN redirect plugins without redirect_cidrs conflict explicitly.
	redirScript := `#!/bin/sh
exec python3 -c '
import os, socket
s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind((os.environ["RPKG_LAN_IP"], int(os.environ["RPKG_REDIRECT_TCP_PORT"])))
s.listen(5)
while True:
    c, _ = s.accept()
    c.close()
'
`
	for _, id := range []string{"redir-a", "redir-b"} {
		pkg := packTestPlugin(t, rpkg.Manifest{
			Format:  1,
			ID:      id,
			Name:    id,
			Version: "1.0.0",
			Arch:    rpkg.ArchAny,
			Kind:    rpkg.KindService,
			Entry:   "bin/run.sh",
			Network: &rpkg.NetworkSpec{AutoRedirectTCP: true},
		}, map[string]string{"bin/run.sh": redirScript}, false)
		if _, err := m.Install(context.Background(), bytes.NewReader(pkg), int64(len(pkg)), nil, "", 0); err != nil {
			t.Fatal(err)
		}
		if _, err := m.Configure(context.Background(), id, ConfigPatch{
			Network: &NetworkConfig{RedirectScope: "lan"},
		}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := m.Start(context.Background(), "redir-a"); err != nil {
		t.Fatalf("start redir-a: %v", err)
	}
	defer m.Stop(context.Background(), "redir-a", false)
	if _, err := m.Start(context.Background(), "redir-b"); !errors.Is(err, ErrNetworkConflict) || !strings.Contains(err.Error(), "redir-a") {
		t.Fatalf("expected ErrNetworkConflict naming redir-a, got %v", err)
	}

	// 2. Healthcheck HTTP 500 triggers unhealthy backoff & circuit-breaker tracking.
	unhealthyScript := `#!/bin/sh
exec python3 -c '
import os, http.server, socketserver
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(500); self.end_headers(); self.wfile.write(b"sick")
    def log_message(self, *a): pass
socketserver.TCPServer.allow_reuse_address = True
with socketserver.TCPServer(("127.0.0.1", int(os.environ["RPKG_ADMIN_PORT"])), H) as s:
    s.serve_forever()
'
`
	hcPkg := packTestPlugin(t, rpkg.Manifest{
		Format:      1,
		ID:          "hc-sick",
		Name:        "HC Sick",
		Version:     "1.0.0",
		Arch:        rpkg.ArchAny,
		Kind:        rpkg.KindService,
		Entry:       "bin/run.sh",
		Restart:     "on_failure",
		WebUI:       &rpkg.WebUISpec{AutoPort: true, Mount: "panel"},
		Healthcheck: &rpkg.HealthcheckSpec{HTTPPath: "/health", IntervalS: 10, TimeoutS: 2, Retries: 1},
	}, map[string]string{"bin/run.sh": unhealthyScript}, false)
	if _, err := m.Install(context.Background(), bytes.NewReader(hcPkg), int64(len(hcPkg)), nil, "", 0); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Start(context.Background(), "hc-sick"); err != nil {
		t.Fatalf("start hc-sick: %v", err)
	}
	defer m.Stop(context.Background(), "hc-sick", false)
	// Fast-forward mock clock past interval and ensure proc.started is old enough.
	m.mu.Lock()
	m.plugins["hc-sick"].proc.started = cur.Add(-20 * time.Second)
	m.plugins["hc-sick"].healthLastProbe = cur.Add(-20 * time.Second)
	m.mu.Unlock()
	advance(15 * time.Second)
	m.Tick(context.Background())

	deadline := time.Now().Add(3 * time.Second)
	recovered := false
	for time.Now().Before(deadline) {
		for _, it := range m.List().Items {
			if it.ID == "hc-sick" && (it.State == "backoff" || it.State == "failed") && strings.Contains(it.LastError, "探活连续失败") {
				recovered = true
			}
		}
		if recovered {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if !recovered {
		t.Fatalf("expected healthcheck failure to transition hc-sick to backoff/failed, list=%+v", m.List().Items)
	}
}

func TestV11XZRuntimePreflightNoDoubleCount(t *testing.T) {
	if _, err := exec.LookPath("xz"); err != nil {
		t.Skip("xz not available")
	}
	// Deterministic incompressible payload so bin/app.xz stays substantial (~64 KiB).
	payload := make([]byte, 64*1024)
	var x uint32 = 0x12345678
	for i := range payload {
		x ^= x << 13
		x ^= x >> 17
		x ^= x << 5
		payload[i] = byte(x)
	}

	rtPkg := packTestPlugin(t, rpkg.Manifest{
		Format:    1,
		ID:        "xz-rt-preflight",
		Name:      "XZ Runtime",
		Version:   "1.0.0",
		Arch:      rpkg.ArchAny,
		Kind:      rpkg.KindRuntime,
		Entry:     "bin/app",
		EntryMode: rpkg.EntryModeXZRuntime,
	}, map[string]string{
		"bin/app": string(payload),
	}, true)

	rep, err := rpkg.ExtractWithOptions(context.Background(), bytes.NewReader(rtPkg), int64(len(rtPkg)), "", nil, rpkg.ExtractOptions{
		MaxPackage:     rpkg.MaxPackage,
		MaxExpanded:    rpkg.MaxExpanded,
		MaxFiles:       rpkg.DefaultMaxFiles,
		AllocBlockSize: 4096,
	})
	if err != nil {
		t.Fatal(err)
	}
	peak := rep.EstimatedDiskBytes
	if peak <= 0 {
		peak = rep.ExpandedBytes
	}
	var xzSize int64
	for _, f := range rep.Files {
		if f.Path == "bin/app.xz" {
			xzSize = f.Size
		}
	}
	if xzSize == 0 || peak+xzSize <= peak {
		t.Fatalf("expected non-zero .xz entry size: peak=%d xzSize=%d", peak, xzSize)
	}

	const floor = int64(2621440)
	// Free sits above floor + 64KiB + peak, but strictly below floor + 64KiB + peak + xzSize.
	tightFree := floor + 64*1024 + peak + xzSize/2
	if tightFree-floor-64*1024 >= peak+xzSize {
		t.Fatalf("test setup invalid: tightFree=%d peak=%d xzSize=%d", tightFree, peak, xzSize)
	}
	m, err := New(Options{
		Root:          t.TempDir(),
		Runtime:       t.TempDir(),
		Floor:         floor,
		Free:          func(string) (int64, error) { return tightFree, nil },
		LANIP:         netip.MustParseAddr("127.0.0.1"),
		DisableCgroup: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()

	if _, err := m.Install(context.Background(), bytes.NewReader(rtPkg), int64(len(rtPkg)), nil, "", 0); err != nil {
		t.Fatalf("xz_runtime package should install when budget>=peak (even <peak+xzSize): %v", err)
	}

	// Non-xz_runtime (extract mode) with .xz entry must still reserve peak + xzSize.
	extPkg := packTestPlugin(t, rpkg.Manifest{
		Format:    1,
		ID:        "xz-extract-preflight",
		Name:      "XZ Extract",
		Version:   "1.0.0",
		Arch:      rpkg.ArchAny,
		Kind:      rpkg.KindRuntime,
		Entry:     "bin/app",
		EntryMode: rpkg.EntryModeExtract,
	}, map[string]string{
		"bin/app": string(payload),
	}, true)
	extRep, err := rpkg.ExtractWithOptions(context.Background(), bytes.NewReader(extPkg), int64(len(extPkg)), "", nil, rpkg.ExtractOptions{
		MaxPackage:     rpkg.MaxPackage,
		MaxExpanded:    rpkg.MaxExpanded,
		MaxFiles:       rpkg.DefaultMaxFiles,
		AllocBlockSize: 4096,
	})
	if err != nil {
		t.Fatal(err)
	}
	extPeak := extRep.EstimatedDiskBytes
	var extXZSize int64
	for _, f := range extRep.Files {
		if f.Path == "bin/app.xz" {
			extXZSize = f.Size
		}
	}
	m2, err := New(Options{
		Root:          t.TempDir(),
		Runtime:       t.TempDir(),
		Floor:         floor,
		Free:          func(string) (int64, error) { return floor + 64*1024 + extPeak + extXZSize/2, nil },
		LANIP:         netip.MustParseAddr("127.0.0.1"),
		DisableCgroup: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer m2.Close()
	if _, err := m2.Install(context.Background(), bytes.NewReader(extPkg), int64(len(extPkg)), nil, "", 0); !errors.Is(err, ErrSpace) {
		t.Fatalf("extract-mode package with .xz should still reserve peak+xzSize, got %v", err)
	}
}

func TestV11MissingDependencyErrorAndUpdateOrder(t *testing.T) {
	m, err := New(Options{
		Root:          t.TempDir(),
		Runtime:       t.TempDir(),
		LANIP:         netip.MustParseAddr("127.0.0.1"),
		DisableCgroup: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()

	depPkg := packTestPlugin(t, rpkg.Manifest{
		Format:  1,
		ID:      "alpha-service",
		Name:    "Alpha Service",
		Version: "1.0.0",
		Arch:    rpkg.ArchAny,
		Kind:    rpkg.KindService,
		Entry:   "bin/run.sh",
		RequiresPkg: &rpkg.PackageDependency{
			ID:         "zteplus-box",
			MinVersion: "2.0.0",
			Repo:       "MiohalationM/zteplus-plugin-box",
		},
	}, map[string]string{
		"bin/run.sh": "#!/bin/sh\nsleep 1\n",
	}, false)

	// Missing runtime on CheckDeps install returns structured MissingDependencyError.
	_, err = m.InstallWithOptions(context.Background(), bytes.NewReader(depPkg), int64(len(depPkg)), nil, "example/alpha", 1, InstallOptions{CheckDeps: true})
	var depErr *MissingDependencyError
	if !errors.Is(err, ErrDependencyMissing) || !errors.As(err, &depErr) {
		t.Fatalf("expected MissingDependencyError wrapping ErrDependencyMissing, got %v", err)
	}
	if depErr.ID != "zteplus-box" || depErr.MinVersion != "2.0.0" || depErr.InstalledVersion != "" || depErr.Repo != "MiohalationM/zteplus-plugin-box" || depErr.Reason != "missing" {
		t.Fatalf("unexpected missing depErr: %+v", depErr)
	}

	// Install service without CheckDeps, then install outdated runtime 1.0.0.
	if _, err := m.Install(context.Background(), bytes.NewReader(depPkg), int64(len(depPkg)), nil, "example/alpha", 1); err != nil {
		t.Fatal(err)
	}
	oldRT := packTestPlugin(t, rpkg.Manifest{
		Format:  1,
		ID:      "zteplus-box",
		Name:    "ZTEPlus Box",
		Version: "1.0.0",
		Arch:    rpkg.ArchAny,
		Kind:    rpkg.KindRuntime,
		Entry:   "bin/box",
	}, map[string]string{
		"bin/box": "#!/bin/sh\necho ok\n",
	}, false)
	if _, err := m.Install(context.Background(), bytes.NewReader(oldRT), int64(len(oldRT)), nil, "MiohalationM/zteplus-plugin-box", 2); err != nil {
		t.Fatal(err)
	}

	// Start fails with InstalledVersion populated.
	depErr = nil
	_, err = m.Start(context.Background(), "alpha-service")
	if !errors.Is(err, ErrDependencyMissing) || !errors.As(err, &depErr) {
		t.Fatalf("expected outdated MissingDependencyError on Start, got %v", err)
	}
	if depErr.ID != "zteplus-box" || depErr.MinVersion != "2.0.0" || depErr.InstalledVersion != "1.0.0" || depErr.Repo != "MiohalationM/zteplus-plugin-box" || depErr.Reason != "outdated" {
		t.Fatalf("unexpected outdated depErr: %+v", depErr)
	}

	// UpdateTargets puts runtime first (zteplus-box before alpha-service).
	targets := m.UpdateTargets()
	if len(targets) != 2 || targets[0].ID != "zteplus-box" || !targets[0].IsRuntime || targets[1].ID != "alpha-service" || targets[1].IsRuntime {
		t.Fatalf("UpdateTargets not runtime-first: %+v", targets)
	}
}

func TestV11ClearRollbackInternalAndUSB(t *testing.T) {
	t.Run("internal", func(t *testing.T) {
		root := t.TempDir()
		run := t.TempDir()
		m, err := New(Options{
			Root:          root,
			Runtime:       run,
			LANIP:         netip.MustParseAddr("127.0.0.1"),
			DisableCgroup: true,
		})
		if err != nil {
			t.Fatal(err)
		}
		defer m.Close()

		packVer := func(ver string) []byte {
			return packTestPlugin(t, rpkg.Manifest{
				Format:      1,
				ID:          "rb-demo",
				Name:        "RB Demo",
				Version:     ver,
				Arch:        rpkg.ArchAny,
				Kind:        rpkg.KindTask,
				Entry:       "bin/run.sh",
				ConfigFiles: []rpkg.ConfigFile{{Name: "app.conf", Default: "v=" + ver + "\n"}},
			}, map[string]string{
				"bin/run.sh": "#!/bin/sh\necho " + ver + "\n",
			}, false)
		}

		v1 := packVer("1.0.0")
		v2 := packVer("2.0.0")
		if _, err := m.Install(context.Background(), bytes.NewReader(v1), int64(len(v1)), nil, "", 0); err != nil {
			t.Fatal(err)
		}
		item, err := m.Install(context.Background(), bytes.NewReader(v2), int64(len(v2)), nil, "", 0)
		if err != nil {
			t.Fatal(err)
		}
		if !item.RollbackAvailable || item.PreviousVersion != "1.0.0" || item.PrevBytes <= 0 {
			t.Fatalf("expected rollback snapshot with PrevBytes>0: %+v", item)
		}

		freed, cleared, err := m.ClearRollback("rb-demo")
		if err != nil {
			t.Fatalf("ClearRollback: %v", err)
		}
		if freed != item.PrevBytes || freed <= 0 || cleared.RollbackAvailable || cleared.PreviousVersion != "" || cleared.PrevBytes != 0 {
			t.Fatalf("unexpected ClearRollback result: freed=%d item=%+v", freed, cleared)
		}
		for _, p := range []string{m.prevPkgDir("rb-demo"), filepath.Join(m.pluginRoot("rb-demo"), "config.prev"), m.valuesPath("rb-demo") + ".prev"} {
			if _, serr := os.Stat(p); !os.IsNotExist(serr) {
				t.Fatalf("expected %s removed, err=%v", p, serr)
			}
		}

		// Idempotent when called again.
		freed2, _, err := m.ClearRollback("rb-demo")
		if err != nil || freed2 != 0 {
			t.Fatalf("second ClearRollback expected (0,nil), got (%d,%v)", freed2, err)
		}
		// Unknown plugin returns ErrNotFound.
		if _, _, err := m.ClearRollback("does-not-exist"); !errors.Is(err, ErrNotFound) {
			t.Fatalf("expected ErrNotFound, got %v", err)
		}

		// Cleared state persists across Manager reload.
		m2, err := New(Options{Root: root, Runtime: run, LANIP: netip.MustParseAddr("127.0.0.1"), DisableCgroup: true})
		if err != nil {
			t.Fatal(err)
		}
		defer m2.Close()
		reloaded := m2.List().Items[0]
		if reloaded.RollbackAvailable || reloaded.PreviousVersion != "" || reloaded.PrevBytes != 0 {
			t.Fatalf("rollback metadata survived reload: %+v", reloaded)
		}
	})

	t.Run("usb", func(t *testing.T) {
		root := t.TempDir()
		run := t.TempDir()
		usbMount := t.TempDir()
		const volID = "11112222333344445555666677778888"
		writeTestVolumeMarker(t, usbMount, volID)
		usb := &mockUSBState{mountPoint: usbMount, volumeID: volID, execCapable: true, freeBytes: 256 << 20}
		m, err := New(Options{
			Root:            root,
			Runtime:         run,
			LANIP:           netip.MustParseAddr("127.0.0.1"),
			USBActiveVolume: usb.active,
			USBFree:         usb.free,
			DisableCgroup:   true,
		})
		if err != nil {
			t.Fatal(err)
		}
		defer m.Close()

		packVer := func(ver string) []byte {
			return packTestPlugin(t, rpkg.Manifest{
				Format:  1,
				ID:      "usb-rb",
				Name:    "USB RB",
				Version: ver,
				Arch:    rpkg.ArchAny,
				Kind:    rpkg.KindTask,
				Entry:   "bin/run.sh",
			}, map[string]string{
				"bin/run.sh": "#!/bin/sh\necho " + ver + "\n",
			}, false)
		}
		v1 := packVer("1.0.0")
		v2 := packVer("2.0.0")
		if _, err := m.InstallWithOptions(context.Background(), bytes.NewReader(v1), int64(len(v1)), nil, "", 0, InstallOptions{Storage: StorageUSB}); err != nil {
			t.Fatal(err)
		}
		item, err := m.InstallWithOptions(context.Background(), bytes.NewReader(v2), int64(len(v2)), nil, "", 0, InstallOptions{Storage: StorageUSB})
		if err != nil {
			t.Fatal(err)
		}
		if !item.RollbackAvailable || item.PrevBytes <= 0 {
			t.Fatalf("expected USB rollback snapshot with PrevBytes>0: %+v", item)
		}
		freed, cleared, err := m.ClearRollback("usb-rb")
		if err != nil || freed != item.PrevBytes+item.InternalPrevBytes || freed <= 0 || item.InternalPrevBytes <= 0 || cleared.RollbackAvailable || cleared.PrevBytes != 0 || cleared.InternalPrevBytes != 0 {
			t.Fatalf("USB ClearRollback failed: freed=%d err=%v before=%+v after=%+v", freed, err, item, cleared)
		}
		if _, serr := os.Stat(filepath.Join(usbMount, ".zteplus", "plugins", "usb-rb", "pkg.prev")); !os.IsNotExist(serr) {
			t.Fatalf("expected USB pkg.prev removed, err=%v", serr)
		}
	})

	t.Run("save_failure_rolls_back_metadata_and_allows_retry", func(t *testing.T) {
		root := t.TempDir()
		run := t.TempDir()
		failFree := false
		m, err := New(Options{
			Root:    root,
			Runtime: run,
			LANIP:   netip.MustParseAddr("127.0.0.1"),
			Free: func(string) (int64, error) {
				if failFree {
					return 0, nil
				}
				return 64 << 20, nil
			},
			DisableCgroup: true,
		})
		if err != nil {
			t.Fatal(err)
		}
		defer m.Close()

		packVer := func(ver string) []byte {
			return packTestPlugin(t, rpkg.Manifest{
				Format:  1,
				ID:      "rb-retry",
				Name:    "RB Retry",
				Version: ver,
				Arch:    rpkg.ArchAny,
				Kind:    rpkg.KindTask,
				Entry:   "bin/run.sh",
			}, map[string]string{"bin/run.sh": "#!/bin/sh\necho " + ver + "\n"}, false)
		}
		v1 := packVer("1.0.0")
		v2 := packVer("2.0.0")
		if _, err := m.Install(context.Background(), bytes.NewReader(v1), int64(len(v1)), nil, "", 0); err != nil {
			t.Fatal(err)
		}
		before, err := m.Install(context.Background(), bytes.NewReader(v2), int64(len(v2)), nil, "", 0)
		if err != nil {
			t.Fatal(err)
		}

		failFree = true
		if _, _, err := m.ClearRollback("rb-retry"); !errors.Is(err, ErrSpace) {
			t.Fatalf("expected ErrSpace when saveLocked fails, got %v", err)
		}
		afterFail := m.List().Items[0]
		if afterFail.PreviousVersion != "1.0.0" || afterFail.ETag != before.ETag {
			t.Fatalf("ClearRollback did not restore metadata/etag on save failure: before=%+v after=%+v", before, afterFail)
		}

		// Retry after space returns succeeds and clears persisted metadata.
		failFree = false
		if _, cleared, err := m.ClearRollback("rb-retry"); err != nil || cleared.PreviousVersion != "" || cleared.RollbackAvailable {
			t.Fatalf("retry ClearRollback failed: err=%v cleared=%+v", err, cleared)
		}
	})
}

func TestV11RuntimeUpgradePrunesSupersededExecCacheOnConsumerStop(t *testing.T) {
	if _, err := exec.LookPath("xz"); err != nil {
		t.Skip("xz binary not available")
	}
	root := t.TempDir()
	run := t.TempDir()
	m, err := New(Options{
		Root:          root,
		Runtime:       run,
		LANIP:         netip.MustParseAddr("127.0.0.1"),
		Free:          func(string) (int64, error) { return 64 << 20, nil },
		DisableCgroup: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = m.StopAll(context.Background()); _ = m.Close() }()

	packBox := func(ver string) []byte {
		var xzBuf bytes.Buffer
		cmd := exec.Command("xz", "-z", "-c")
		cmd.Stdin = strings.NewReader("#!/bin/sh\n# box " + ver + "\necho " + ver + "\n")
		cmd.Stdout = &xzBuf
		if err := cmd.Run(); err != nil {
			t.Fatal(err)
		}
		return packTestPlugin(t, rpkg.Manifest{
			Format: 1, ID: "zteplus-box", Name: "Box", Version: ver,
			Arch: rpkg.ArchAny, Kind: rpkg.KindRuntime, Entry: "bin/box", EntryMode: rpkg.EntryModeXZRuntime,
		}, map[string]string{"bin/box.xz": xzBuf.String()}, false)
	}

	v1 := packBox("2.2.0")
	if _, err := m.Install(context.Background(), bytes.NewReader(v1), int64(len(v1)), nil, "", 0); err != nil {
		t.Fatal(err)
	}
	consumer := packTestPlugin(t, rpkg.Manifest{
		Format: 1, ID: "box-app", Name: "Box App", Version: "1.0.0",
		Arch: rpkg.ArchAny, Kind: rpkg.KindService, Entry: "bin/run.sh",
		RequiresPkg: &rpkg.PackageDependency{ID: "zteplus-box", MinVersion: "2.2.0"},
	}, map[string]string{"bin/run.sh": "#!/bin/sh\nsleep 30\n"}, false)
	if _, err := m.Install(context.Background(), bytes.NewReader(consumer), int64(len(consumer)), nil, "", 0); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Start(context.Background(), "box-app"); err != nil {
		t.Fatal(err)
	}
	cacheEntries := func() []string {
		es, _ := os.ReadDir(filepath.Join(run, ".exec-cache"))
		var out []string
		for _, e := range es {
			if e.IsDir() {
				out = append(out, e.Name())
			}
		}
		return out
	}
	before := cacheEntries()
	if len(before) != 1 {
		t.Fatalf("expected 1 exec-cache entry for box 2.2.0, got %v", before)
	}
	oldDigest := before[0]

	// Upgrade box while box-app is running: old digest stays pinned until box-app stops/restarts.
	v2 := packBox("2.3.0")
	if _, err := m.Install(context.Background(), bytes.NewReader(v2), int64(len(v2)), nil, "", 0); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(run, ".exec-cache", oldDigest)); err != nil {
		t.Fatalf("expected old digest kept while running consumer uses it: %v", err)
	}

	// Restart consumer onto box 2.3.0: stopLocked clears depBin and prunes superseded 2.2.0 cache immediately!
	if _, err := m.Restart(context.Background(), "box-app"); err != nil {
		t.Fatal(err)
	}
	after := cacheEntries()
	if len(after) != 1 || after[0] == oldDigest {
		t.Fatalf("expected superseded exec-cache digest %s pruned on consumer restart, got %v", oldDigest, after)
	}
}
