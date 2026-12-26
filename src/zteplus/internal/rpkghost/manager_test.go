package rpkghost

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"zteplus/internal/rpkg"
	"zteplus/internal/util"
)

type fakeNetHook struct {
	mu       sync.Mutex
	dns      map[string]int
	redirect map[string][2]int
}

func (f *fakeNetHook) AttachPluginDNS(id string, port int, scope string, devices []string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.dns == nil {
		f.dns = map[string]int{}
	}
	f.dns[id] = port
	return nil
}
func (f *fakeNetHook) DetachPluginDNS(id string) {
	f.mu.Lock()
	delete(f.dns, id)
	f.mu.Unlock()
}
func (f *fakeNetHook) PluginDNSStats(id string) (bool, uint64, uint64) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.dns[id] > 0, 12, 1
}
func (f *fakeNetHook) AttachPluginRedirect(_ context.Context, id string, tcpPort, udpPort int, scope string, macs, cidrs []string) (string, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.redirect == nil {
		f.redirect = map[string][2]int{}
	}
	f.redirect[id] = [2]int{tcpPort, udpPort}
	return "ZTEPLUS_PLUG_" + strings.ToUpper(id), false, nil
}
func (f *fakeNetHook) DetachPluginRedirect(_ context.Context, id string) error {
	f.mu.Lock()
	delete(f.redirect, id)
	f.mu.Unlock()
	return nil
}
func (f *fakeNetHook) PluginRedirectState(id string) (bool, string, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if p := f.redirect[id]; p[0] > 0 || p[1] > 0 {
		return true, "ZTEPLUS_PLUG_" + strings.ToUpper(id), false
	}
	return false, "", false
}

// Only the live child may advertise readiness. A broken upgrade exits before exec.
func TestPluginListenerHelper(t *testing.T) {
	if os.Getenv("RPKG_TEST_TCP") == "" {
		return
	}
	tcp, err := net.Listen("tcp", os.Getenv("RPKG_TEST_TCP"))
	if err != nil {
		t.Fatal(err)
	}
	defer tcp.Close()
	udp, err := net.ListenPacket("udp", os.Getenv("RPKG_TEST_UDP"))
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	var b [512]byte
	for {
		n, addr, err := udp.ReadFrom(b[:])
		if err != nil {
			return
		}
		b[2] |= 128
		_, _ = udp.WriteTo(b[:n], addr)
	}
}

func buildShellPluginPkg(t *testing.T, id, version, entryScript string) []byte {
	t.Helper()
	src := t.TempDir()
	tcp, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcp.Close()
	udp, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	entryScript += "\nexport RPKG_TEST_TCP=" + tcp.Addr().String() + " RPKG_TEST_UDP=" + udp.LocalAddr().String() + "\nexec '" + strings.ReplaceAll(exe, "'", "'\\''") + "' -test.run=^TestPluginListenerHelper$\n"
	manifest := `{
  "format": 1,
  "id": "` + id + `",
  "name": "Test ` + id + `",
  "version": "` + version + `",
  "arch": "any",
  "kind": "service",
  "entry": "bin/run.sh",
  "config_files": [{"name": "config.yaml", "default": "mode: rule\n"}],
  "network": {"dns_port": ` + strconv.Itoa(udp.LocalAddr().(*net.UDPAddr).Port) + `, "redirect_tcp_port": ` + strconv.Itoa(tcp.Addr().(*net.TCPAddr).Port) + `},
  "web_ui": {"static_dir": "web", "mount": "menu"},
  "actions": [{"id": "ping", "label": "Ping", "command": "bin/ping.sh"}]
}`
	files := map[string]string{
		"manifest.json":  manifest,
		"ui-schema.json": `{"fields":[{"key":"secret_key","label":"Secret","type":"secret"}]}`,
		"bin/run.sh":     entryScript,
		"bin/ping.sh":    "#!/bin/sh\necho pong-ok\n",
		"web/index.html": "<h1>Hello Plugin</h1>",
	}
	for rel, body := range files {
		p := filepath.Join(src, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	var out bytes.Buffer
	if _, err := rpkg.Pack(context.Background(), src, &out, rpkg.PackOptions{Format: "tar.gz"}); err != nil {
		t.Fatalf("pack: %v", err)
	}
	return out.Bytes()
}

func TestFullLifecycleSimultaneousNetworkHooksLogsRollbackAndAutostart(t *testing.T) {
	root := t.TempDir()
	runDir := t.TempDir()
	netHook := &fakeNetHook{}
	newMgr := func() *Manager {
		m, err := New(Options{
			Root: root, Runtime: runDir, Floor: 1024, MemoryCapMB: 64,
			LANIP:   netip.MustParseAddr("127.0.0.1"),
			Free:    func(string) (int64, error) { return 50 << 20, nil },
			Network: netHook, DisableCgroup: true,
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { m.StopAll(context.Background()) })
		return m
	}

	m := newMgr()
	pkgV1 := buildShellPluginPkg(t, "proxy-demo", "1.0.0", "#!/bin/sh\necho \"started data=$RPKG_DATA_DIR\"\ntouch \"$RPKG_DATA_DIR/persisted.txt\"\n")
	item, err := m.Install(context.Background(), bytes.NewReader(pkgV1), int64(len(pkgV1)), nil, "", 0)
	if err != nil {
		t.Fatalf("install v1: %v", err)
	}
	files, err := m.ConfigFiles(item.ID)
	if err != nil || item.ConfigFiles != nil || item.SignatureStatus != rpkg.SigUnsigned || files["config.yaml"] != "mode: rule\n" {
		t.Fatalf("unexpected item after install: %+v", item)
	}

	// Configure BOTH DNS + REDIRECT simultaneously, raw config file, secret, and autostart!
	tr := true
	item, err = m.Configure(context.Background(), "proxy-demo", ConfigPatch{
		Values:    map[string]any{"secret_key": "my-token"},
		Files:     map[string]string{"config.yaml": "mode: global\n"},
		Autostart: &tr,
		Network:   &NetworkConfig{DNSScope: "lan", RedirectScope: "lan"},
	})
	if err != nil {
		t.Fatalf("configure: %v", err)
	}
	files, err = m.ConfigFiles(item.ID)
	if err != nil || item.Config["secret_key"] != "" || len(item.SecretSet) != 1 || files["config.yaml"] != "mode: global\n" {
		t.Fatalf("unexpected config state: %+v", item)
	}

	// Start plugin -> verify BOTH DNS and REDIRECT hooks active, writable /data, real logs!
	item, err = m.Start(context.Background(), "proxy-demo")
	if err != nil {
		t.Fatalf("start: %v", err)
	}
	if !item.Running || !item.NetworkStatus.DNSActive || !item.NetworkStatus.RedirectActive {
		t.Fatalf("expected running + BOTH dns & redirect active, got: %+v", item)
	}
	persisted := filepath.Join(root, "proxy-demo", "data", "persisted.txt")
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(persisted); err == nil {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if _, err := os.Stat(persisted); err != nil {
		t.Fatalf("expected writable persistent RPKG_DATA_DIR: %v", err)
	}
	logs, err := m.Logs("proxy-demo")
	if err != nil || !strings.Contains(logs, "started data=") {
		t.Fatalf("expected live stdout logs, got %q (%v)", logs, err)
	}

	// Custom action button.
	actRes, err := m.RunAction(context.Background(), "proxy-demo", "ping")
	if err != nil || !actRes.OK || !strings.Contains(actRes.Output, "pong-ok") {
		t.Fatalf("action failed: %+v %v", actRes, err)
	}

	// Static Web UI serving.
	rr := httptest.NewRecorder()
	m.ServeUI(rr, httptest.NewRequest(http.MethodGet, "/api/v1/rpkg/proxy-demo/ui/", nil), "proxy-demo", "")
	if rr.Code != 200 || !strings.Contains(rr.Body.String(), "Hello Plugin") {
		t.Fatalf("web ui failed: %d %s", rr.Code, rr.Body.String())
	}

	// Upgrade to broken v2 -> auto-rollback restores v1 cleanly!
	pkgV2Bad := buildShellPluginPkg(t, "proxy-demo", "2.0.0", "#!/bin/sh\nexit 1\n")
	if _, err := m.Install(context.Background(), bytes.NewReader(pkgV2Bad), int64(len(pkgV2Bad)), nil, "", 0); err == nil {
		t.Fatal("expected broken v2 upgrade to fail & trigger auto-rollback")
	}
	inv := m.List()
	if len(inv.Items) != 1 || inv.Items[0].Manifest.Version != "1.0.0" || !inv.Items[0].Running {
		t.Fatalf("expected auto-rollback to running v1.0.0: %+v", inv.Items)
	}

	// Simulate router reboot: stop manager, reopen fresh Manager, call Autostart -> BOTH hooks restore!
	_ = m.StopAll(context.Background())
	if active, _, _ := netHook.PluginDNSStats("proxy-demo"); active {
		t.Fatal("DNS hook not detached on StopAll")
	}
	if active, _, _ := netHook.PluginRedirectState("proxy-demo"); active {
		t.Fatal("Redirect hook not detached on StopAll")
	}

	m2 := newMgr()
	m2.Autostart(context.Background())
	inv2 := m2.List()
	if len(inv2.Items) != 1 || !inv2.Items[0].Running || !inv2.Items[0].NetworkStatus.DNSActive || !inv2.Items[0].NetworkStatus.RedirectActive {
		t.Fatalf("expected autostart to restore process AND both network hooks: %+v", inv2.Items)
	}

	// Uninstall cleans up everything including persistent data.
	if err := m2.Remove(context.Background(), "proxy-demo"); err != nil {
		t.Fatalf("remove: %v", err)
	}
	if _, err := os.Stat(filepath.Join(root, "proxy-demo")); !os.IsNotExist(err) {
		t.Fatalf("plugin directory not cleaned on uninstall")
	}
	_ = time.Second
}

type failingNetwork struct {
	fakeNetHook
	failDNS, failDelete bool
	order               []string
}

func (n *failingNetwork) AttachPluginRedirect(ctx context.Context, id string, tcp, udp int, s string, macs, cidrs []string) (string, bool, error) {
	n.order = append(n.order, "redirect")
	return n.fakeNetHook.AttachPluginRedirect(ctx, id, tcp, udp, s, macs, cidrs)
}
func (n *failingNetwork) AttachPluginDNS(id string, port int, scope string, devices []string) error {
	n.order = append(n.order, "dns")
	if n.failDNS {
		return ErrUnavailable
	}
	return n.fakeNetHook.AttachPluginDNS(id, port, scope, devices)
}
func (n *failingNetwork) DetachPluginRedirect(ctx context.Context, id string) error {
	if n.failDelete || ctx.Err() != nil {
		return ErrBusy
	}
	return n.fakeNetHook.DetachPluginRedirect(ctx, id)
}

func TestAtomicNetworkRollbackAndCanceledCleanup(t *testing.T) {
	h := &failingNetwork{failDNS: true}
	m, err := New(Options{Root: t.TempDir(), Runtime: t.TempDir(), Network: h, DisableCgroup: true})
	if err != nil {
		t.Fatal(err)
	}
	pkg := buildShellPluginPkg(t, "sample", "1", "#!/bin/sh\n")
	if _, err := m.Install(t.Context(), bytes.NewReader(pkg), int64(len(pkg)), nil, "", 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.StopAll(context.Background()) })
	if _, err = m.Configure(t.Context(), "sample", ConfigPatch{Network: &NetworkConfig{DNSScope: "lan", RedirectScope: "lan"}}); err != nil {
		t.Fatal(err)
	}
	item, err := m.Start(t.Context(), "sample")
	if err == nil || item.Running || strings.Join(h.order, ",") != "redirect,dns" || len(h.redirect)+len(h.dns) != 0 {
		t.Fatal("partial attach", h.order, err)
	}
	h.failDNS = false
	if _, err = m.Start(t.Context(), "sample"); err != nil {
		t.Fatal(err)
	}
	h.failDelete = true
	if err = m.Remove(t.Context(), "sample"); err == nil || len(m.List().Items) != 1 {
		t.Fatal("forgot failed detach")
	}
	h.failDelete = false
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err = m.Remove(ctx, "sample"); err != nil || len(h.redirect) != 0 {
		t.Fatal("canceled cleanup", err)
	}
}

func TestDelayedListenerHooksCrashAndTask(t *testing.T) {
	m, err := New(Options{Root: t.TempDir(), Runtime: t.TempDir(), DisableCgroup: true})
	if err != nil {
		t.Fatal(err)
	}
	const id = "slow"
	pkg := buildShellPluginPkg(t, id, "1", "#!/bin/sh\necho booting\nexec sleep 60\n")
	if _, err = m.Install(t.Context(), bytes.NewReader(pkg), int64(len(pkg)), nil, "", 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.StopAll(context.Background()) })
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	port := ln.Addr().(*net.TCPAddr).Port
	m.plugins[id].rec.Manifest.Network = &rpkg.NetworkSpec{RedirectTCPPort: port}
	if _, err := m.Start(t.Context(), id); err == nil {
		ln.Close()
		t.Fatal("unrelated listener accepted")
	}
	ln.Close()
	p := m.plugins[id]
	p.rec.Manifest.Privileged = true
	p.rec.Manifest.Network = &rpkg.NetworkSpec{RedirectTCPPort: port, NetUp: "bin/ping.sh", NetDown: "bin/down"}
	if err = os.WriteFile(filepath.Join(m.pkgDir(id), "bin/down"), []byte("#!/bin/sh\necho done >> down\n"), 0755); err != nil {
		t.Fatal(err)
	}
	if err = m.StopAll(t.Context()); err != nil {
		t.Fatal(err)
	}
	mark := filepath.Join(m.dataDir(id), "down")
	if _, err = os.Stat(mark); !os.IsNotExist(err) {
		t.Fatal("ran unarmed net_down")
	}
	ready := make(chan error, 1)
	go func() { _, err := m.Start(t.Context(), id); ready <- err }()
	bootDeadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(bootDeadline) {
		if items := m.List().Items; len(items) == 1 && items[0].State == "starting" {
			if logs, _ := m.Logs(id); strings.Contains(logs, "booting") {
				break
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	if m.List().Items[0].State != "starting" {
		t.Fatal("reported ready before bind")
	}
	if logs, _ := m.Logs(id); !strings.Contains(logs, "booting") {
		t.Fatal("log unavailable while starting")
	}
	ln, err = net.Listen("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	if err = <-ready; err != nil {
		t.Fatal(err)
	}
	cache := filepath.Join(m.runtimeDir(id), "cache")
	if err = os.MkdirAll(cache, 0700); err != nil {
		t.Fatal(err)
	}
	if err = p.proc.stop(t.Context()); err != nil {
		t.Fatal(err)
	}
	m.Tick(t.Context())
	if p.state != "backoff" || p.netUpRan {
		t.Fatal("crash not processed", p.state)
	}
	if _, err = os.Stat(cache); err != nil {
		t.Fatal(err)
	}
	p.rec.Manifest.Kind, p.rec.Manifest.Network, p.rec.Manifest.Entry = rpkg.KindTask, nil, "bin/ping.sh"
	if item, err := m.Start(t.Context(), id); err != nil || item.State != "stopped" {
		t.Fatal("task completion", item.State, err)
	}
	if b, _ := os.ReadFile(mark); string(b) != "done\n" {
		t.Fatal("expected exactly one net_down")
	}
}

func TestActionOutputBound(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "print"), []byte("#!/bin/sh\ni=0; while [ $i -lt 4096 ]; do echo abcdefgh; i=$((i+1)); done; echo end\n"), 0755); err != nil {
		t.Fatal(err)
	}
	r := runOneShot(t.Context(), rpkg.Manifest{}, "print", nil, map[string]string{"RPKG_PKG_DIR": dir, "RPKG_DATA_DIR": dir}, 3*time.Second)
	if !r.OK || len(r.Output) != 16<<10 || !strings.HasSuffix(r.Output, "end\n") {
		t.Fatal("bad output bound", len(r.Output))
	}
}

func TestVerifiedUpdatesAndRecursiveRollback(t *testing.T) {
	pub, key, err := rpkg.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	_, other, _ := rpkg.GenerateKeypair()
	pack := func(id, v string, k []byte) []byte {
		src := t.TempDir()
		if err := os.WriteFile(filepath.Join(src, "manifest.json"), []byte(`{"format":1,"id":"`+id+`","name":"Demo","version":"`+v+`","kind":"service","arch":"any","entry":"run","config_files":[{"name":"sub/options","default":"initial"}]}`), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(src, "ui-schema.json"), []byte(`{"fields":[{"key":"name","label":"Name","type":"text"}]}`), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(src, "run"), []byte("#!/bin/sh\nexit 0\n"), 0700); err != nil {
			t.Fatal(err)
		}
		var b bytes.Buffer
		if _, err := rpkg.Pack(t.Context(), src, &b, rpkg.PackOptions{PrivateKey: k}); err != nil {
			t.Fatal(err)
		}
		return b.Bytes()
	}
	opts := Options{Root: t.TempDir(), Runtime: t.TempDir(), DisableCgroup: true}
	m, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	old := pack("sample", "1", key)
	first, err := m.Install(t.Context(), bytes.NewReader(old), int64(len(old)), pub, "example/sample", 21)
	if err != nil {
		t.Fatal(err)
	}
	on := true
	config := func(text string) error {
		_, err := m.Configure(t.Context(), "sample", ConfigPatch{AutoUpdate: &on, Files: map[string]string{"sub/options": text}, Values: map[string]any{"name": text}})
		return err
	}
	if err := config("previous"); err != nil {
		t.Fatal(err)
	}
	m, err = New(opts)
	if err != nil {
		t.Fatal(err)
	}
	target := m.UpdateTargets()[0]
	if !target.Verified || !target.Auto {
		t.Fatal("verified publisher not persisted")
	}
	wantDisk := util.DirSizeBytes(m.pkgDir("sample")) + util.DirSizeBytes(m.prevPkgDir("sample"))
	if wantDisk <= 0 || target.DiskBytes != wantDisk || first.DiskBytes <= 0 {
		t.Fatalf("unexpected DiskBytes: item=%d target=%d want=%d", first.DiskBytes, target.DiskBytes, wantDisk)
	}
	for _, bad := range [][]byte{pack("other", "2", key), pack("sample", "2", other), pack("sample", "2", nil)} {
		if err := m.AutoInstall(t.Context(), target, 22, bytes.NewReader(bad), int64(len(bad))); err == nil {
			t.Fatal("accepted untrusted update")
		}
	}
	newPkg := pack("sample", "2", key)
	if err := m.AutoInstall(t.Context(), target, 22, bytes.NewReader(newPkg), int64(len(newPkg))); err != nil {
		t.Fatal(err)
	}
	if err := config("new"); err != nil {
		t.Fatal(err)
	}
	item, err := m.Rollback(t.Context(), "sample")
	if err != nil {
		t.Fatal(err)
	}
	files, err := m.ConfigFiles("sample")
	if err != nil || files["sub/options"] != "previous" || item.Config["name"] != "previous" || item.PackageSHA256 != first.PackageSHA256 || item.Publisher != rpkg.Digest(pub) || m.UpdateTargets()[0].AssetID != 21 {
		t.Fatal("incomplete rollback", err)
	}
	m.o.Free = func(string) (int64, error) { return 0, os.ErrPermission }
	if config("lost") == nil {
		t.Fatal("write allowed on unknown free space")
	}
	if _, err := m.Install(t.Context(), bytes.NewReader(newPkg), int64(len(newPkg)), pub, "", 0); err == nil {
		t.Fatal("installed on unknown free space")
	}
	files, err = m.ConfigFiles("sample")
	if err != nil || files["sub/options"] != "previous" {
		t.Fatal("damaged config on failed check")
	}
}

func TestUIProxyHeaders(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Origin") != "http://"+r.Host || r.Header.Get("Cookie") != "" || r.Header.Get("Authorization") != "Bearer test" || r.URL.RequestURI() != "/ui/page?a=1" {
			t.Error("wrong proxy headers or path", r.URL)
		}
		w.Header().Set("Set-Cookie", "foo=bar")
		w.Header().Set("Location", "/ui/login")
		w.WriteHeader(302)
	}))
	defer backend.Close()
	port := backend.Listener.Addr().(*net.TCPAddr).Port
	m := &Manager{plugins: map[string]*managedPlugin{"demo": {rec: &pluginRecord{Manifest: rpkg.Manifest{Kind: rpkg.KindPage, WebUI: &rpkg.WebUISpec{Port: port, Path: "/ui/"}}}}}}
	r := httptest.NewRequest("GET", "/api/v1/rpkg-ui/demo/page?a=1", nil)
	r.Header.Set("Cookie", "session=sample")
	r.Header.Set("Authorization", "Bearer test")
	w := httptest.NewRecorder()
	m.ServeUI(w, r, "demo", "page")
	if w.Code != 302 || w.Header().Get("Location") != "/api/v1/rpkg-ui/demo/login" || w.Header().Get("Set-Cookie") != "" || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("incorrect response %d %v", w.Code, w.Header())
	}
}

func TestInstallScriptStopHookBundleAndRollback(t *testing.T) {
	root, runDir := t.TempDir(), t.TempDir()
	m, err := New(Options{
		Root: root, Runtime: runDir, Floor: 1024, MemoryCapMB: 64,
		Free:          func(string) (int64, error) { return 50 << 20, nil },
		DisableCgroup: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.StopAll(context.Background()) })

	// Reject bad inputs cleanly.
	for _, bad := range []ScriptSpec{
		{RunScript: ""},
		{RunScript: "echo bad\x00"},
		{RunScript: "echo ok", CPUAffinity: "99"},
		{RunScript: "echo ok", ConfigFile: "../escape.conf", ConfigRaw: "a=1"},
	} {
		if _, err := m.InstallScript(t.Context(), bad); err == nil {
			t.Fatalf("expected InstallScript error for %+v", bad)
		}
	}

	// Create using defaults: id=custom-script, auto shebang, config.conf, MemoryMB=32.
	item, err := m.InstallScript(t.Context(), ScriptSpec{
		RunScript:   "echo boot-v1\r\nexec sleep 60\r\n",
		StopScript:  "echo stop-hook-v1\r\n",
		ConfigRaw:   "k=v1\r\n",
		CPUAffinity: "non_cpu0",
		Autostart:   true,
	})
	if err != nil {
		t.Fatalf("install script v1: %v", err)
	}
	if item.ID != "custom-script" || item.Manifest.Revision != 1 || item.Manifest.MemoryMB != 32 || item.Manifest.CPUAffinity != "non_cpu0" || !item.EditableScript || !item.Autostart {
		t.Fatalf("unexpected created script item: %+v", item)
	}
	bundle, err := m.ConfigBundle(item.ID)
	if err != nil {
		t.Fatalf("config bundle: %v", err)
	}
	if !strings.HasPrefix(bundle.RunScript, "#!/bin/sh\n") || strings.Contains(bundle.RunScript, "\r") || bundle.StopScript != "#!/bin/sh\necho stop-hook-v1\n" || bundle.ConfigFiles["config.conf"] != "k=v1\n" {
		t.Fatalf("unexpected config bundle: %+v", bundle)
	}

	// Start, then edit with a working v2 -> stop hook runs, revision bumps, logs kept.
	if _, err := m.Start(t.Context(), item.ID); err != nil {
		t.Fatalf("start v1: %v", err)
	}
	item, err = m.InstallScript(t.Context(), ScriptSpec{
		ID:         item.ID,
		Name:       "My Custom Script",
		RunScript:  "#!/bin/sh\necho boot-v2\nexec sleep 60\n",
		StopScript: "echo stop-hook-v2\n",
		ConfigFile: "config.conf",
		ConfigRaw:  "k=v2\n",
		MemoryMB:   24,
		Autostart:  false,
	})
	if err != nil {
		t.Fatalf("install script v2: %v", err)
	}
	if !item.Running || item.Manifest.Revision != 2 || item.Manifest.Name != "My Custom Script" || item.Manifest.MemoryMB != 24 || item.Autostart || !item.RollbackAvailable {
		t.Fatalf("unexpected v2 item: %+v", item)
	}
	var logs string
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		logs, err = m.Logs(item.ID)
		if err == nil && strings.Contains(logs, "stop-hook-v1") && strings.Contains(logs, "boot-v2") {
			break
		}
		time.Sleep(30 * time.Millisecond)
	}
	if err != nil || !strings.Contains(logs, "stop-hook-v1") || !strings.Contains(logs, "boot-v2") {
		t.Fatalf("expected stop-hook-v1 and boot-v2 in logs, got %q (%v)", logs, err)
	}

	// Broken v3 fails to start and auto-rolls back to running v2 (revision 2).
	if _, err := m.InstallScript(t.Context(), ScriptSpec{
		ID:        item.ID,
		Name:      "Broken v3",
		RunScript: "#!/bin/sh\nexit 1\n",
	}); err == nil {
		t.Fatal("expected broken v3 script to fail and rollback")
	}
	inv := m.List()
	if len(inv.Items) != 1 || inv.Items[0].Manifest.Revision != 2 || !inv.Items[0].Running {
		t.Fatalf("expected rollback to running revision 2, got %+v", inv.Items)
	}

	// Explicit Stop invokes v2's stop hook cleanly.
	if _, err := m.Stop(t.Context(), item.ID, false); err != nil {
		t.Fatalf("stop v2: %v", err)
	}
	logs, err = m.Logs(item.ID)
	if err != nil || !strings.Contains(logs, "stop-hook-v2") {
		t.Fatalf("expected stop-hook-v2 in logs after explicit stop, got %q (%v)", logs, err)
	}

	// Binary entry is not editable.
	binPath := filepath.Join(m.pkgDir(item.ID), "bin", "run.sh")
	if err := os.WriteFile(binPath, []byte{0x7f, 'E', 'L', 'F', 0x00}, 0o755); err != nil {
		t.Fatal(err)
	}
	if m.List().Items[0].EditableScript {
		t.Fatal("expected binary entry not to be marked editable")
	}
	b2, err := m.ConfigBundle(item.ID)
	if err != nil || b2.RunScript != "" || b2.StopScript == "" {
		t.Fatalf("expected empty run_script and preserved stop_script for binary entry: %+v (%v)", b2, err)
	}
}

func TestActiveHooksRichMCPStatusAndRedactedLogTail(t *testing.T) {
	netHook := &fakeNetHook{}
	m, err := New(Options{
		Root: t.TempDir(), Runtime: t.TempDir(), Floor: 1024, MemoryCapMB: 64,
		LANIP:         netip.MustParseAddr("127.0.0.1"),
		Free:          func(string) (int64, error) { return 50 << 20, nil },
		Network:       netHook,
		DisableCgroup: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.StopAll(context.Background()) })

	pkg := buildShellPluginPkg(t, "hook-demo", "1.0.0", "#!/bin/sh\necho ready\n")
	if _, err := m.Install(t.Context(), bytes.NewReader(pkg), int64(len(pkg)), nil, "", 0); err != nil {
		t.Fatal(err)
	}
	tr := true
	if _, err := m.Configure(t.Context(), "hook-demo", ConfigPatch{
		MCPEnabled: &tr,
		Network: &NetworkConfig{
			DNSScope:      "devices",
			RedirectScope: "devices",
			Devices:       []string{"aa:bb:cc:dd:ee:ff"},
		},
	}); err != nil {
		t.Fatal(err)
	}
	m.plugins["hook-demo"].rec.Manifest.CPUAffinity = "non_cpu0"
	m.plugins["hook-demo"].lastErr = "previous note"
	if _, err := m.Start(t.Context(), "hook-demo"); err != nil {
		t.Fatal(err)
	}

	sum := m.Summary()
	if len(sum.ActiveHooks) != 1 {
		t.Fatalf("expected 1 active hook, got %+v", sum.ActiveHooks)
	}
	h := sum.ActiveHooks[0]
	if h.ID != "hook-demo" || !h.DNS || !h.Redirect || h.Scope != "devices" || len(h.Devices) != 1 || h.Devices[0] != "aa:bb:cc:dd:ee:ff" {
		t.Fatalf("unexpected active hook badge: %+v", h)
	}

	mcpList := m.MCPStatus()
	if len(mcpList) != 1 {
		t.Fatalf("expected 1 MCPStatus entry, got %+v", mcpList)
	}
	ms := mcpList[0]
	if ms.ID != "hook-demo" || ms.Name != "Test hook-demo" || ms.Revision != 1 || ms.Tool != "plugin_status_hook_demo" || !ms.Enabled || !ms.Available || ms.State != "running" || ms.CPUAffinity != "non_cpu0" || !ms.Network.DNSActive || ms.Network.DNSAnswered != 12 || !ms.Network.RedirectActive {
		t.Fatalf("unexpected MCPStatus: %+v", ms)
	}

	// Scrubbing and line/byte tailing.
	p := m.plugins["hook-demo"]
	p.logs.Reset()
	_, _ = p.logs.Write([]byte(strings.Join([]string{
		"line-0 old",
		"Authorization: Bearer sk-secret-123",
		`{"api_key": "key-xyz", "ok": true}`,
		"password=hunter2&user=admin",
		"secret = 'my pass'",
		"my_token=tok-999",
		"password=",
		"中文日志正常",
	}, "\n") + "\n"))

	tail, err := m.RedactedLogTail("hook-demo", 7, 4096)
	if err != nil {
		t.Fatal(err)
	}
	for _, leaked := range []string{"line-0", "sk-secret-123", "key-xyz", "hunter2", "my pass", "tok-999"} {
		if strings.Contains(tail, leaked) {
			t.Fatalf("secret or truncated line leaked (%q) in tail:\n%s", leaked, tail)
		}
	}
	for _, want := range []string{
		"Authorization: Bearer [REDACTED]",
		`"api_key": "[REDACTED]"`,
		"password=[REDACTED]&user=admin",
		"secret = '[REDACTED]'",
		"my_token=[REDACTED]",
		"password=",
		"中文日志正常",
	} {
		if !strings.Contains(tail, want) {
			t.Fatalf("missing %q in tail:\n%s", want, tail)
		}
	}

	// Byte cap truncates from start on a valid UTF-8 boundary.
	capped, err := m.RedactedLogTail("hook-demo", 30, 10)
	if err != nil || len(capped) > 10 || !strings.HasSuffix(capped, "正常") {
		t.Fatalf("bad capped tail: %q (%v)", capped, err)
	}

	// Stopping clears ActiveHooks.
	if _, err := m.Stop(t.Context(), "hook-demo", false); err != nil {
		t.Fatal(err)
	}
	if got := m.Summary().ActiveHooks; len(got) != 0 {
		t.Fatalf("expected ActiveHooks cleared on stop, got %+v", got)
	}
}

func TestPackagedShellNotEditableAndStopHookRunsOnCrash(t *testing.T) {
	m, err := New(Options{
		Root: t.TempDir(), Runtime: t.TempDir(), Floor: 1024, MemoryCapMB: 64,
		LANIP:         netip.MustParseAddr("127.0.0.1"),
		Free:          func(string) (int64, error) { return 50 << 20, nil },
		DisableCgroup: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.StopAll(context.Background()) })

	// 1. Packaged .rpkg whose entry is a shell wrapper must not be flagged editable or overwritten by InstallScript.
	pkg := buildShellPluginPkg(t, "pkg-shell", "1.0.0", "#!/bin/sh\nsleep 30\n")
	it, err := m.Install(t.Context(), bytes.NewReader(pkg), int64(len(pkg)), nil, "", 0)
	if err != nil {
		t.Fatal(err)
	}
	if it.EditableScript {
		t.Fatalf("packaged .rpkg with shell entry must not be EditableScript")
	}
	if _, err := m.InstallScript(t.Context(), ScriptSpec{ID: "pkg-shell", Name: "Overwrite", RunScript: "#!/bin/sh\nsleep 1\n"}); err == nil {
		t.Fatalf("expected InstallScript to refuse overwriting packaged .rpkg")
	}

	// 2. Inline script stop.sh must still run when the process crashes (detected by Tick).
	marker := filepath.Join(t.TempDir(), "crashed-stop-ran")
	if _, err := m.InstallScript(t.Context(), ScriptSpec{
		ID:         "crash-stop",
		Name:       "Crash Stop",
		RunScript:  "#!/bin/sh\nsleep 0.8\nexit 1\n",
		StopScript: "#!/bin/sh\necho cleaned > " + strconv.Quote(marker) + "\n",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Start(t.Context(), "crash-stop"); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		m.Tick(t.Context())
		if _, err := os.Stat(marker); err == nil {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if _, err := os.Stat(marker); err != nil {
		t.Fatalf("expected stop.sh to run after crash cleanup: %v", err)
	}
}

type countingNetHook struct {
	fakeNetHook
	calls []string
}

func (c *countingNetHook) record(op string) {
	c.mu.Lock()
	c.calls = append(c.calls, op)
	c.mu.Unlock()
}

func (c *countingNetHook) reset() {
	c.mu.Lock()
	c.calls = nil
	c.mu.Unlock()
}

func (c *countingNetHook) AttachPluginDNS(id string, port int, scope string, devices []string) error {
	c.record("attach_dns")
	return c.fakeNetHook.AttachPluginDNS(id, port, scope, devices)
}

func (c *countingNetHook) DetachPluginDNS(id string) {
	c.record("detach_dns")
	c.fakeNetHook.DetachPluginDNS(id)
}

func (c *countingNetHook) AttachPluginRedirect(ctx context.Context, id string, tcpPort, udpPort int, scope string, macs, cidrs []string) (string, bool, error) {
	c.record("attach_redirect")
	return c.fakeNetHook.AttachPluginRedirect(ctx, id, tcpPort, udpPort, scope, macs, cidrs)
}

func (c *countingNetHook) DetachPluginRedirect(ctx context.Context, id string) error {
	c.record("detach_redirect")
	return c.fakeNetHook.DetachPluginRedirect(ctx, id)
}

func TestScrubLogLineAndSanitizeMCPError(t *testing.T) {
	// Non-ASCII characters whose Unicode case folding changes UTF-8 byte length must not panic.
	cases := []struct {
		in   string
		want string
	}{
		{"İ K token=abc123", "İ K token=[REDACTED]"},
		{"X-API-Key: k-secret-1", "X-API-Key: [REDACTED]"},
		{"API-Key=k-secret-2", "API-Key=[REDACTED]"},
		{"Cookie: sid=abc; csrf=xyz", "Cookie: [REDACTED]"},
		{"Set-Cookie: a=1; Path=/; HttpOnly", "Set-Cookie: [REDACTED]"},
		{"passphrase='my phrase'", "passphrase='[REDACTED]'"},
		{"private_key=pk-value", "private_key=[REDACTED]"},
		{"access_key: ak-value", "access_key: [REDACTED]"},
		{"client_secret=cs-value", "client_secret=[REDACTED]"},
		{"Bearer standalone-tok-9", "Bearer [REDACTED]"},
		{"https://alice:s3cr3t@example.com/path?token=qtok", "https://[REDACTED]@example.com/path?token=[REDACTED]"},
	}
	for _, tc := range cases {
		if got := scrubLogLine(tc.in); got != tc.want {
			t.Fatalf("scrubLogLine(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}

	// SanitizeMCPError strips newlines, redacts secrets, and truncates safely on a UTF-8 boundary.
	long := "错误\nX-API-Key: secret-val\r\n" + strings.Repeat("中", 90)
	san := SanitizeMCPError(long)
	if strings.ContainsAny(san, "\r\n") || strings.Contains(san, "secret-val") || len(san) > 200 || !strings.HasSuffix(san, "…") {
		t.Fatalf("bad SanitizeMCPError(%d bytes): %q", len(san), san)
	}

	// Leading broken UTF-8 continuation bytes in ring buffer are skipped cleanly.
	m, err := New(Options{
		Root: t.TempDir(), Runtime: t.TempDir(), Floor: 1024, MemoryCapMB: 64,
		LANIP:         netip.MustParseAddr("127.0.0.1"),
		Free:          func(string) (int64, error) { return 50 << 20, nil },
		DisableCgroup: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.StopAll(context.Background()) })

	pkg := buildShellPluginPkg(t, "redact-up", "1.0.0", "#!/bin/sh\necho ready\n")
	if _, err := m.Install(t.Context(), bytes.NewReader(pkg), int64(len(pkg)), nil, "", 0); err != nil {
		t.Fatal(err)
	}
	p := m.plugins["redact-up"]
	p.logs.Reset()
	_, _ = p.logs.Write([]byte{0x80, 0xBF, 'o', 'k', '\n'})
	if tail, err := m.RedactedLogTail("redact-up", 10, 1024); err != nil || tail != "ok" {
		t.Fatalf("expected leading continuation bytes stripped, got %q (%v)", tail, err)
	}

	// net_up failure output must go to logs and never leak into MCPStatus.LastError.
	upScript := filepath.Join(m.pkgDir("redact-up"), "bin", "up.sh")
	if err := os.WriteFile(upScript, []byte("#!/bin/sh\necho SUPER_SECRET_UP_TOKEN\nexit 7\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	p.rec.Manifest.Privileged = true
	p.rec.Manifest.Network.NetUp = "bin/up.sh"
	_, err = m.Start(t.Context(), "redact-up")
	if err == nil {
		t.Fatal("expected start failure from net_up")
	}
	if strings.Contains(err.Error(), "SUPER_SECRET_UP_TOKEN") || !strings.Contains(err.Error(), "net_up 钩子执行失败") {
		t.Fatalf("unexpected net_up error: %v", err)
	}
	if logs, _ := m.Logs("redact-up"); !strings.Contains(logs, "SUPER_SECRET_UP_TOKEN") {
		t.Fatalf("expected net_up output in logs, got %q", logs)
	}
	for _, ms := range m.MCPStatus() {
		if ms.ID == "redact-up" && strings.Contains(ms.LastError, "SUPER_SECRET_UP_TOKEN") {
			t.Fatalf("net_up output leaked into MCPStatus.LastError: %q", ms.LastError)
		}
	}
}

func TestGrandchildPipeWaitDelayAndTick(t *testing.T) {
	m, err := New(Options{
		Root: t.TempDir(), Runtime: t.TempDir(), Floor: 1024, MemoryCapMB: 64,
		Free:          func(string) (int64, error) { return 50 << 20, nil },
		DisableCgroup: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.StopAll(context.Background()) })

	// Task plugin stays in Wait() briefly if grandchild inherits pipes; WaitDelay (3s) + pgid kill must finish cleanly.
	if _, err := m.InstallScript(t.Context(), ScriptSpec{
		ID:        "grandchild-exit",
		Name:      "Grandchild Exit",
		RunScript: "#!/bin/sh\nsleep 30 &\nexit 1\n",
	}); err != nil {
		t.Fatal(err)
	}
	p := m.plugins["grandchild-exit"]
	rp, err := startProcess(p.rec.Manifest, m.pluginVars(p.rec.Manifest), p.logs, true)
	if err != nil {
		t.Fatal(err)
	}
	p.proc, p.state = rp, "running"

	start := time.Now()
	select {
	case <-rp.done:
	case <-time.After(6 * time.Second):
		t.Fatal("startProcess hung waiting for grandchild holding pipes")
	}
	if time.Since(start) > 5500*time.Millisecond {
		t.Fatalf("WaitDelay took too long: %v", time.Since(start))
	}
	m.Tick(t.Context())
	if p.state == "running" {
		t.Fatalf("expected Tick to detect exited process with grandchild, got state=%q", p.state)
	}
}

func TestStopHookFailureBlocksRemove(t *testing.T) {
	m, err := New(Options{
		Root: t.TempDir(), Runtime: t.TempDir(), Floor: 1024, MemoryCapMB: 64,
		Free:          func(string) (int64, error) { return 50 << 20, nil },
		DisableCgroup: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.StopAll(context.Background()) })

	if _, err := m.InstallScript(t.Context(), ScriptSpec{
		ID:         "bad-stop",
		Name:       "Bad Stop",
		RunScript:  "#!/bin/sh\nsleep 30\n",
		StopScript: "#!/bin/sh\necho STOP_SECRET_DIAG\nexit 3\n",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Start(t.Context(), "bad-stop"); err != nil {
		t.Fatal(err)
	}
	err = m.Remove(t.Context(), "bad-stop")
	if err == nil || !strings.Contains(err.Error(), "stop 钩子执行失败") || strings.Contains(err.Error(), "STOP_SECRET_DIAG") {
		t.Fatalf("unexpected Remove error with failing stop hook: %v", err)
	}
	if logs, _ := m.Logs("bad-stop"); !strings.Contains(logs, "STOP_SECRET_DIAG") {
		t.Fatalf("expected stop.sh output in logs, got %q", logs)
	}
	if _, err := os.Stat(filepath.Join(m.pkgDir("bad-stop"), "bin", "stop.sh")); err != nil {
		t.Fatalf("expected pkg/bin/stop.sh preserved after failed Stop during Remove: %v", err)
	}
	if len(m.List().Items) != 1 {
		t.Fatalf("expected plugin kept in inventory after failed stop hook")
	}

	// Verify Stop() directly also surfaces the failure on a running plugin.
	if _, err := m.Start(t.Context(), "bad-stop"); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Stop(t.Context(), "bad-stop", false); err == nil || !strings.Contains(err.Error(), "stop 钩子执行失败") || strings.Contains(err.Error(), "STOP_SECRET_DIAG") {
		t.Fatalf("unexpected Stop error with failing stop hook: %v", err)
	}
}

func TestConfigureAtomicNoLiveNetworkChurnAndRestartFromStopped(t *testing.T) {
	netHook := &countingNetHook{}
	freeFn := func(string) (int64, error) { return 50 << 20, nil }
	m, err := New(Options{
		Root: t.TempDir(), Runtime: t.TempDir(), Floor: 1024, MemoryCapMB: 64,
		LANIP:         netip.MustParseAddr("127.0.0.1"),
		Free:          func(p string) (int64, error) { return freeFn(p) },
		Network:       netHook,
		DisableCgroup: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.StopAll(context.Background()) })

	pkg := buildShellPluginPkg(t, "cfg-atomic", "1.0.0", "#!/bin/sh\necho ok\n")
	if _, err := m.Install(t.Context(), bytes.NewReader(pkg), int64(len(pkg)), nil, "", 0); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Configure(t.Context(), "cfg-atomic", ConfigPatch{
		Network: &NetworkConfig{DNSScope: "lan", RedirectScope: "devices", Devices: []string{"aa:bb:cc:dd:ee:01"}},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Start(t.Context(), "cfg-atomic"); err != nil {
		t.Fatal(err)
	}

	// ActiveHooks reports split DNSScope and RedirectScope while preserving Scope="lan" and Devices.
	sum := m.Summary()
	if len(sum.ActiveHooks) != 1 {
		t.Fatalf("expected 1 active hook, got %+v", sum.ActiveHooks)
	}
	h := sum.ActiveHooks[0]
	if h.Scope != "lan" || h.DNSScope != "lan" || h.RedirectScope != "devices" || len(h.Devices) != 1 || h.Devices[0] != "aa:bb:cc:dd:ee:01" {
		t.Fatalf("unexpected split ActiveHooks badge: %+v", h)
	}

	// Pure MCPEnabled toggle on running plugin must not churn network hooks.
	netHook.reset()
	tr := true
	if _, err := m.Configure(t.Context(), "cfg-atomic", ConfigPatch{MCPEnabled: &tr}); err != nil {
		t.Fatal(err)
	}
	netHook.mu.Lock()
	gotCalls := append([]string(nil), netHook.calls...)
	netHook.mu.Unlock()
	if len(gotCalls) != 0 {
		t.Fatalf("expected zero network hook calls on pure MCPEnabled toggle, got %v", gotCalls)
	}

	// Failed saveLocked() rolls back in-memory MCPEnabled.
	fa := false
	freeFn = func(string) (int64, error) { return 0, os.ErrPermission }
	if _, err := m.Configure(t.Context(), "cfg-atomic", ConfigPatch{MCPEnabled: &fa}); err == nil {
		t.Fatal("expected Configure error on flash failure")
	}
	freeFn = func(string) (int64, error) { return 50 << 20, nil }
	if !m.plugins["cfg-atomic"].rec.MCPEnabled {
		t.Fatal("expected in-memory MCPEnabled rolled back after failed saveLocked")
	}

	// Configure(Restart=true) on a stopped plugin starts it cleanly.
	if _, err := m.Stop(t.Context(), "cfg-atomic", false); err != nil {
		t.Fatal(err)
	}
	it, err := m.Configure(t.Context(), "cfg-atomic", ConfigPatch{Restart: true})
	if err != nil || !it.Running {
		t.Fatalf("expected Configure(Restart=true) to start stopped plugin, got running=%v err=%v", it.Running, err)
	}
}

func TestInstallScriptCreateOnlyConfigClearAndAutostartRollback(t *testing.T) {
	opts := Options{
		Root: t.TempDir(), Runtime: t.TempDir(), Floor: 1024, MemoryCapMB: 64,
		Free:          func(string) (int64, error) { return 50 << 20, nil },
		DisableCgroup: true,
	}
	m, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.StopAll(context.Background()) })

	if _, err := m.InstallScript(t.Context(), ScriptSpec{
		ID:         "inline-edit",
		Name:       "Inline Edit",
		RunScript:  "#!/bin/sh\nsleep 30\n",
		ConfigFile: "secret.conf",
		ConfigRaw:  "TOKEN=old\n",
		Autostart:  true,
		CreateOnly: true,
	}); err != nil {
		t.Fatal(err)
	}
	// CreateOnly rejects existing ID.
	if _, err := m.InstallScript(t.Context(), ScriptSpec{
		ID:         "inline-edit",
		Name:       "Dup",
		RunScript:  "#!/bin/sh\nsleep 30\n",
		CreateOnly: true,
	}); err == nil {
		t.Fatal("expected CreateOnly to reject existing inline script ID")
	}

	// Start, then edit with broken script and Autostart=false -> rolls back Autostart=true!
	if _, err := m.Start(t.Context(), "inline-edit"); err != nil {
		t.Fatal(err)
	}
	if it, err := m.InstallScript(t.Context(), ScriptSpec{
		ID:        "inline-edit",
		Name:      "Broken Edit",
		RunScript: "#!/bin/sh\nexit 1\n",
		Autostart: false,
	}); err == nil {
		raw, _ := os.ReadFile(filepath.Join(m.pkgDir("inline-edit"), "bin", "run.sh"))
		logs, _ := m.Logs("inline-edit")
		t.Fatalf("expected broken edit to fail and rollback; item=%+v run.sh=%q logs=%q", it, string(raw), logs)
	}
	if !m.plugins["inline-edit"].rec.Autostart {
		t.Fatal("expected in-memory Autostart rolled back to true")
	}
	mReload, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	if !mReload.plugins["inline-edit"].rec.Autostart {
		t.Fatal("expected persisted Autostart rolled back to true")
	}

	// Clearing ConfigFile removes the stale config file from disk.
	oldCfg := filepath.Join(m.configDir("inline-edit"), "secret.conf")
	if _, err := os.Stat(oldCfg); err != nil {
		t.Fatalf("expected old config file to exist before clear: %v", err)
	}
	if _, err := m.InstallScript(t.Context(), ScriptSpec{
		ID:         "inline-edit",
		Name:       "Cleared Config",
		RunScript:  "#!/bin/sh\nsleep 30\n",
		ConfigFile: "",
		ConfigRaw:  "",
		Autostart:  true,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(oldCfg); !os.IsNotExist(err) {
		t.Fatalf("expected stale config file removed when ConfigFile cleared, got err=%v", err)
	}
}

func buildSizedCustomPluginPkg(t *testing.T, id, version, runScript string, blobSize int) ([]byte, int64) {
	t.Helper()
	src := t.TempDir()
	manifest := `{
  "format": 1,
  "id": "` + id + `",
  "name": "Tight ` + id + `",
  "version": "` + version + `",
  "arch": "any",
  "kind": "service",
  "entry": "bin/run.sh",
  "config_files": [{"name": "config.yaml", "default": "mode: rule\n"}]
}`
	files := map[string][]byte{
		"manifest.json":  []byte(manifest),
		"ui-schema.json": []byte(`{"fields":[{"key":"note","label":"Note","type":"text"},{"key":"secret_key","label":"Secret","type":"secret"}]}`),
		"bin/run.sh":     []byte(runScript),
		"data/blob.bin":  bytes.Repeat([]byte("Z"), blobSize),
	}
	var expanded int64
	for rel, body := range files {
		expanded += int64(len(body))
		p := filepath.Join(src, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, body, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	var out bytes.Buffer
	if _, err := rpkg.Pack(context.Background(), src, &out, rpkg.PackOptions{Format: "tar.gz"}); err != nil {
		t.Fatalf("pack: %v", err)
	}
	return out.Bytes(), expanded
}

func buildSizedShellPluginPkg(t *testing.T, id, version string, blobSize int) ([]byte, int64) {
	return buildSizedCustomPluginPkg(t, id, version, "#!/bin/sh\nsleep 30\n", blobSize)
}

func TestTightFlashInPlaceUpgradeAndSpaceError(t *testing.T) {
	const floor int64 = 2560 << 10 // 2.5 MiB
	root := t.TempDir()
	runDir := t.TempDir()

	var freeMu sync.Mutex
	freeVal := int64(50 << 20)
	var freeFn func(string) (int64, error)
	freeFn = func(string) (int64, error) {
		freeMu.Lock()
		defer freeMu.Unlock()
		return freeVal, nil
	}

	m, err := New(Options{
		Root:          root,
		Runtime:       runDir,
		Floor:         floor,
		MemoryCapMB:   64,
		Free:          func(p string) (int64, error) { return freeFn(p) },
		DisableCgroup: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.StopAll(context.Background()) })

	// 1. Install v1 with plenty of space, configure custom value/secret/config file + autostart, and start it.
	pkgV1, _ := buildSizedShellPluginPkg(t, "tight-demo", "1.0.0", 512<<10)
	if _, err := m.Install(t.Context(), bytes.NewReader(pkgV1), int64(len(pkgV1)), nil, "", 0); err != nil {
		t.Fatalf("install v1: %v", err)
	}
	tr := true
	if _, err := m.Configure(t.Context(), "tight-demo", ConfigPatch{
		Values:    map[string]any{"note": "keep-note", "secret_key": "keep-secret"},
		Files:     map[string]string{"config.yaml": "mode: global\n"},
		Autostart: &tr,
	}); err != nil {
		t.Fatalf("configure v1: %v", err)
	}
	if _, err := m.Start(t.Context(), "tight-demo"); err != nil {
		t.Fatalf("start v1: %v", err)
	}

	// 2. Simulate tight flash: NOT enough for dual copies, enough once old pkg/ is reclaimed.
	pkgV2, v2Expanded := buildSizedShellPluginPkg(t, "tight-demo", "2.0.0", 520<<10)
	livePkgDir := filepath.Join(root, "tight-demo", "pkg")
	oldSize := util.DirSizeBytes(livePkgDir)
	if oldSize <= 512<<10 {
		t.Fatalf("unexpected oldSize=%d", oldSize)
	}
	tightReserve := int64(64 * 1024)
	freeFn = func(p string) (int64, error) {
		if p == runDir {
			return 64 << 20, nil
		}
		if _, statErr := os.Stat(livePkgDir); statErr == nil {
			// Before reclaiming pkg/: budget = v2Expanded - oldSize/2 (< needed),
			// while budget + oldSize = v2Expanded + oldSize/2 (>= needed).
			return floor + tightReserve + v2Expanded - oldSize/2, nil
		}
		// After reclaiming pkg/: space is freed so extraction and config copy succeed.
		return floor + tightReserve + v2Expanded + oldSize/2, nil
	}

	item, err := m.Install(t.Context(), bytes.NewReader(pkgV2), int64(len(pkgV2)), nil, "", 0)
	if err != nil {
		t.Fatalf("expected tight-flash in-place upgrade to succeed: %v", err)
	}
	if item.Manifest.Version != "2.0.0" {
		t.Fatalf("expected version 2.0.0, got %s", item.Manifest.Version)
	}
	if item.RollbackAvailable {
		t.Fatalf("expected RollbackAvailable == false after in-place upgrade, got %+v", item)
	}
	if !item.Autostart || !item.Running {
		t.Fatalf("expected autostart & running preserved, got autostart=%v running=%v", item.Autostart, item.Running)
	}
	if item.Config["note"] != "keep-note" || len(item.SecretSet) != 1 {
		t.Fatalf("expected values & secret preserved, got config=%+v secretSet=%v", item.Config, item.SecretSet)
	}
	files, err := m.ConfigFiles("tight-demo")
	if err != nil || files["config.yaml"] != "mode: global\n" {
		t.Fatalf("expected config.yaml preserved, got files=%v err=%v", files, err)
	}

	// 3. Simulate genuinely insufficient flash (even after reclaiming old pkg/): ErrSpace + MiB details.
	pkgV3, _ := buildSizedShellPluginPkg(t, "tight-demo", "3.0.0", 1<<20)
	freeFn = func(string) (int64, error) {
		return floor + 128<<10, nil
	}
	_, err = m.Install(t.Context(), bytes.NewReader(pkgV3), int64(len(pkgV3)), nil, "", 0)
	if !errors.Is(err, ErrSpace) {
		t.Fatalf("expected errors.Is(err, ErrSpace), got %v", err)
	}
	if !strings.Contains(err.Error(), "MiB") {
		t.Fatalf("expected MiB details in space error, got %q", err.Error())
	}
	inv := m.List()
	if len(inv.Items) != 1 || inv.Items[0].Manifest.Version != "2.0.0" || !inv.Items[0].Running {
		t.Fatalf("expected v2.0.0 intact and running after space rejection, got %+v", inv.Items)
	}
}

func TestTightFlashInPlaceUpgradeRAMRollbackOnStartFailure(t *testing.T) {
	const floor int64 = 2560 << 10 // 2.5 MiB
	root := t.TempDir()
	runDir := t.TempDir()

	var freeMu sync.Mutex
	rootFree := func() int64 { return 50 << 20 }
	freeFn := func(p string) (int64, error) {
		if p == runDir {
			return 64 << 20, nil
		}
		freeMu.Lock()
		defer freeMu.Unlock()
		return rootFree(), nil
	}

	m, err := New(Options{
		Root:          root,
		Runtime:       runDir,
		Floor:         floor,
		MemoryCapMB:   64,
		Free:          freeFn,
		DisableCgroup: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.StopAll(context.Background()) })

	// Install working v1 with custom config, values, secret, and autostart, then start it.
	pkgV1, _ := buildSizedCustomPluginPkg(t, "tight-ram-demo", "1.0.0", "#!/bin/sh\nsleep 30\n", 512<<10)
	if _, err := m.Install(t.Context(), bytes.NewReader(pkgV1), int64(len(pkgV1)), nil, "", 0); err != nil {
		t.Fatalf("install v1: %v", err)
	}
	tr := true
	if _, err := m.Configure(t.Context(), "tight-ram-demo", ConfigPatch{
		Values:    map[string]any{"note": "keep-note", "secret_key": "keep-secret"},
		Files:     map[string]string{"config.yaml": "mode: global\n"},
		Autostart: &tr,
	}); err != nil {
		t.Fatalf("configure v1: %v", err)
	}
	if _, err := m.Start(t.Context(), "tight-ram-demo"); err != nil {
		t.Fatalf("start v1: %v", err)
	}

	// Simulate tight flash (forces inPlace == true) with roomy tmpfs, and install broken v2.
	pkgV2Bad, v2Expanded := buildSizedCustomPluginPkg(t, "tight-ram-demo", "2.0.0", "#!/bin/sh\nexit 1\n", 520<<10)
	livePkgDir := filepath.Join(root, "tight-ram-demo", "pkg")
	oldSize := util.DirSizeBytes(livePkgDir)
	const tightReserve int64 = 64 * 1024
	freeMu.Lock()
	rootFree = func() int64 {
		if _, statErr := os.Stat(livePkgDir); statErr == nil {
			return floor + tightReserve + v2Expanded - oldSize/2
		}
		return floor + tightReserve + v2Expanded + oldSize/2
	}
	freeMu.Unlock()

	_, err = m.Install(t.Context(), bytes.NewReader(pkgV2Bad), int64(len(pkgV2Bad)), nil, "", 0)
	if err == nil || !strings.Contains(err.Error(), "恢复旧版") || !strings.Contains(err.Error(), "v1.0.0") {
		t.Fatalf("expected RAM rollback error mentioning 恢复旧版 v1.0.0, got: %v", err)
	}

	assertV1Healthy := func(label string) {
		t.Helper()
		inv := m.List()
		if len(inv.Items) != 1 || inv.Items[0].Manifest.Version != "1.0.0" || !inv.Items[0].Running || !inv.Items[0].Autostart {
			t.Fatalf("%s: expected restored running v1.0.0 with autostart, got %+v", label, inv.Items)
		}
		if inv.Items[0].Config["note"] != "keep-note" || len(inv.Items[0].SecretSet) != 1 {
			t.Fatalf("%s: expected values & secret intact, got config=%+v secretSet=%v", label, inv.Items[0].Config, inv.Items[0].SecretSet)
		}
		files, err := m.ConfigFiles("tight-ram-demo")
		if err != nil || files["config.yaml"] != "mode: global\n" {
			t.Fatalf("%s: expected custom config.yaml intact, got files=%v err=%v", label, files, err)
		}
		blobInfo, err := os.Stat(filepath.Join(livePkgDir, "data", "blob.bin"))
		if err != nil || blobInfo.Size() != 512<<10 {
			t.Fatalf("%s: expected v1 blob.bin restored from RAM, info=%v err=%v", label, blobInfo, err)
		}
		entries, err := os.ReadDir(runDir)
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range entries {
			if strings.HasPrefix(e.Name(), ".rpkg-upgrade-bak-") {
				t.Fatalf("%s: leaked RAM backup dir %s in runtime", label, e.Name())
			}
		}
	}
	assertV1Healthy("start-failure")

	// Also verify early post-delete space failure restores v1 cleanly from RAM.
	pkgV3, v3Expanded := buildSizedCustomPluginPkg(t, "tight-ram-demo", "3.0.0", "#!/bin/sh\nsleep 30\n", 530<<10)
	freeMu.Lock()
	rootFree = func() int64 {
		if _, statErr := os.Stat(livePkgDir); statErr == nil {
			return floor + tightReserve + v3Expanded - oldSize/2
		}
		return floor + tightReserve + v3Expanded - 16*1024
	}
	freeMu.Unlock()

	_, err = m.Install(t.Context(), bytes.NewReader(pkgV3), int64(len(pkgV3)), nil, "", 0)
	if !errors.Is(err, ErrSpace) || !strings.Contains(err.Error(), "恢复旧版") {
		t.Fatalf("expected ErrSpace with RAM restore message, got: %v", err)
	}
	assertV1Healthy("post-delete-space-failure")
}

func TestDualSlotUpgradeAutoReclaimsLargeOrLowHeadroomPrev(t *testing.T) {
	const floor int64 = 2560 << 10 // 2.5 MiB

	t.Run("large plugin reclaims prev on roomy flash", func(t *testing.T) {
		root, runDir := t.TempDir(), t.TempDir()
		m, err := New(Options{
			Root: root, Runtime: runDir, Floor: floor, MemoryCapMB: 64,
			Free:          func(string) (int64, error) { return 50 << 20, nil },
			DisableCgroup: true,
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { m.StopAll(context.Background()) })

		v1, _ := buildSizedShellPluginPkg(t, "large-demo", "1.0.0", 1<<20)
		v2, _ := buildSizedShellPluginPkg(t, "large-demo", "2.0.0", 1<<20)
		if _, err := m.Install(t.Context(), bytes.NewReader(v1), int64(len(v1)), nil, "", 0); err != nil {
			t.Fatalf("install v1: %v", err)
		}
		if _, err := m.Start(t.Context(), "large-demo"); err != nil {
			t.Fatalf("start v1: %v", err)
		}
		item, err := m.Install(t.Context(), bytes.NewReader(v2), int64(len(v2)), nil, "", 0)
		if err != nil {
			t.Fatalf("upgrade v2: %v", err)
		}
		if item.Manifest.Version != "2.0.0" || !item.Running || item.RollbackAvailable || item.PreviousVersion != "" {
			t.Fatalf("expected healthy v2 with prev reclaimed, got %+v", item)
		}
		for _, stale := range []string{"pkg.prev", "config.prev", "values.json.prev"} {
			if _, err := os.Stat(filepath.Join(root, "large-demo", stale)); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("expected %s removed, got err=%v", stale, err)
			}
		}
		reloaded, err := New(Options{
			Root: root, Runtime: runDir, Floor: floor, MemoryCapMB: 64,
			Free:          func(string) (int64, error) { return 50 << 20, nil },
			DisableCgroup: true,
		})
		if err != nil {
			t.Fatal(err)
		}
		inv := reloaded.List()
		if len(inv.Items) != 1 || inv.Items[0].RollbackAvailable || inv.Items[0].PreviousVersion != "" {
			t.Fatalf("expected cleared previous metadata persisted, got %+v", inv.Items)
		}
	})

	t.Run("tiny plugin reclaims prev when headroom below 4 MiB", func(t *testing.T) {
		root, runDir := t.TempDir(), t.TempDir()
		m, err := New(Options{
			Root: root, Runtime: runDir, Floor: floor, MemoryCapMB: 64,
			Free:          func(string) (int64, error) { return floor + 3<<20, nil },
			DisableCgroup: true,
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { m.StopAll(context.Background()) })

		v1, _ := buildSizedShellPluginPkg(t, "tiny-low", "1.0.0", 1024)
		v2, _ := buildSizedShellPluginPkg(t, "tiny-low", "2.0.0", 1024)
		if _, err := m.Install(t.Context(), bytes.NewReader(v1), int64(len(v1)), nil, "", 0); err != nil {
			t.Fatalf("install v1: %v", err)
		}
		if _, err := m.Start(t.Context(), "tiny-low"); err != nil {
			t.Fatalf("start v1: %v", err)
		}
		item, err := m.Install(t.Context(), bytes.NewReader(v2), int64(len(v2)), nil, "", 0)
		if err != nil {
			t.Fatalf("upgrade v2: %v", err)
		}
		if item.Manifest.Version != "2.0.0" || !item.Running || item.RollbackAvailable || item.PreviousVersion != "" {
			t.Fatalf("expected low-headroom tiny plugin to reclaim prev, got %+v", item)
		}
		if _, err := os.Stat(filepath.Join(root, "tiny-low", "pkg.prev")); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("expected pkg.prev removed, got err=%v", err)
		}
	})

	t.Run("tiny plugin keeps prev on roomy flash", func(t *testing.T) {
		root, runDir := t.TempDir(), t.TempDir()
		m, err := New(Options{
			Root: root, Runtime: runDir, Floor: floor, MemoryCapMB: 64,
			Free:          func(string) (int64, error) { return floor + 10<<20, nil },
			DisableCgroup: true,
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { m.StopAll(context.Background()) })

		v1, _ := buildSizedShellPluginPkg(t, "tiny-roomy", "1.0.0", 1024)
		v2, _ := buildSizedShellPluginPkg(t, "tiny-roomy", "2.0.0", 1024)
		if _, err := m.Install(t.Context(), bytes.NewReader(v1), int64(len(v1)), nil, "", 0); err != nil {
			t.Fatalf("install v1: %v", err)
		}
		if _, err := m.Start(t.Context(), "tiny-roomy"); err != nil {
			t.Fatalf("start v1: %v", err)
		}
		item, err := m.Install(t.Context(), bytes.NewReader(v2), int64(len(v2)), nil, "", 0)
		if err != nil {
			t.Fatalf("upgrade v2: %v", err)
		}
		if item.Manifest.Version != "2.0.0" || !item.Running || !item.RollbackAvailable || item.PreviousVersion != "1.0.0" {
			t.Fatalf("expected roomy tiny plugin to keep prev, got %+v", item)
		}
		if _, err := os.Stat(filepath.Join(root, "tiny-roomy", "pkg.prev")); err != nil {
			t.Fatalf("expected pkg.prev retained, got err=%v", err)
		}
	})
}

func TestUnlessStoppedAutostartSemantics(t *testing.T) {
	const floor int64 = 2560 << 10 // 2.5 MiB
	root, runDir := t.TempDir(), t.TempDir()

	var freeMu sync.Mutex
	freeVal := int64(50 << 20)
	freeFn := func(string) (int64, error) {
		freeMu.Lock()
		defer freeMu.Unlock()
		return freeVal, nil
	}
	newMgr := func() *Manager {
		m, err := New(Options{
			Root: root, Runtime: runDir, Floor: floor, MemoryCapMB: 64,
			Free: freeFn, DisableCgroup: true,
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { m.StopAll(context.Background()) })
		return m
	}

	m := newMgr()

	// 1. Fresh install starts with Autostart == false.
	svcPkg, _ := buildSizedShellPluginPkg(t, "svc-unless", "1.0.0", 128)
	item, err := m.Install(t.Context(), bytes.NewReader(svcPkg), int64(len(svcPkg)), nil, "", 0)
	if err != nil {
		t.Fatalf("install service: %v", err)
	}
	if item.Autostart || item.Running {
		t.Fatalf("expected fresh install stopped with Autostart=false, got running=%v autostart=%v", item.Running, item.Autostart)
	}

	// 2. Explicit Start() succeeds and persists Autostart == true.
	item, err = m.Start(t.Context(), "svc-unless")
	if err != nil {
		t.Fatalf("start service: %v", err)
	}
	if !item.Running || !item.Autostart {
		t.Fatalf("expected running service with Autostart=true after Start, got running=%v autostart=%v", item.Running, item.Autostart)
	}
	reloaded := newMgr()
	if items := reloaded.List().Items; len(items) != 1 || !items[0].Autostart {
		t.Fatalf("expected Autostart=true persisted on disk, got %+v", items)
	}

	// 3. Explicit Configure(Autostart: &false) disables autostart while keeping plugin running.
	fa := false
	item, err = m.Configure(t.Context(), "svc-unless", ConfigPatch{Autostart: &fa})
	if err != nil {
		t.Fatalf("configure autostart=false: %v", err)
	}
	if !item.Running || item.Autostart {
		t.Fatalf("expected plugin still running with Autostart=false after Configure, got running=%v autostart=%v", item.Running, item.Autostart)
	}

	// 4. Explicit Stop(ctx, id, true) stops the plugin and persists Autostart == false.
	// Re-enable via Start() first to prove Stop clears persisted Autostart.
	item, err = m.Start(t.Context(), "svc-unless")
	if err != nil || !item.Autostart {
		t.Fatalf("expected Start on running plugin to re-enable Autostart, got autostart=%v err=%v", item.Autostart, err)
	}
	item, err = m.Stop(t.Context(), "svc-unless", true)
	if err != nil {
		t.Fatalf("stop service: %v", err)
	}
	if item.Running || item.Autostart {
		t.Fatalf("expected stopped service with Autostart=false after Stop(..., true), got running=%v autostart=%v", item.Running, item.Autostart)
	}
	bootMgr := newMgr()
	bootMgr.Autostart(t.Context())
	if items := bootMgr.List().Items; len(items) != 1 || items[0].Autostart || items[0].Running {
		t.Fatalf("expected explicitly stopped plugin to stay stopped across boot, got %+v", items)
	}

	// 5. Flash-floor failure while persisting Autostart must not fail Start() and keeps Autostart=false.
	freeMu.Lock()
	freeVal = floor + 1024
	freeMu.Unlock()
	item, err = m.Start(t.Context(), "svc-unless")
	if err != nil {
		t.Fatalf("expected Start to succeed despite flash-floor save failure, got %v", err)
	}
	if !item.Running || item.Autostart {
		t.Fatalf("expected running plugin with reverted Autostart=false on save failure, got running=%v autostart=%v", item.Running, item.Autostart)
	}
	freeMu.Lock()
	freeVal = 50 << 20
	freeMu.Unlock()
	if _, err := m.Stop(t.Context(), "svc-unless", true); err != nil {
		t.Fatalf("stop after flash-floor test: %v", err)
	}

	// 6. page kind plugins keep Autostart == false after Start().
	src := t.TempDir()
	pageFiles := map[string]string{
		"manifest.json": `{
  "format": 1,
  "id": "page-unless",
  "name": "Page Unless",
  "version": "1.0.0",
  "arch": "any",
  "kind": "page",
  "web_ui": {"static_dir": "web", "mount": "menu"}
}`,
		"web/index.html": "<h1>Static Page</h1>",
	}
	for rel, body := range pageFiles {
		p := filepath.Join(src, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	var pageBuf bytes.Buffer
	if _, err := rpkg.Pack(t.Context(), src, &pageBuf, rpkg.PackOptions{Format: "tar.gz"}); err != nil {
		t.Fatalf("pack page plugin: %v", err)
	}
	pageItem, err := m.Install(t.Context(), bytes.NewReader(pageBuf.Bytes()), int64(pageBuf.Len()), nil, "", 0)
	if err != nil {
		t.Fatalf("install page plugin: %v", err)
	}
	if pageItem.Autostart {
		t.Fatalf("expected fresh page plugin Autostart=false, got true")
	}
	pageItem, err = m.Start(t.Context(), "page-unless")
	if err != nil {
		t.Fatalf("start page plugin: %v", err)
	}
	if !pageItem.Running || pageItem.Autostart {
		t.Fatalf("expected page plugin running with Autostart=false after Start, got running=%v autostart=%v", pageItem.Running, pageItem.Autostart)
	}
	reloadedPage := newMgr()
	for _, it := range reloadedPage.List().Items {
		if it.ID == "page-unless" && it.Autostart {
			t.Fatalf("expected page plugin Autostart=false persisted on disk, got %+v", it)
		}
	}
}

func TestFreshNetworkPluginAutoDefaultsToLAN(t *testing.T) {
	netHook := &fakeNetHook{}
	m, err := New(Options{
		Root:          t.TempDir(),
		Runtime:       t.TempDir(),
		Floor:         1024,
		MemoryCapMB:   64,
		LANIP:         netip.MustParseAddr("127.0.0.1"),
		Free:          func(string) (int64, error) { return 50 << 20, nil },
		Network:       netHook,
		DisableCgroup: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.StopAll(context.Background()) })

	// 1. Fresh install of Plugin 1 defaults DNSScope and RedirectScope to "lan" without attaching while stopped.
	pkg1 := buildShellPluginPkg(t, "net-one", "1.0.0", "#!/bin/sh\necho one\n")
	it1, err := m.Install(t.Context(), bytes.NewReader(pkg1), int64(len(pkg1)), nil, "", 0)
	if err != nil {
		t.Fatalf("install net-one: %v", err)
	}
	if it1.Running || it1.NetworkConfig.DNSScope != "lan" || it1.NetworkConfig.RedirectScope != "lan" {
		t.Fatalf("expected stopped net-one with lan defaults, got running=%v cfg=%+v", it1.Running, it1.NetworkConfig)
	}
	if dnsActive, _, _ := netHook.PluginDNSStats("net-one"); dnsActive {
		t.Fatal("expected DNS hook not attached while stopped")
	}
	if redirActive, _, _ := netHook.PluginRedirectState("net-one"); redirActive {
		t.Fatal("expected Redirect hook not attached while stopped")
	}

	// Start attaches both hooks immediately without needing Configure.
	it1, err = m.Start(t.Context(), "net-one")
	if err != nil {
		t.Fatalf("start net-one: %v", err)
	}
	if !it1.Running || !it1.NetworkStatus.DNSActive || !it1.NetworkStatus.RedirectActive {
		t.Fatalf("expected net-one running with both hooks active, got %+v", it1.NetworkStatus)
	}

	// 2. Fresh install of Plugin 2 while Plugin 1 holds "lan" avoids conflict by defaulting taken scopes to "off".
	pkg2 := buildShellPluginPkg(t, "net-two", "1.0.0", "#!/bin/sh\necho two\n")
	it2, err := m.Install(t.Context(), bytes.NewReader(pkg2), int64(len(pkg2)), nil, "", 0)
	if err != nil {
		t.Fatalf("install net-two: %v", err)
	}
	if it2.NetworkConfig.DNSScope != "off" || it2.NetworkConfig.RedirectScope != "off" {
		t.Fatalf("expected net-two to default taken scopes to off, got %+v", it2.NetworkConfig)
	}
	it2, err = m.Start(t.Context(), "net-two")
	if err != nil {
		t.Fatalf("start net-two: %v", err)
	}
	if !it2.Running || it2.NetworkStatus.DNSActive || it2.NetworkStatus.RedirectActive {
		t.Fatalf("expected net-two running without stealing hooks, got running=%v status=%+v", it2.Running, it2.NetworkStatus)
	}
	if dnsActive, _, _ := netHook.PluginDNSStats("net-one"); !dnsActive {
		t.Fatal("expected net-one DNS hook preserved")
	}
	if redirActive, _, _ := netHook.PluginRedirectState("net-one"); !redirActive {
		t.Fatal("expected net-one Redirect hook preserved")
	}

	// 3. Explicit Configure(off) followed by same-ID upgrade preserves "off".
	it1, err = m.Configure(t.Context(), "net-one", ConfigPatch{
		Network: &NetworkConfig{DNSScope: "off", RedirectScope: "off"},
	})
	if err != nil {
		t.Fatalf("configure net-one off: %v", err)
	}
	if it1.NetworkConfig.DNSScope != "off" || it1.NetworkConfig.RedirectScope != "off" {
		t.Fatalf("expected net-one configured off, got %+v", it1.NetworkConfig)
	}
	pkg1v2 := buildShellPluginPkg(t, "net-one", "2.0.0", "#!/bin/sh\necho one-v2\n")
	it1v2, err := m.Install(t.Context(), bytes.NewReader(pkg1v2), int64(len(pkg1v2)), nil, "", 0)
	if err != nil {
		t.Fatalf("upgrade net-one v2: %v", err)
	}
	if it1v2.Manifest.Version != "2.0.0" || it1v2.NetworkConfig.DNSScope != "off" || it1v2.NetworkConfig.RedirectScope != "off" {
		t.Fatalf("expected upgrade to preserve off network config, got version=%s cfg=%+v", it1v2.Manifest.Version, it1v2.NetworkConfig)
	}
	if it1v2.NetworkStatus.DNSActive || it1v2.NetworkStatus.RedirectActive {
		t.Fatalf("expected upgraded net-one hooks to stay detached, got %+v", it1v2.NetworkStatus)
	}
}

func buildCustomManifestPluginPkg(t *testing.T, manifestJSON, runScript string, extraFiles map[string][]byte) ([]byte, int64) {
	t.Helper()
	src := t.TempDir()
	files := map[string][]byte{
		"manifest.json": []byte(manifestJSON),
		"bin/run.sh":    []byte(runScript),
	}
	for k, v := range extraFiles {
		files[k] = v
	}
	var expanded int64
	for rel, body := range files {
		expanded += int64(len(body))
		p := filepath.Join(src, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, body, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	var out bytes.Buffer
	if _, err := rpkg.Pack(context.Background(), src, &out, rpkg.PackOptions{Format: "tar.gz"}); err != nil {
		t.Fatalf("pack: %v", err)
	}
	return out.Bytes(), expanded
}

func TestTightFlashInPlaceRAMBackupMandatoryAndFullRestore(t *testing.T) {
	const floor int64 = 2560 << 10
	root := t.TempDir()
	runDir := t.TempDir()

	var freeMu sync.Mutex
	rootFree := func() int64 { return 50 << 20 }
	tmpFree := func() int64 { return 64 << 20 }
	freeFn := func(p string) (int64, error) {
		freeMu.Lock()
		defer freeMu.Unlock()
		if p == runDir {
			return tmpFree(), nil
		}
		return rootFree(), nil
	}

	m, err := New(Options{
		Root: root, Runtime: runDir, Floor: floor, MemoryCapMB: 64,
		Free: freeFn, DisableCgroup: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.StopAll(context.Background()) })

	pkgV1, _ := buildSizedCustomPluginPkg(t, "inplace-strict", "1.0.0", "#!/bin/sh\nsleep 30\n", 512<<10)
	if _, err := m.Install(t.Context(), bytes.NewReader(pkgV1), int64(len(pkgV1)), nil, "", 0); err != nil {
		t.Fatalf("install v1: %v", err)
	}
	tr := true
	if _, err := m.Configure(t.Context(), "inplace-strict", ConfigPatch{
		Values:    map[string]any{"note": "orig-note", "secret_key": "orig-secret"},
		Files:     map[string]string{"config.yaml": "mode: rule\norigin: v1\n"},
		Autostart: &tr,
	}); err != nil {
		t.Fatalf("configure v1: %v", err)
	}
	if _, err := m.Start(t.Context(), "inplace-strict"); err != nil {
		t.Fatalf("start v1: %v", err)
	}
	livePkgDir := filepath.Join(root, "inplace-strict", "pkg")
	liveConfigDir := filepath.Join(root, "inplace-strict", "config")
	liveValuesPath := filepath.Join(root, "inplace-strict", "values.json")
	origValuesRaw, err := os.ReadFile(liveValuesPath)
	if err != nil {
		t.Fatal(err)
	}
	oldSize := util.DirSizeBytes(livePkgDir)
	totalLive := oldSize + util.DirSizeBytes(liveConfigDir) + int64(len(origValuesRaw))
	const tightReserve int64 = 64 * 1024

	// (a) inPlace rejected when RAM backup lacks space; old pkg/, config/, values.json untouched.
	pkgV2Good, v2Exp := buildSizedCustomPluginPkg(t, "inplace-strict", "2.0.0", "#!/bin/sh\nsleep 30\n", 520<<10)
	freeMu.Lock()
	rootFree = func() int64 {
		if _, statErr := os.Stat(livePkgDir); statErr == nil {
			return floor + tightReserve + v2Exp - oldSize/2
		}
		return floor + tightReserve + v2Exp + oldSize/2
	}
	tmpFree = func() int64 { return totalLive + 4<<20 - 1 }
	freeMu.Unlock()

	if _, err := m.Install(t.Context(), bytes.NewReader(pkgV2Good), int64(len(pkgV2Good)), nil, "", 0); !errors.Is(err, ErrSpace) {
		t.Fatalf("expected ErrSpace when tmpfs lacks RAM backup headroom, got %v", err)
	}
	if inv := m.List(); len(inv.Items) != 1 || inv.Items[0].Manifest.Version != "1.0.0" || !inv.Items[0].Running {
		t.Fatalf("expected v1.0.0 intact & running after RAM backup rejection, got %+v", inv.Items)
	}
	if blob, err := os.Stat(filepath.Join(livePkgDir, "data", "blob.bin")); err != nil || blob.Size() != 512<<10 {
		t.Fatalf("expected v1 blob intact, info=%v err=%v", blob, err)
	}
	if cfgRaw, err := os.ReadFile(filepath.Join(liveConfigDir, "config.yaml")); err != nil || string(cfgRaw) != "mode: rule\norigin: v1\n" {
		t.Fatalf("expected v1 config.yaml intact, got %q err=%v", string(cfgRaw), err)
	}
	if entries, err := os.ReadDir(runDir); err == nil {
		for _, e := range entries {
			if strings.HasPrefix(e.Name(), ".rpkg-upgrade-bak-") {
				t.Fatalf("leaked RAM backup dir %s", e.Name())
			}
		}
	}

	// (b) Failure after livePkg deletion & v2 mutating config/values restores pkg/ + config/ + values.json.
	// Bind an ephemeral port (never served by corruptRun) so waitReady deterministically waits
	// for exit 1 instead of racing the 600ms empty-target grace window under heavy -race load.
	failLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	failPort := failLn.Addr().(*net.TCPAddr).Port
	_ = failLn.Close()
	corruptV2Manifest := `{
  "format": 1,
  "id": "inplace-strict",
  "name": "Tight inplace-strict",
  "version": "2.0.0",
  "arch": "any",
  "kind": "service",
  "entry": "bin/run.sh",
  "web_ui": {"port": ` + strconv.Itoa(failPort) + `, "path": "/"},
  "config_files": [
    {"name": "config.yaml", "default": "mode: v2\n"},
    {"name": "v2-extra.yaml", "default": "extra: true\n"}
  ]
}`
	corruptRun := "#!/bin/sh\necho corrupted > \"$RPKG_CONFIG_DIR/config.yaml\"\necho '{\"corrupted\":true}' > \"$RPKG_CONFIG_DIR/../values.json\"\nexit 1\n"
	pkgV2Corrupt, v2CorruptExp := buildCustomManifestPluginPkg(t, corruptV2Manifest, corruptRun, map[string][]byte{
		"ui-schema.json": []byte(`{"fields":[{"key":"note","label":"Note","type":"text"},{"key":"secret_key","label":"Secret","type":"secret"}]}`),
		"data/blob.bin":  bytes.Repeat([]byte("Y"), 520<<10),
	})
	freeMu.Lock()
	rootFree = func() int64 {
		if _, statErr := os.Stat(livePkgDir); statErr == nil {
			return floor + tightReserve + v2CorruptExp - oldSize/2
		}
		return floor + tightReserve + v2CorruptExp + oldSize/2
	}
	tmpFree = func() int64 { return 64 << 20 }
	freeMu.Unlock()

	if _, err := m.Install(t.Context(), bytes.NewReader(pkgV2Corrupt), int64(len(pkgV2Corrupt)), nil, "", 0); err == nil || !strings.Contains(err.Error(), "v1.0.0") {
		t.Fatalf("expected rollback to v1.0.0 error, got %v", err)
	}
	if cfgRaw, err := os.ReadFile(filepath.Join(liveConfigDir, "config.yaml")); err != nil || string(cfgRaw) != "mode: rule\norigin: v1\n" {
		t.Fatalf("expected config.yaml restored from RAM, got %q err=%v", string(cfgRaw), err)
	}
	if _, err := os.Stat(filepath.Join(liveConfigDir, "v2-extra.yaml")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected v2-extra.yaml removed after RAM restore, err=%v", err)
	}
	if gotVals, err := os.ReadFile(liveValuesPath); err != nil || !bytes.Equal(gotVals, origValuesRaw) {
		t.Fatalf("expected values.json restored byte-for-byte, got %q want %q err=%v", string(gotVals), string(origValuesRaw), err)
	}

	// (c) context.Canceled during upgraded start still rolls back to v1 and leaves v1 running.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	waitPort := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	marker := filepath.Join(t.TempDir(), "v2-started")
	cancelV2Manifest := `{
  "format": 1,
  "id": "inplace-strict",
  "name": "Tight inplace-strict",
  "version": "2.0.0",
  "arch": "any",
  "kind": "service",
  "entry": "bin/run.sh",
  "web_ui": {"port": ` + strconv.Itoa(waitPort) + `, "path": "/"},
  "config_files": [{"name": "config.yaml", "default": "mode: v2\n"}]
}`
	cancelRun := "#!/bin/sh\necho started > " + marker + "\nsleep 30\n"
	pkgV2Cancel, v2CancelExp := buildCustomManifestPluginPkg(t, cancelV2Manifest, cancelRun, map[string][]byte{
		"ui-schema.json": []byte(`{"fields":[{"key":"note","label":"Note","type":"text"},{"key":"secret_key","label":"Secret","type":"secret"}]}`),
		"data/blob.bin":  bytes.Repeat([]byte("W"), 520<<10),
	})
	freeMu.Lock()
	rootFree = func() int64 {
		if _, statErr := os.Stat(livePkgDir); statErr == nil {
			return floor + tightReserve + v2CancelExp - oldSize/2
		}
		return floor + tightReserve + v2CancelExp + oldSize/2
	}
	freeMu.Unlock()

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	go func() {
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			if _, statErr := os.Stat(marker); statErr == nil {
				cancel()
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
	}()
	_, err = m.Install(ctx, bytes.NewReader(pkgV2Cancel), int64(len(pkgV2Cancel)), nil, "", 0)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected wrapped context.Canceled on canceled upgrade start, got %v", err)
	}
	if inv := m.List(); len(inv.Items) != 1 || inv.Items[0].Manifest.Version != "1.0.0" || !inv.Items[0].Running {
		t.Fatalf("expected canceled upgrade rolled back to running v1.0.0, got %+v", inv.Items)
	}
	if blob, err := os.Stat(filepath.Join(livePkgDir, "data", "blob.bin")); err != nil || blob.Size() != 512<<10 {
		t.Fatalf("expected v1 blob restored after canceled upgrade, info=%v err=%v", blob, err)
	}
}

func TestAutoLANAtomicDualConflictAndUDPOnly(t *testing.T) {
	netHook := &fakeNetHook{}
	m, err := New(Options{
		Root:          t.TempDir(),
		Runtime:       t.TempDir(),
		Floor:         1024,
		MemoryCapMB:   64,
		LANIP:         netip.MustParseAddr("127.0.0.1"),
		Free:          func(string) (int64, error) { return 50 << 20, nil },
		Network:       netHook,
		DisableCgroup: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.StopAll(context.Background()) })

	// 1. Stopped & non-autostart DNS plugin does NOT hold "lan".
	dnsOnlyManifest := `{
  "format": 1, "id": "dns-only", "name": "DNS Only", "version": "1.0.0",
  "arch": "any", "kind": "service", "entry": "bin/run.sh",
  "network": {"dns_port": 1056}
}`
	dnsPkg, _ := buildCustomManifestPluginPkg(t, dnsOnlyManifest, "#!/bin/sh\nsleep 30\n", nil)
	dnsItem, err := m.Install(t.Context(), bytes.NewReader(dnsPkg), int64(len(dnsPkg)), nil, "", 0)
	if err != nil || dnsItem.NetworkConfig.DNSScope != "lan" {
		t.Fatalf("install dns-only: item=%+v err=%v", dnsItem, err)
	}

	// Because dns-only is stopped and autostart=false, a dual-capability plugin still gets both=lan!
	dual1Manifest := `{
  "format": 1, "id": "dual-free", "name": "Dual Free", "version": "1.0.0",
  "arch": "any", "kind": "service", "entry": "bin/run.sh",
  "network": {"dns_port": 1057, "redirect_tcp_port": 7892}
}`
	dual1Pkg, _ := buildCustomManifestPluginPkg(t, dual1Manifest, "#!/bin/sh\nsleep 30\n", nil)
	dual1Item, err := m.Install(t.Context(), bytes.NewReader(dual1Pkg), int64(len(dual1Pkg)), nil, "", 0)
	if err != nil || dual1Item.NetworkConfig.DNSScope != "lan" || dual1Item.NetworkConfig.RedirectScope != "lan" {
		t.Fatalf("expected stopped dns-only not to block dual-free, got cfg=%+v err=%v", dual1Item.NetworkConfig, err)
	}

	// 2. Active (autostart=true) DNS-only plugin holds DNS="lan"; a freshly installed dual plugin MUST get BOTH="off".
	autoOn := true
	if _, err := m.Configure(t.Context(), "dns-only", ConfigPatch{Autostart: &autoOn}); err != nil {
		t.Fatalf("enable autostart on dns-only: %v", err)
	}
	dual2Manifest := `{
  "format": 1, "id": "dual-conflict", "name": "Dual Conflict", "version": "1.0.0",
  "arch": "any", "kind": "service", "entry": "bin/run.sh",
  "network": {"dns_port": 1058, "redirect_udp_port": 7893}
}`
	dual2Pkg, _ := buildCustomManifestPluginPkg(t, dual2Manifest, "#!/bin/sh\nsleep 30\n", nil)
	dual2Item, err := m.Install(t.Context(), bytes.NewReader(dual2Pkg), int64(len(dual2Pkg)), nil, "", 0)
	if err != nil {
		t.Fatalf("install dual-conflict: %v", err)
	}
	if dual2Item.NetworkConfig.DNSScope != "off" || dual2Item.NetworkConfig.RedirectScope != "off" {
		t.Fatalf("expected atomic dual off on partial DNS conflict, got %+v", dual2Item.NetworkConfig)
	}

	// 3. UDP-only redirect plugin defaults to "lan" when redirect is uncontended.
	udpManifest := `{
  "format": 1, "id": "udp-only", "name": "UDP Only", "version": "1.0.0",
  "arch": "any", "kind": "service", "entry": "bin/run.sh",
  "network": {"redirect_udp_port": 7894}
}`
	udpPkg, _ := buildCustomManifestPluginPkg(t, udpManifest, "#!/bin/sh\nsleep 30\n", nil)
	udpItem, err := m.Install(t.Context(), bytes.NewReader(udpPkg), int64(len(udpPkg)), nil, "", 0)
	if err != nil || udpItem.NetworkConfig.RedirectScope != "lan" {
		t.Fatalf("expected udp-only plugin redirect_scope=lan, got cfg=%+v err=%v", udpItem.NetworkConfig, err)
	}
}

func TestPeekInventoryRedactsConfigAndDirectUIRequiresLANPorts(t *testing.T) {
	root := t.TempDir()
	m, err := New(Options{
		Root:          root,
		Runtime:       t.TempDir(),
		Floor:         1024,
		MemoryCapMB:   64,
		LANIP:         netip.MustParseAddr("192.168.5.1"),
		Free:          func(string) (int64, error) { return 50 << 20, nil },
		DisableCgroup: true,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Loopback-only UI (no network.lan_ports) -> DirectUIURL must be empty.
	loopManifest := `{
  "format": 1, "id": "loop-ui", "name": "Loop UI", "version": "1.0.0",
  "arch": "any", "kind": "service", "entry": "bin/run.sh",
  "web_ui": {"port": 18080, "path": "/ui/"}
}`
	loopPkg, _ := buildCustomManifestPluginPkg(t, loopManifest, "#!/bin/sh\nsleep 30\n", map[string][]byte{
		"ui-schema.json": []byte(`{"fields":[{"key":"note","label":"Note","type":"text"},{"key":"secret_key","label":"Secret","type":"secret"}]}`),
	})
	loopItem, err := m.Install(t.Context(), bytes.NewReader(loopPkg), int64(len(loopPkg)), nil, "", 0)
	if err != nil {
		t.Fatalf("install loop-ui: %v", err)
	}
	if loopItem.DirectUIURL != "" {
		t.Fatalf("expected empty DirectUIURL for loopback-only UI, got %q", loopItem.DirectUIURL)
	}
	if _, err := m.Configure(t.Context(), "loop-ui", ConfigPatch{
		Values: map[string]any{"note": "visible-in-list", "secret_key": "top-secret"},
	}); err != nil {
		t.Fatal(err)
	}

	// LAN-exposed UI (network.lan_ports declares 18081/tcp) -> DirectUIURL populated.
	lanManifest := `{
  "format": 1, "id": "lan-ui", "name": "LAN UI", "version": "1.0.0",
  "arch": "any", "kind": "service", "entry": "bin/run.sh",
  "network": {"lan_ports": ["18081/tcp"]},
  "web_ui": {"port": 18081, "path": "/panel/"}
}`
	lanPkg, _ := buildCustomManifestPluginPkg(t, lanManifest, "#!/bin/sh\nsleep 30\n", nil)
	lanItem, err := m.Install(t.Context(), bytes.NewReader(lanPkg), int64(len(lanPkg)), nil, "", 0)
	if err != nil {
		t.Fatalf("install lan-ui: %v", err)
	}
	if lanItem.DirectUIURL != "http://192.168.5.1:18081/panel/" {
		t.Fatalf("expected DirectUIURL http://192.168.5.1:18081/panel/, got %q", lanItem.DirectUIURL)
	}
	for _, pl := range m.Placements() {
		if pl.ID == "loop-ui" && pl.DirectUIURL != "" {
			t.Fatalf("expected empty placement DirectUIURL for loop-ui, got %q", pl.DirectUIURL)
		}
		if pl.ID == "lan-ui" && pl.DirectUIURL != "http://192.168.5.1:18081/panel/" {
			t.Fatalf("unexpected placement DirectUIURL for lan-ui: %q", pl.DirectUIURL)
		}
	}

	// List() retains schema-declared non-secret config, whereas PeekInventory clears Config & SecretSet.
	live := m.List()
	foundLive := false
	for _, it := range live.Items {
		if it.ID == "loop-ui" {
			foundLive = true
			if it.Config["note"] != "visible-in-list" || len(it.SecretSet) != 1 {
				t.Fatalf("expected List() to preserve masked config, got config=%+v secretSet=%v", it.Config, it.SecretSet)
			}
		}
	}
	if !foundLive {
		t.Fatal("loop-ui missing from List()")
	}
	peek := PeekInventory(root, "waiting")
	if peek.Available || peek.Reason != "waiting" || len(peek.Items) != 2 {
		t.Fatalf("unexpected PeekInventory envelope: %+v", peek)
	}
	for _, it := range peek.Items {
		if it.Config != nil || it.SecretSet != nil {
			t.Fatalf("PeekInventory leaked config or secret_set for %s: config=%v secret_set=%v", it.ID, it.Config, it.SecretSet)
		}
	}
}

func TestTightFlashStageFailureRecovery(t *testing.T) {
	const floor = 2560 << 10
	const id = "stage-demo"
	v1, _ := buildSizedShellPluginPkg(t, id, "1.0.0", 512<<10)
	v2, expanded := buildSizedShellPluginPkg(t, id, "2.0.0", 520<<10)
	v2Rep, err := rpkg.Inspect(t.Context(), bytes.NewReader(v2), int64(len(v2)), nil)
	if err != nil {
		t.Fatal(err)
	}
	if v2Rep.EstimatedDiskBytes > expanded {
		expanded = v2Rep.EstimatedDiskBytes
	}
	for _, tc := range []struct {
		name    string
		noSpace bool
	}{
		{"reclaim stage before restoring", false},
		{"keep RAM backup if restore fails", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root, runtime := t.TempDir(), t.TempDir()
			live := filepath.Join(root, id, "pkg")
			var upgrading, stageFailed, checkedBeforeCopy bool
			free := func(path string) (int64, error) {
				if path == runtime || !upgrading {
					return 64 << 20, nil
				}
				stages, err := filepath.Glob(filepath.Join(root, id, ".stage-*"))
				if err != nil {
					t.Fatal(err)
				}
				if len(stages) > 0 {
					// Fail the config copy after extraction has filled flash.
					if util.DirSizeBytes(stages[0]) < 520<<10 {
						t.Fatal("expected fully extracted stage")
					}
					stageFailed = true
					return floor, nil
				}
				if _, err := os.Stat(live); errors.Is(err, os.ErrNotExist) {
					if stageFailed {
						checkedBeforeCopy = true
						if tc.noSpace {
							return floor, nil
						}
					}
					return floor + 64*1024 + expanded, nil
				}
				return floor + 128*1024, nil
			}
			m, err := New(Options{Root: root, Runtime: runtime, Floor: floor, Free: free, DisableCgroup: true})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := m.Install(t.Context(), bytes.NewReader(v1), int64(len(v1)), nil, "", 0); err != nil {
				t.Fatal(err)
			}
			upgrading = true
			_, err = m.Install(t.Context(), bytes.NewReader(v2), int64(len(v2)), nil, "", 0)
			if !errors.Is(err, ErrSpace) || !checkedBeforeCopy {
				t.Fatalf("restore must check free space after stage removal and before copy: checked=%v err=%v", checkedBeforeCopy, err)
			}
			backups, globErr := filepath.Glob(filepath.Join(runtime, ".rpkg-upgrade-bak-*"))
			if globErr != nil {
				t.Fatal(globErr)
			}
			if tc.noSpace {
				if len(backups) != 1 || !strings.Contains(err.Error(), "恢复旧版 v1.0.0 失败") {
					t.Fatalf("missing backup or rollback failure: %v %v", backups, err)
				}
				if _, err := os.Stat(live); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("unexpected live package after failed preflight: %v", err)
				}
				live = filepath.Join(backups[0], "pkg")
			} else if len(backups) != 0 || !strings.Contains(err.Error(), "已自动从内存备份恢复旧版") {
				t.Fatalf("unexpected rollback: %v %v", backups, err)
			}
			if blob, err := os.Stat(filepath.Join(live, "data", "blob.bin")); err != nil || blob.Size() != 512<<10 {
				t.Fatalf("old package lost: %v %v", blob, err)
			}
		})
	}
}

func TestPluginNetworkEnvironment(t *testing.T) {
	for _, tc := range []struct {
		bridge string
		port   int
		want   string
	}{{"", 0, "br0:1054"}, {"br-lan", 5353, "br-lan:5353"}} {
		m, err := New(Options{Root: t.TempDir(), Runtime: t.TempDir(), LANBridge: tc.bridge, DNSPort: tc.port, DisableCgroup: true})
		if err != nil {
			t.Fatal(err)
		}
		const script = "#!/bin/sh\necho \"$RPKG_LAN_BRIDGE:$RPKG_DNS_PORT\"\n"
		item, err := m.InstallScript(t.Context(), ScriptSpec{ID: "env-test", Name: "env", RunScript: script, StopScript: script})
		if err != nil {
			t.Fatal(err)
		}
		manifest := m.plugins[item.ID].rec.Manifest
		logs := newLogRing(1024)
		rp, err := startProcess(manifest, m.pluginVars(manifest), logs, true)
		if err != nil {
			t.Fatal(err)
		}
		if err := <-rp.done; err != nil || strings.TrimSpace(logs.String()) != tc.want {
			t.Fatalf("entry: %q, %v", logs.String(), err)
		}
		res := runOneShot(t.Context(), manifest, manifest.Stop, nil, m.pluginVars(manifest), time.Second)
		if !res.OK || strings.TrimSpace(res.Output) != tc.want {
			t.Fatalf("stop: %+v", res)
		}
	}
}

func buildCustomManifestPkg(t *testing.T, manifestJSON string, extra map[string][]byte) []byte {
	t.Helper()
	src := t.TempDir()
	_ = os.MkdirAll(filepath.Join(src, "bin"), 0o755)
	_ = os.WriteFile(filepath.Join(src, "manifest.json"), []byte(manifestJSON), 0o644)
	_ = os.WriteFile(filepath.Join(src, "bin/run.sh"), []byte("#!/bin/sh\necho ok\nwhile true; do sleep 1; done\n"), 0o755)
	for rel, data := range extra {
		p := filepath.Join(src, filepath.FromSlash(rel))
		_ = os.MkdirAll(filepath.Dir(p), 0o755)
		_ = os.WriteFile(p, data, 0o644)
	}
	var buf bytes.Buffer
	if _, err := rpkg.Pack(context.Background(), src, &buf, rpkg.PackOptions{Format: "tar.gz"}); err != nil {
		t.Fatalf("pack custom manifest: %v", err)
	}
	return buf.Bytes()
}

func TestInstallDefaultMCPEnabledAndUpgradePreservation(t *testing.T) {
	m, err := New(Options{
		Root: t.TempDir(), Runtime: t.TempDir(), Floor: 1024, MemoryCapMB: 64,
		Free:          func(string) (int64, error) { return 50 << 20, nil },
		DisableCgroup: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.StopAll(context.Background()) })

	// 1. Fresh install without mcp.expose_status stays disabled.
	noMCP := buildCustomManifestPkg(t, `{"format":1,"id":"plain-svc","name":"Plain","version":"1.0.0","arch":"any","kind":"service","entry":"bin/run.sh"}`, nil)
	it, err := m.Install(t.Context(), bytes.NewReader(noMCP), int64(len(noMCP)), nil, "", 0)
	if err != nil || it.MCPEnabled {
		t.Fatalf("plain install: item=%+v err=%v", it, err)
	}

	// 2. Fresh install with mcp.expose_status: true defaults to enabled.
	withMCPv1 := buildCustomManifestPkg(t, `{"format":1,"id":"mcp-svc","name":"MCP Svc","version":"1.0.0","arch":"any","kind":"service","entry":"bin/run.sh","mcp":{"expose_status":true}}`, nil)
	it, err = m.Install(t.Context(), bytes.NewReader(withMCPv1), int64(len(withMCPv1)), nil, "", 0)
	if err != nil || !it.MCPEnabled {
		t.Fatalf("expected default MCPEnabled=true, got %+v err=%v", it, err)
	}

	// 3. User disables MCP -> upgrade preserves user choice (stays false).
	fa := false
	it, err = m.Configure(t.Context(), "mcp-svc", ConfigPatch{MCPEnabled: &fa})
	if err != nil || it.MCPEnabled {
		t.Fatalf("configure disable mcp: %+v err=%v", it, err)
	}
	withMCPv2 := buildCustomManifestPkg(t, `{"format":1,"id":"mcp-svc","name":"MCP Svc","version":"1.0.1","revision":2,"arch":"any","kind":"service","entry":"bin/run.sh","mcp":{"expose_status":true}}`, nil)
	it, err = m.Install(t.Context(), bytes.NewReader(withMCPv2), int64(len(withMCPv2)), nil, "", 0)
	if err != nil || it.MCPEnabled {
		t.Fatalf("upgrade must preserve explicit MCPEnabled=false, got %+v err=%v", it, err)
	}
}

func TestPluginPackageAndCustomIconLifecycle(t *testing.T) {
	freeBytes := int64(50 << 20)
	m, err := New(Options{
		Root: t.TempDir(), Runtime: t.TempDir(), Floor: 2621440, MemoryCapMB: 64,
		Free:          func(string) (int64, error) { return freeBytes, nil },
		DisableCgroup: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.StopAll(context.Background()) })

	svgPkg := []byte(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16"></svg>`)
	pngCustom := []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n', 0, 0, 0, 1}
	v1 := buildCustomManifestPkg(t, `{"format":1,"id":"icon-svc","name":"Icon Svc","version":"1.0.0","arch":"any","kind":"service","entry":"bin/run.sh","icon":"icon.svg","web_ui":{"static_dir":"web","mount":"menu"}}`, map[string][]byte{
		"icon.svg":       svgPkg,
		"web/index.html": []byte("<h1>hi</h1>"),
	})
	it, err := m.Install(t.Context(), bytes.NewReader(v1), int64(len(v1)), nil, "", 0)
	if err != nil {
		t.Fatal(err)
	}
	if it.IconURL == "" || it.CustomIcon {
		t.Fatalf("expected package icon URL with custom=false, got %+v", it)
	}
	raw, mime, err := m.Icon("icon-svc")
	if err != nil || mime != "image/svg+xml" || !bytes.Equal(raw, svgPkg) {
		t.Fatalf("package Icon() = (%q, %q, %v)", raw, mime, err)
	}
	if pls := m.Placements(); len(pls) != 1 || pls[0].IconURL != it.IconURL {
		t.Fatalf("placements missing icon_url: %+v", pls)
	}

	// Upload custom PNG icon -> overrides package icon and survives upgrade.
	it, err = m.SetIcon("icon-svc", "custom.png", pngCustom)
	if err != nil || !it.CustomIcon || !strings.HasPrefix(it.IconURL, "/api/v1/rpkg/icon-svc/icon?v=") {
		t.Fatalf("SetIcon() = %+v err=%v", it, err)
	}
	raw, mime, err = m.Icon("icon-svc")
	if err != nil || mime != "image/png" || !bytes.Equal(raw, pngCustom) {
		t.Fatalf("custom Icon() = (%x, %q, %v)", raw, mime, err)
	}

	v2 := buildCustomManifestPkg(t, `{"format":1,"id":"icon-svc","name":"Icon Svc","version":"1.0.1","revision":2,"arch":"any","kind":"service","entry":"bin/run.sh","icon":"icon.svg","web_ui":{"static_dir":"web","mount":"menu"}}`, map[string][]byte{
		"icon.svg":       svgPkg,
		"web/index.html": []byte("<h1>hi v2</h1>"),
	})
	it, err = m.Install(t.Context(), bytes.NewReader(v2), int64(len(v2)), nil, "", 0)
	if err != nil || !it.CustomIcon {
		t.Fatalf("upgrade must preserve custom icon: %+v err=%v", it, err)
	}

	// Flash floor check rejects icon upload when free space is below floor.
	freeBytes = 2621440
	if _, err := m.SetIcon("icon-svc", "too-tight.svg", svgPkg); !errors.Is(err, ErrSpace) {
		t.Fatalf("expected ErrSpace on low flash, got %v", err)
	}
	freeBytes = 50 << 20

	// ClearIcon reverts cleanly to packaged icon.svg.
	it, err = m.ClearIcon("icon-svc")
	if err != nil || it.CustomIcon || it.IconURL == "" {
		t.Fatalf("ClearIcon() = %+v err=%v", it, err)
	}
	raw, mime, err = m.Icon("icon-svc")
	if err != nil || mime != "image/svg+xml" || !bytes.Equal(raw, svgPkg) {
		t.Fatalf("reverted Icon() = (%q, %q, %v)", raw, mime, err)
	}
}

func TestPluginEnvInjectsValidCAFileOnly(t *testing.T) {
	manifest := rpkg.Manifest{ID: "ddns-ca", Version: "1.0.0", Kind: "service"}
	hasSSL := func(env []string) (string, bool) {
		for _, kv := range env {
			if strings.HasPrefix(kv, "SSL_CERT_FILE=") {
				return strings.TrimPrefix(kv, "SSL_CERT_FILE="), true
			}
		}
		return "", false
	}

	// 1. Existing non-empty regular file injects SSL_CERT_FILE into plugin env.
	caPath := filepath.Join(t.TempDir(), "ca-certificates.crt")
	if err := os.WriteFile(caPath, []byte("-----BEGIN CERTIFICATE-----\nTEST\n-----END CERTIFICATE-----\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	mValid, err := New(Options{
		Root:          filepath.Join(t.TempDir(), "rpkg"),
		Runtime:       filepath.Join(t.TempDir(), "run"),
		CAFile:        caPath,
		DisableCgroup: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	vars := mValid.pluginVars(manifest)
	if vars["SSL_CERT_FILE"] != caPath {
		t.Fatalf("pluginVars SSL_CERT_FILE = %q, want %q", vars["SSL_CERT_FILE"], caPath)
	}
	if got, ok := hasSSL(buildPluginEnv(manifest, vars)); !ok || got != caPath {
		t.Fatalf("buildPluginEnv SSL_CERT_FILE = (%q, %v), want (%q, true)", got, ok, caPath)
	}

	// 2. Unset, missing, zero-byte, and directory CAFile paths must NOT inject SSL_CERT_FILE.
	emptyFile := filepath.Join(t.TempDir(), "empty.crt")
	if err := os.WriteFile(emptyFile, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	for name, badPath := range map[string]string{
		"empty":   "",
		"missing": filepath.Join(t.TempDir(), "missing.crt"),
		"zero":    emptyFile,
		"dir":     t.TempDir(),
	} {
		t.Run(name, func(t *testing.T) {
			m, err := New(Options{
				Root:          filepath.Join(t.TempDir(), "rpkg"),
				Runtime:       filepath.Join(t.TempDir(), "run"),
				CAFile:        badPath,
				DisableCgroup: true,
			})
			if err != nil {
				t.Fatal(err)
			}
			if got, ok := hasSSL(buildPluginEnv(manifest, m.pluginVars(manifest))); ok {
				t.Fatalf("unexpected SSL_CERT_FILE=%q for %s CAFile", got, name)
			}
		})
	}
}
