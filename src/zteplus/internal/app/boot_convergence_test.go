package app

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"zteplus/internal/clock"
	"zteplus/internal/config"
	"zteplus/internal/dnsguard"
	"zteplus/internal/model"
	"zteplus/internal/rpkg"
	"zteplus/internal/rpkghost"
	"zteplus/internal/stewards"
)

type fakeWANProcReader struct {
	iface string
}

func (r fakeWANProcReader) ReadFile(path string) ([]byte, error) {
	if path == "/proc/net/dev" {
		body := fmt.Sprintf("Inter-|\n face |bytes\n%s: 100 1 0 0 0 0 0 0 200 1 0 0 0 0 0 0\n", r.iface)
		return []byte(body), nil
	}
	return nil, os.ErrNotExist
}

func waitForCondition(t *testing.T, timeout time.Duration, cond func() bool, msg string) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("timed out after %s: %s", timeout, msg)
}

func TestPostWANSNTPRetryTransitionsCooldownAndStops(t *testing.T) {
	dir := t.TempDir()
	var nowMu sync.Mutex
	curNow := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	getNow := func() time.Time {
		nowMu.Lock()
		defer nowMu.Unlock()
		return curNow
	}
	advance := func(d time.Duration) {
		nowMu.Lock()
		curNow = curNow.Add(d)
		nowMu.Unlock()
	}

	var syncCalls atomic.Int32
	var syncOK atomic.Bool
	a, err := New(Options{
		ConfigPath:      filepath.Join(dir, "config", "config.json"),
		RuntimeDir:      filepath.Join(dir, "run"),
		PluginDir:       filepath.Join(dir, "plugins"),
		PluginConfigDir: filepath.Join(dir, "plugin-config"),
		BinDir:          filepath.Join(dir, "bin"),
		Plane:           &fakePlane{guard: true},
		NoClockWrite:    false,
		Now:             getNow,
		ClockSync: func(context.Context) clock.StartupResult {
			syncCalls.Add(1)
			ok := syncOK.Load()
			return clock.StartupResult{
				Before:  getNow(),
				After:   getNow(),
				Epoch:   clock.BuildEpoch(),
				Clamped: !ok,
				SNTPOK:  ok,
			}
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = a.Close(context.Background()) }()

	a.live.Store(true)
	a.setClockResult(clock.StartupResult{Clamped: true, SNTPOK: false, Epoch: clock.BuildEpoch()})

	var linkUp atomic.Bool
	a.hostEvents.wanLinkProbe = func(iface string) bool {
		return iface == "ppp0" && linkUp.Load()
	}

	t0 := getNow()
	// Initial prime with WAN down must not trigger SNTP.
	a.publishWANEvent(model.WANStatus{Iface: "ppp0", UpdatedAt: t0})
	time.Sleep(25 * time.Millisecond)
	if got := syncCalls.Load(); got != 0 {
		t.Fatalf("syncCalls after down prime = %d, want 0", got)
	}

	// First down->up transition triggers SNTP immediately (fails with SNTPOK=false).
	linkUp.Store(true)
	a.publishWANEvent(model.WANStatus{Iface: "ppp0", UpdatedAt: t0.Add(2 * time.Second)})
	waitForCondition(t, time.Second, func() bool { return syncCalls.Load() == 1 }, "first post-WAN SNTP retry")
	waitForCondition(t, time.Second, func() bool {
		a.sntpRetryMu.Lock()
		defer a.sntpRetryMu.Unlock()
		return !a.sntpRetryActive
	}, "first retry cleared sntpRetryActive")

	// Repeat down->up and non-transition retry inside 2m cooldown must be suppressed.
	advance(30 * time.Second)
	linkUp.Store(false)
	a.publishWANEvent(model.WANStatus{Iface: "ppp0", UpdatedAt: t0.Add(4 * time.Second)})
	linkUp.Store(true)
	a.publishWANEvent(model.WANStatus{Iface: "ppp0", UpdatedAt: t0.Add(6 * time.Second)})
	a.maybeRetrySNTP(context.Background(), false)
	time.Sleep(25 * time.Millisecond)
	if got := syncCalls.Load(); got != 1 {
		t.Fatalf("syncCalls within cooldown = %d, want 1", got)
	}

	// After cooldown expires, retry succeeds and flips ClockResult().SNTPOK = true.
	advance(2 * time.Minute)
	syncOK.Store(true)
	a.maybeRetrySNTP(context.Background(), false)
	waitForCondition(t, time.Second, func() bool {
		return syncCalls.Load() == 2 && a.ClockResult().SNTPOK
	}, "second retry synced SNTP")

	// Once SNTPOK is true, further WAN transitions and calls never retry again.
	advance(10 * time.Minute)
	linkUp.Store(false)
	a.publishWANEvent(model.WANStatus{Iface: "ppp0", UpdatedAt: t0.Add(8 * time.Second)})
	linkUp.Store(true)
	a.publishWANEvent(model.WANStatus{Iface: "ppp0", UpdatedAt: t0.Add(10 * time.Second)})
	a.maybeRetrySNTP(context.Background(), true)
	a.maybeRetrySNTP(context.Background(), false)
	time.Sleep(25 * time.Millisecond)
	if got := syncCalls.Load(); got != 2 {
		t.Fatalf("syncCalls after SNTPOK=true = %d, want 2", got)
	}
}

func TestPostWANSNTPRetrySkipsOfflineMockPlaneAndNoClockWrite(t *testing.T) {
	t.Run("mock_plane_without_clocksync", func(t *testing.T) {
		dir := t.TempDir()
		a, err := New(Options{
			ConfigPath:      filepath.Join(dir, "config", "config.json"),
			RuntimeDir:      filepath.Join(dir, "run"),
			PluginDir:       filepath.Join(dir, "plugins"),
			PluginConfigDir: filepath.Join(dir, "plugin-config"),
			BinDir:          filepath.Join(dir, "bin"),
			Plane:           &fakePlane{guard: true},
			NoClockWrite:    false,
		})
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = a.Close(context.Background()) }()
		a.live.Store(true)
		a.maybeRetrySNTP(context.Background(), true)
		a.sntpRetryMu.Lock()
		active, last := a.sntpRetryActive, a.sntpRetryLast
		a.sntpRetryMu.Unlock()
		if active || !last.IsZero() {
			t.Fatalf("mock plane without ClockSync unexpectedly ran SNTP retry (active=%v last=%v)", active, last)
		}
	})

	t.Run("no_clock_write", func(t *testing.T) {
		dir := t.TempDir()
		var calls atomic.Int32
		a, err := New(Options{
			ConfigPath:      filepath.Join(dir, "config", "config.json"),
			RuntimeDir:      filepath.Join(dir, "run"),
			PluginDir:       filepath.Join(dir, "plugins"),
			PluginConfigDir: filepath.Join(dir, "plugin-config"),
			BinDir:          filepath.Join(dir, "bin"),
			Plane:           &fakePlane{guard: true},
			NoClockWrite:    true,
			ClockSync: func(context.Context) clock.StartupResult {
				calls.Add(1)
				return clock.StartupResult{SNTPOK: true}
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = a.Close(context.Background()) }()
		a.live.Store(true)
		a.maybeRetrySNTP(context.Background(), true)
		time.Sleep(25 * time.Millisecond)
		if calls.Load() != 0 {
			t.Fatalf("NoClockWrite=true ran ClockSync %d times", calls.Load())
		}
	})
}

func packAndInstallNetPlugin(t *testing.T, dir, markerPath string) {
	t.Helper()
	src := filepath.Join(dir, "pkg-src")
	if err := os.MkdirAll(src, 0o755); err != nil {
		t.Fatal(err)
	}
	manifest := `{"format":1,"id":"net-demo","name":"Net Demo","version":"1.0.0","arch":"any","kind":"service","entry":"run.sh","network":{"dns_port":15353}}`
	if err := os.WriteFile(filepath.Join(src, "manifest.json"), []byte(manifest), 0o644); err != nil {
		t.Fatal(err)
	}
	// Exit immediately after writing the marker so rpkghost.waitReady returns
	// right away without waiting 30s for a fake DNS socket.
	script := fmt.Sprintf("#!/bin/sh\necho started > %q\nexit 0\n", markerPath)
	if err := os.WriteFile(filepath.Join(src, "run.sh"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	if _, err := rpkg.Pack(context.Background(), src, &buf, rpkg.PackOptions{}); err != nil {
		t.Fatal(err)
	}
	data := buf.Bytes()

	a := openPluginHost(t, dir)
	simulateCoreReady(t, a)
	a.ActivatePlugins(context.Background(), func(context.Context) error { return nil })
	if _, err := a.RPKGInstall(context.Background(), bytes.NewReader(data), int64(len(data)), nil, "", 0); err != nil {
		t.Fatal(err)
	}
	auto := true
	if _, err := a.RPKGConfigure(context.Background(), "net-demo", rpkghost.ConfigPatch{Autostart: &auto}); err != nil {
		t.Fatal(err)
	}
	if err := a.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func openWANWaitApp(t *testing.T, dir string, maxWait, poll, settle time.Duration, syncFn func(context.Context) clock.StartupResult) *App {
	t.Helper()
	a, err := New(Options{
		ConfigPath:      filepath.Join(dir, "config", "config.json"),
		RuntimeDir:      filepath.Join(dir, "run"),
		PluginDir:       filepath.Join(dir, "plugins"),
		PluginConfigDir: filepath.Join(dir, "plugin-config"),
		BinDir:          filepath.Join(dir, "bin"),
		Plane:           &fakePlane{guard: true},
		NoClockWrite:    syncFn == nil,
		ClockSync:       syncFn,
	})
	if err != nil {
		t.Fatal(err)
	}
	// Use ephemeral loopback ports so offline tests never conflict with :1054.
	a.dns = dnsguard.New(dnsguard.Config{
		Listen:         "127.0.0.1:0",
		UpstreamListen: "127.0.0.1:0",
		Upstream:       "127.0.0.1:53",
	})
	a.sidestore = stewards.NewSideStoreReflector(&fakeCmdRunner{}, "br0")
	a.ip6 = stewards.NewIPv6Guard(&fakeCmdRunner{})
	a.mon = stewards.NewMonitor(fakeWANProcReader{iface: "ppp0"}, "ppp0", time.Now, nil)
	a.mon.Tick()
	a.pluginHost.wanWaitForce.Store(true)
	a.pluginHost.wanWaitMax = maxWait
	a.pluginHost.wanWaitPoll = poll
	a.pluginHost.wanSettleDelay = settle
	a.freeFunc = func(string) (int64, error) { return 20 << 20, nil }
	t.Cleanup(func() { _ = a.Close(context.Background()) })
	simulateCoreReady(t, a)
	return a
}

func TestPluginWANWaitEarlyReleaseTimeoutAndRescueWithoutDeadlock(t *testing.T) {
	t.Run("wan_up_early_release", func(t *testing.T) {
		dir := t.TempDir()
		marker := filepath.Join(dir, "started.marker")
		packAndInstallNetPlugin(t, dir, marker)

		var syncCalls atomic.Int32
		a := openWANWaitApp(t, dir, 5*time.Second, 10*time.Millisecond, 20*time.Millisecond, func(context.Context) clock.StartupResult {
			syncCalls.Add(1)
			return clock.StartupResult{SNTPOK: true}
		})
		a.setClockResult(clock.StartupResult{Clamped: true, SNTPOK: false})

		var linkUp atomic.Bool
		a.hostEvents.wanLinkProbe = func(iface string) bool {
			return iface == "ppp0" && linkUp.Load()
		}

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		done := make(chan struct{})
		start := time.Now()
		go func() {
			defer close(done)
			a.ActivatePlugins(ctx, func(context.Context) error { return nil })
		}()

		waitForCondition(t, time.Second, func() bool {
			return a.pluginHost.bootCancel.Load() != nil
		}, "ActivatePlugins entered WAN wait")

		// pluginHost.mu must NOT be held during the WAN readiness wait.
		if !a.pluginHost.mu.TryLock() {
			t.Fatal("pluginHost.mu remained locked during WAN wait")
		}
		a.pluginHost.mu.Unlock()

		if _, err := os.Stat(marker); !os.IsNotExist(err) {
			t.Fatalf("plugin started before WAN came up: %v", err)
		}

		linkUp.Store(true)
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatal("ActivatePlugins did not release early when WAN came up")
		}
		if elapsed := time.Since(start); elapsed >= 3*time.Second {
			t.Fatalf("expected early release, took %s", elapsed)
		}
		waitForCondition(t, time.Second, func() bool {
			_, err := os.Stat(marker)
			return err == nil
		}, "plugin started after WAN came up")
		waitForCondition(t, time.Second, func() bool {
			return syncCalls.Load() == 1 && a.ClockResult().SNTPOK
		}, "SNTP triggered on WAN readiness")
	})

	t.Run("timeout_fallback", func(t *testing.T) {
		dir := t.TempDir()
		marker := filepath.Join(dir, "started.marker")
		packAndInstallNetPlugin(t, dir, marker)

		a := openWANWaitApp(t, dir, 80*time.Millisecond, 10*time.Millisecond, 10*time.Millisecond, nil)
		a.hostEvents.wanLinkProbe = func(string) bool { return false }

		start := time.Now()
		a.ActivatePlugins(context.Background(), func(context.Context) error { return nil })
		if elapsed := time.Since(start); elapsed < 70*time.Millisecond || elapsed > 2*time.Second {
			t.Fatalf("unexpected timeout wait duration: %s", elapsed)
		}
		waitForCondition(t, time.Second, func() bool {
			_, err := os.Stat(marker)
			return err == nil
		}, "plugin started after WAN wait timeout")
	})

	t.Run("rescue_disable_cancels_immediately", func(t *testing.T) {
		dir := t.TempDir()
		marker := filepath.Join(dir, "started.marker")
		packAndInstallNetPlugin(t, dir, marker)

		a := openWANWaitApp(t, dir, 10*time.Second, 15*time.Millisecond, 20*time.Millisecond, nil)
		a.hostEvents.wanLinkProbe = func(string) bool { return false }

		done := make(chan struct{})
		go func() {
			defer close(done)
			a.ActivatePlugins(context.Background(), func(context.Context) error { return nil })
		}()
		waitForCondition(t, time.Second, func() bool {
			return a.pluginHost.bootCancel.Load() != nil
		}, "ActivatePlugins entered WAN wait")

		start := time.Now()
		if err := a.disablePlugins(context.Background()); err != nil {
			t.Fatalf("disablePlugins failed: %v", err)
		}
		if elapsed := time.Since(start); elapsed > time.Second {
			t.Fatalf("disablePlugins blocked behind WAN wait for %s", elapsed)
		}
		select {
		case <-done:
		case <-time.After(time.Second):
			t.Fatal("ActivatePlugins did not abort promptly on disablePlugins")
		}
		if a.pluginHost.bootCancel.Load() != nil {
			t.Fatal("bootCancel not cleared after abort")
		}
		if _, err := os.Stat(marker); !os.IsNotExist(err) {
			t.Fatalf("plugin unexpectedly started after rescue disable: %v", err)
		}
	})

	t.Run("ctx_cancel_aborts_immediately", func(t *testing.T) {
		dir := t.TempDir()
		marker := filepath.Join(dir, "started.marker")
		packAndInstallNetPlugin(t, dir, marker)

		a := openWANWaitApp(t, dir, 10*time.Second, 15*time.Millisecond, 20*time.Millisecond, nil)
		a.hostEvents.wanLinkProbe = func(string) bool { return false }

		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() {
			defer close(done)
			a.ActivatePlugins(ctx, func(context.Context) error { return nil })
		}()
		waitForCondition(t, time.Second, func() bool {
			return a.pluginHost.bootCancel.Load() != nil
		}, "ActivatePlugins entered WAN wait")

		cancel()
		select {
		case <-done:
		case <-time.After(time.Second):
			t.Fatal("ActivatePlugins did not abort promptly on ctx cancel")
		}
		if _, err := os.Stat(marker); !os.IsNotExist(err) {
			t.Fatalf("plugin unexpectedly started after ctx cancel: %v", err)
		}
	})

	t.Run("disabled_network_hooks_skip_wait", func(t *testing.T) {
		dir := t.TempDir()
		marker := filepath.Join(dir, "started.marker")
		packAndInstallNetPlugin(t, dir, marker)

		a := openPluginHost(t, dir)
		simulateCoreReady(t, a)
		a.ActivatePlugins(context.Background(), func(context.Context) error { return nil })
		m := a.pluginHost.signed.Load()
		if !hasAutostartNetworkPlugin(m) {
			t.Fatal("expected enabled network plugin to require WAN wait")
		}
		if _, err := a.RPKGConfigure(context.Background(), "net-demo", rpkghost.ConfigPatch{
			Network: &rpkghost.NetworkConfig{DNSScope: "off", RedirectScope: "off"},
		}); err != nil {
			t.Fatal(err)
		}
		if hasAutostartNetworkPlugin(m) {
			t.Fatal("expected plugin with dns_scope=off and redirect_scope=off to skip WAN wait")
		}
		if _, err := a.RPKGConfigure(context.Background(), "net-demo", rpkghost.ConfigPatch{
			Network: &rpkghost.NetworkConfig{DNSScope: "devices", RedirectScope: "off"},
		}); err != nil {
			t.Fatal(err)
		}
		if !hasAutostartNetworkPlugin(m) {
			t.Fatal("expected plugin with dns_scope=devices to require WAN wait")
		}
	})
}

// startFakeDNSServer starts a loopback UDP DNS server answering A queries with
// the configured IPv4 addresses (pure stdlib, 100% offline).
func startFakeDNSServer(t *testing.T, answers []netip.Addr) (port int, queries *atomic.Int32) {
	t.Helper()
	conn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var count atomic.Int32
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 512)
		for {
			n, addr, err := conn.ReadFrom(buf)
			if err != nil {
				return
			}
			if n < 12 {
				continue
			}
			count.Add(1)
			pkt := buf[:n]
			// Locate end of QNAME.
			idx := 12
			for idx < n && pkt[idx] != 0 {
				idx += int(pkt[idx]) + 1
			}
			if idx+5 > n {
				continue
			}
			qtype := binary.BigEndian.Uint16(pkt[idx+1 : idx+3])
			qEnd := idx + 5

			var resp bytes.Buffer
			resp.Write(pkt[:2])
			hdr := make([]byte, 10)
			binary.BigEndian.PutUint16(hdr[0:2], 0x8180) // QR=1, RD=1, RA=1, NOERROR
			binary.BigEndian.PutUint16(hdr[2:4], 1)      // QDCOUNT=1
			if qtype == 1 {                              // A query
				binary.BigEndian.PutUint16(hdr[4:6], uint16(len(answers)))
			}
			resp.Write(hdr)
			resp.Write(pkt[12:qEnd])
			if qtype == 1 {
				for _, ip := range answers {
					a4 := ip.As4()
					resp.Write([]byte{0xc0, 0x0c})             // pointer to QNAME
					resp.Write([]byte{0x00, 0x01, 0x00, 0x01}) // TYPE=A, CLASS=IN
					resp.Write([]byte{0x00, 0x00, 0x00, 0x3c}) // TTL=60
					resp.Write([]byte{0x00, 0x04})             // RDLENGTH=4
					resp.Write(a4[:])
				}
			}
			_, _ = conn.WriteTo(resp.Bytes(), addr)
		}
	}()
	t.Cleanup(func() {
		_ = conn.Close()
		<-done
	})
	return conn.LocalAddr().(*net.UDPAddr).Port, &count
}

func TestNotifyDialerLoopbackDNSFallbackAndSSRFBlock(t *testing.T) {
	primaryFail := func(context.Context, string, string) ([]netip.Addr, error) {
		return nil, errors.New("primary dns unavailable")
	}

	t.Run("fallback_allows_public_ip_via_injected_dial", func(t *testing.T) {
		port, queries := startFakeDNSServer(t, []netip.Addr{netip.MustParseAddr("198.51.100.10")})
		var dialed string
		c1, c2 := net.Pipe()
		defer c1.Close()
		defer c2.Close()
		dial := notifyDialerWithDeps("192.168.5.1", port, []int{9099}, primaryFail, func(_ context.Context, _, addr string) (net.Conn, error) {
			dialed = addr
			return c1, nil
		})
		conn, err := dial(context.Background(), "tcp", "hook.example.test:443")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if conn != c1 {
			t.Fatal("expected injected pipe conn")
		}
		if queries.Load() == 0 {
			t.Fatal("expected loopback fallback DNS query")
		}
		if dialed != "198.51.100.10:443" {
			t.Fatalf("dialed = %q, want 198.51.100.10:443", dialed)
		}
	})

	t.Run("fallback_blocks_loopback_ip", func(t *testing.T) {
		port, queries := startFakeDNSServer(t, []netip.Addr{netip.MustParseAddr("127.0.0.1")})
		var dialCalled bool
		dial := notifyDialerWithDeps("192.168.5.1", port, []int{9099}, primaryFail, func(context.Context, string, string) (net.Conn, error) {
			dialCalled = true
			return nil, errors.New("should not dial")
		})
		_, err := dial(context.Background(), "tcp", "evil.example.test:443")
		if err == nil || !strings.Contains(err.Error(), "本机回环") {
			t.Fatalf("err = %v, want loopback block", err)
		}
		if queries.Load() == 0 || dialCalled {
			t.Fatalf("queries=%d dialCalled=%v", queries.Load(), dialCalled)
		}
	})

	t.Run("fallback_blocks_router_internal_ip_and_port", func(t *testing.T) {
		port, queries := startFakeDNSServer(t, []netip.Addr{netip.MustParseAddr("192.168.5.1")})
		var dialCalled bool
		dial := notifyDialerWithDeps("192.168.5.1", port, []int{9099}, primaryFail, func(context.Context, string, string) (net.Conn, error) {
			dialCalled = true
			return nil, errors.New("should not dial")
		})
		_, err := dial(context.Background(), "tcp", "router.example.test:9099")
		if err == nil || !strings.Contains(err.Error(), "路由器内部管理端口") {
			t.Fatalf("err = %v, want router internal port block", err)
		}
		if queries.Load() == 0 || dialCalled {
			t.Fatalf("queries=%d dialCalled=%v", queries.Load(), dialCalled)
		}
	})

	t.Run("fallback_blocks_mixed_public_and_loopback", func(t *testing.T) {
		port, queries := startFakeDNSServer(t, []netip.Addr{
			netip.MustParseAddr("198.51.100.10"),
			netip.MustParseAddr("127.0.0.1"),
		})
		var dialCalled bool
		dial := notifyDialerWithDeps("192.168.5.1", port, []int{9099}, primaryFail, func(context.Context, string, string) (net.Conn, error) {
			dialCalled = true
			return nil, errors.New("should not dial")
		})
		_, err := dial(context.Background(), "tcp", "mixed.example.test:443")
		if err == nil || !strings.Contains(err.Error(), "本机回环") {
			t.Fatalf("err = %v, want loopback block on mixed records", err)
		}
		if queries.Load() == 0 || dialCalled {
			t.Fatalf("queries=%d dialCalled=%v", queries.Load(), dialCalled)
		}
	})

	t.Run("no_fallback_when_ctx_cancelled_or_port_zero", func(t *testing.T) {
		port, queries := startFakeDNSServer(t, []netip.Addr{netip.MustParseAddr("198.51.100.10")})
		dial := notifyDialerWithDeps("192.168.5.1", 0, []int{9099}, primaryFail, func(context.Context, string, string) (net.Conn, error) {
			return nil, errors.New("should not dial")
		})
		if _, err := dial(context.Background(), "tcp", "hook.example.test:443"); err == nil {
			t.Fatal("expected error with realDNSPort=0")
		}
		dialWithPort := notifyDialerWithDeps("192.168.5.1", port, []int{9099}, primaryFail, func(context.Context, string, string) (net.Conn, error) {
			return nil, errors.New("should not dial")
		})
		cancelled, cancel := context.WithCancel(context.Background())
		cancel()
		if _, err := dialWithPort(cancelled, "tcp", "hook.example.test:443"); err == nil {
			t.Fatal("expected error with cancelled ctx")
		}
		if got := queries.Load(); got != 0 {
			t.Fatalf("queries = %d, want 0", got)
		}
	})
}

func TestVendorOrchStewardDefaultsToReady(t *testing.T) {
	a := newTestApp(t)
	if got := a.vendor.Last().UU.State; got != "" {
		t.Fatalf("expected uninitialized vendor state to be empty, got %q", got)
	}
	var vendorState string
	for _, s := range a.Status().Stewards {
		if s.ID == "vendor-orch" {
			vendorState = s.State
			break
		}
	}
	if vendorState != "ready" {
		t.Fatalf("vendor-orch state before scan = %q, want ready", vendorState)
	}

	a.vendor = stewards.NewVendorOrch(filepath.Join(t.TempDir(), "missing-proc"), config.Default().Dataplane.UUDPorts)
	a.vendor.Scan()
	for _, s := range a.Status().Stewards {
		if s.ID == "vendor-orch" {
			vendorState = s.State
			break
		}
	}
	if vendorState != "absent" {
		t.Fatalf("vendor-orch state after scan = %q, want absent", vendorState)
	}
}

func TestSyncClockPreservesClampedWarningAcrossFailedRetry(t *testing.T) {
	a := newTestApp(t)
	epoch := clock.BuildEpoch()
	a.setClockResult(clock.StartupResult{
		Before:  time.Unix(52, 0).UTC(),
		After:   epoch,
		Epoch:   epoch,
		Clamped: true,
		SNTPOK:  false,
		Error:   "sntp: initial offline",
	})
	a.opts.ClockSync = func(context.Context) clock.StartupResult {
		// Subsequent CheckStartup after clamp sees cur >= epoch, so Clamped=false.
		now := epoch.Add(10 * time.Second)
		return clock.StartupResult{
			Before:  now,
			After:   now,
			Epoch:   epoch,
			Clamped: false,
			SNTPOK:  false,
			Error:   "sntp: still offline",
		}
	}
	st, err := a.SyncClock(context.Background())
	if err != nil {
		t.Fatalf("SyncClock: %v", err)
	}
	if !st.Clamped || st.SNTPOK {
		t.Fatalf("failed retry erased Clamped warning: %+v", st)
	}
	if chk := a.checkClock(); chk.Status != "warn" {
		t.Fatalf("checkClock status = %q, want warn when SNTP never succeeded", chk.Status)
	}
}

func TestWaitForPluginWANSettleRespectsOverallDeadline(t *testing.T) {
	a := newTestApp(t)
	a.pluginHost.wanWaitMax = 80 * time.Millisecond
	a.pluginHost.wanWaitPoll = 10 * time.Millisecond
	a.pluginHost.wanSettleDelay = 2 * time.Second
	var checks atomic.Int32
	a.hostEvents.wanLinkProbe = func(string) bool {
		return checks.Add(1) >= 4
	}
	start := time.Now()
	ok := a.waitForPluginWAN(context.Background(), context.Background())
	elapsed := time.Since(start)
	if !ok {
		t.Fatal("expected waitForPluginWAN to proceed after deadline during settle")
	}
	if elapsed > 300*time.Millisecond {
		t.Fatalf("settle ignored overall deadline: elapsed=%v", elapsed)
	}
}
