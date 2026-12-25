package app

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"zteplus/internal/auth"
	"zteplus/internal/config"
	"zteplus/internal/dataplane"
	"zteplus/internal/model"
	"zteplus/internal/server"
	"zteplus/internal/stewards"
)

type deviceProc struct{ scans atomic.Int32 }

func (p *deviceProc) ReadFile(path string) ([]byte, error) {
	if path == "/proc/net/nf_conntrack" {
		p.scans.Add(1)
		return []byte("ipv4 tcp src=192.0.2.10 dst=192.0.2.1\n"), nil
	}
	return nil, os.ErrNotExist
}

func TestDeviceSamplingDemand(t *testing.T) {
	arp := filepath.Join(t.TempDir(), "arp")
	if err := os.WriteFile(arp, []byte("IP address HW type Flags HW address Mask Device\n192.0.2.10 0x1 0x2 02:00:00:00:00:10 * br0\n"), 0600); err != nil {
		t.Fatal(err)
	}
	synctest.Test(t, func(t *testing.T) {
		a := newTestApp(t)
		proc := &deviceProc{}
		a.mon = stewards.NewMonitor(proc, "ppp0", time.Now, nil)
		a.devs = stewards.NewDeviceRegistry(arp, "", nil, time.Now)
		a.devs.Refresh()
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		go a.deviceLoop(ctx)
		synctest.Wait()
		check := func(elapsed time.Duration, want int32) {
			t.Helper()
			time.Sleep(elapsed)
			synctest.Wait()
			if got := proc.scans.Load(); got != want {
				t.Fatalf("conntrack scans = %d, want %d", got, want)
			}
		}
		check(12*time.Second, 0)
		for range 10 {
			a.Devices()
		}
		check(time.Second, 1)
		a.Devices()
		check(3*time.Second, 1)
		check(time.Second, 2)
		a.Devices()
		check(3*time.Second, 3) // discovery still runs at 20s
		check(19*time.Second, 3)
		check(time.Second, 4)
	})
}

func TestAlertWakesNotifier(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := newTestApp(t)
		// Empty URL records a local delivery attempt without any network I/O.
		a.notify.Update(config.NotificationConfig{Webhook: config.ChannelConfig{Enabled: true}})
		a.raiseAlert(model.Alert{Code: "startup"})
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		go a.notifyLoop(ctx)
		synctest.Wait()
		a.raiseAlert(model.Alert{Code: "running"})
		synctest.Wait()
		got := a.notify.History(10)
		if len(got) != 2 || got[0].Event != "startup" || got[1].Event != "running" {
			t.Fatalf("deliveries = %+v", got)
		}
	})
}

// fakePlane is an in-memory dataplane so app tests never touch a kernel.
type fakePlane struct {
	mu      sync.Mutex
	mode    model.Mode
	applied int
	bypass  int
	guard   bool
	err     error
}

func (f *fakePlane) VerifyEngine(context.Context) error { return f.err }

func (f *fakePlane) EnsureSecGuard(context.Context) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return f.err
	}
	f.guard = true
	return nil
}

func (f *fakePlane) Apply(_ context.Context, mode model.Mode, _ dataplane.Policy) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return f.err
	}
	f.mode = mode
	f.applied++
	return nil
}

func (f *fakePlane) Bypass(context.Context) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.mode = model.ModeBypass
	f.bypass++
	return nil
}

func (f *fakePlane) Reconcile(context.Context) error { return nil }

func (f *fakePlane) Check(context.Context) dataplane.CheckResult {
	f.mu.Lock()
	defer f.mu.Unlock()
	return dataplane.CheckResult{OK: true, SecGuard: f.guard}
}

func (f *fakePlane) Snapshot() dataplane.Snapshot {
	f.mu.Lock()
	defer f.mu.Unlock()
	return dataplane.Snapshot{Mode: f.mode, SecGuard: f.guard}
}

func (f *fakePlane) Mode() model.Mode {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.mode
}

// newTestApp builds the production daemon against a temp directory without
// starting it.  No iptables, ip rule, procfs or core binary is touched.
func newTestApp(t testing.TB) *App {
	t.Helper()
	dir := t.TempDir()
	a, err := New(Options{
		ConfigPath: filepath.Join(dir, "config", "config.json"),
		RuntimeDir: filepath.Join(dir, "run"),
		Plane:      &fakePlane{guard: true},
		// Isolate the plugin engine from the real /Plugin tree as well.
		PluginDir:       filepath.Join(dir, "plugins"),
		PluginConfigDir: filepath.Join(dir, "plugin-config"),
		// The payload is stored with an "XZFAKE" marker, so tests use the
		// in-process decompressor instead of the ROM BusyBox xzcat.
		PluginDecompressor: fakeXZ{},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	// Stub out ip6tables/iptables/ip runners so unit tests never require root
	// or mutate the host firewall on Linux CI.
	a.ip6 = stewards.NewIPv6Guard(&fakeCmdRunner{})
	a.sidestore = stewards.NewSideStoreReflector(&fakeCmdRunner{}, a.store.Get().Dataplane.BrIface)
	t.Cleanup(func() { _ = a.Close(context.Background()) })
	return a
}

type fakeXZ struct{}

func (fakeXZ) Decompress(_ context.Context, src string, dst io.Writer) error {
	b, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	const magic = "XZFAKE"
	if len(b) < len(magic) || string(b[:len(magic)]) != magic {
		return os.ErrInvalid
	}
	_, err = dst.Write(b[len(magic):])
	return err
}

func TestNewCreatesRuntimeLayout(t *testing.T) {
	a := newTestApp(t)
	cfg := a.Store().Get()
	for _, d := range []string{
		cfg.RuntimeDir,
		filepath.Join(cfg.RuntimeDir, "bin"),
		filepath.Join(cfg.RuntimeDir, "logs"),
		filepath.Join(cfg.RuntimeDir, "rules"),
		filepath.Join(cfg.RuntimeDir, "tmp"),
		cfg.Plugins.Dir,
		cfg.Plugins.ConfigDir,
	} {
		if st, err := os.Stat(d); err != nil || !st.IsDir() {
			t.Fatalf("missing runtime dir %s: %v", d, err)
		}
	}
	if a.Store().Path() == "" {
		t.Fatal("config path empty")
	}
	if a.HAToken() == "" {
		t.Fatal("HA token not generated")
	}
}

func TestStatusShapeAndLimits(t *testing.T) {
	a := newTestApp(t)
	st := a.Status()
	if st.Version != model.Version {
		t.Fatalf("version=%s", st.Version)
	}
	if st.Mode != model.ModeBypass {
		t.Fatalf("mode=%s, want bypass", st.Mode)
	}
	if st.Core.Running || st.Core.State != "disabled" {
		t.Fatalf("core=%+v, want disabled and not running", st.Core)
	}
	if st.IPv4Proxy {
		t.Fatal("ipv4_transparent_proxy must stay false")
	}
	if len(st.Stewards) != 8 {
		t.Fatalf("stewards=%d", len(st.Stewards))
	}
	ids := map[string]bool{}
	for _, s := range st.Stewards {
		ids[s.ID] = true
	}
	for _, want := range []string{"sec-guard", "net-monitor", "device-policy", "vendor-orch", "notify-center", "home-ha-bridge", "ipv6-guard", "wol-pro"} {
		if !ids[want] {
			t.Fatalf("steward %s missing", want)
		}
	}
	if !st.IPv6Direct {
		t.Fatal("IPv6 stock direct must stay true")
	}
	if st.Storage.PluginFloorBytes != 2621440 {
		t.Fatalf("floor=%d", st.Storage.PluginFloorBytes)
	}
	if st.Adblock.BlockMode != "nxdomain" {
		t.Fatalf("block mode=%s", st.Adblock.BlockMode)
	}
}

func TestNoClockWriteSkipsGuard(t *testing.T) {
	a := newTestApp(t)
	a.opts.NoClockWrite = true
	res := a.clockStartup(context.Background())
	if res.Clamped || res.SNTPOK || res.Error != "" {
		t.Fatalf("read-only clock guard mutated state: %+v", res)
	}
	if !res.Before.Equal(res.After) {
		t.Fatalf("read-only clock guard changed time: %+v", res)
	}
}

func TestPasswordAndHAToken(t *testing.T) {
	a := newTestApp(t)
	if a.PasswordHash() != "" {
		t.Fatal("fresh config has a password")
	}
	hash, err := auth.HashPassword("production-test-pass")
	if err != nil {
		t.Fatal(err)
	}
	if err := a.SetPasswordHash(hash); err != nil {
		t.Fatal(err)
	}
	if !auth.VerifyPassword(a.PasswordHash(), "production-test-pass") {
		t.Fatal("stored hash does not verify")
	}
	cfg := a.Store().Get()
	if !cfg.Auth.SetupComplete {
		t.Fatal("setup_complete not set")
	}
	if cfg.Auth.HAToken != a.HAToken() {
		t.Fatal("HA token mismatch")
	}
}

func TestUpdateDevicePersistsOverride(t *testing.T) {
	a := newTestApp(t)
	role := model.RoleAdblockOnly
	alias := "客厅电视"
	known := true
	dev, err := a.UpdateDevice("02:11:22:33:44:03", server.DevicePatch{Role: &role, Alias: &alias, Known: &known})
	if err != nil {
		t.Fatalf("UpdateDevice: %v", err)
	}
	if dev.Role != model.RoleAdblockOnly || dev.Alias != "客厅电视" || !dev.Known {
		t.Fatalf("device=%+v", dev)
	}
	cfg := a.Store().Get()
	ov, ok := cfg.Devices["02:11:22:33:44:03"]
	if !ok || ov.Role != model.RoleAdblockOnly || ov.Alias != "客厅电视" {
		t.Fatalf("override not persisted: %+v", cfg.Devices)
	}
	// Invalid role must be rejected before it reaches iptables.
	bad := model.Role("nope")
	if _, err := a.UpdateDevice("02:11:22:33:44:03", server.DevicePatch{Role: &bad}); err == nil {
		t.Fatal("invalid role accepted")
	}
	if _, err := a.UpdateDevice("not-a-mac", server.DevicePatch{Known: &known}); err == nil {
		t.Fatal("invalid MAC accepted")
	}
}

func TestHAStateAndActionsValidation(t *testing.T) {
	a := newTestApp(t)
	st := a.HAState()
	if st.ProxyMode != model.ModeBypass {
		t.Fatalf("mode=%s, want bypass", st.ProxyMode)
	}
	if st.UpdatedAt == "" {
		t.Fatal("updated_at missing")
	}
	if err := a.HAAction(context.Background(), stewards.HAAction{Action: "wol"}); err == nil {
		t.Fatal("wol without mac accepted")
	}
	if err := a.HAAction(context.Background(), stewards.HAAction{Action: "reboot"}); err == nil {
		t.Fatal("unknown action accepted")
	}
	if err := a.HAAction(context.Background(), stewards.HAAction{Action: "state"}); err != nil {
		t.Fatalf("state action: %v", err)
	}
	if err := a.HAAction(context.Background(), stewards.HAAction{Action: "adblock_pause", Minutes: 3}); err != nil {
		t.Fatalf("adblock_pause: %v", err)
	}
	if paused, _, _ := a.dns.Paused(); !paused {
		t.Fatal("adblock not paused by HA action")
	}
	if err := a.HAAction(context.Background(), stewards.HAAction{Action: "adblock_resume"}); err != nil {
		t.Fatalf("adblock_resume: %v", err)
	}
}

func TestWOLDeviceCRUD(t *testing.T) {
	a := newTestApp(t)
	dev, err := a.AddWOL(config.WOLDevice{ID: "nas", Name: "书房 NAS", MAC: "02:aa:bb:cc:dd:01", Broadcast: "192.168.5.255"})
	if err != nil {
		t.Fatalf("AddWOL: %v", err)
	}
	if dev.Port != 9 || dev.MAC != "02:aa:bb:cc:dd:01" {
		t.Fatalf("device=%+v", dev)
	}
	if len(a.WOLDevices()) != 1 {
		t.Fatal("WOL device not persisted")
	}
	if _, err := a.AddWOL(config.WOLDevice{ID: "nas", MAC: "02:aa:bb:cc:dd:02"}); err == nil {
		t.Fatal("duplicate WOL id accepted")
	}
	if _, err := a.AddWOL(config.WOLDevice{ID: "bad", MAC: "zz:zz"}); err == nil {
		t.Fatal("invalid MAC accepted")
	}
	if err := a.DeleteWOL("nas"); err != nil {
		t.Fatal(err)
	}
	if err := a.DeleteWOL("nas"); err == nil {
		t.Fatal("deleting a missing device succeeded")
	}
	if len(a.WOLDevices()) != 0 {
		t.Fatal("WOL device not removed")
	}
}

// TestAddIPv6RuleGeneratesID covers the contract that `id` is optional: the
// backend must mint a unique id before validation and persist the rule.
func TestAddIPv6RuleGeneratesID(t *testing.T) {
	a := newTestApp(t)
	a.ip6 = stewards.NewIPv6Guard(&fakeCmdRunner{})
	first, err := a.AddIPv6Rule(context.Background(), config.IPv6Rule{
		Name: "camera", Suffix: "::beef:1", Ports: []int{8554, 8555}, Proto: "both", Enabled: true,
	})
	if err != nil {
		t.Fatalf("AddIPv6Rule: %v", err)
	}
	if first.ID == "" {
		t.Fatal("auto-generated id is empty")
	}
	second, err := a.AddIPv6Rule(context.Background(), config.IPv6Rule{
		Name: "nas", Suffix: "::abcd:1234", Ports: []int{443}, Proto: "tcp", Enabled: false,
	})
	if err != nil {
		t.Fatalf("second AddIPv6Rule: %v", err)
	}
	if second.ID == "" || second.ID == first.ID {
		t.Fatalf("ids not unique: %q %q", first.ID, second.ID)
	}
	if got := a.IPv6Rules(); len(got) != 2 {
		t.Fatalf("rules=%v", got)
	}
	if err := a.DeleteIPv6Rule(context.Background(), first.ID); err != nil {
		t.Fatal(err)
	}
}

func TestIPv6RuleValidationBeforeApply(t *testing.T) {
	a := newTestApp(t)
	// A full IPv6 address (not a low-64 suffix) must be rejected before any
	// ip6tables call happens.
	_, err := a.AddIPv6Rule(context.Background(), config.IPv6Rule{
		Name: "bad", Suffix: "2001:db8::1", Ports: []int{80}, Proto: "tcp", Enabled: true,
	})
	if err == nil {
		t.Fatal("full IPv6 address accepted")
	}
	_, err = a.AddIPv6Rule(context.Background(), config.IPv6Rule{
		Name: "bad", Suffix: "::1", Ports: []int{0}, Proto: "tcp", Enabled: true,
	})
	if err == nil {
		t.Fatal("invalid port accepted")
	}
	if len(a.IPv6Rules()) != 0 {
		t.Fatal("invalid rule persisted")
	}
}

func TestIPv6ChangesBlockedAfterEngineFailure(t *testing.T) {
	app := newTestApp(t)
	runner := &fakeCmdRunner{}
	app.ip6 = stewards.NewIPv6Guard(runner)
	rule := config.IPv6Rule{ID: "existing", Suffix: "::2", Proto: "tcp", Ports: []int{443}, Enabled: true}
	if err := app.store.Update(func(cfg *config.Config) error {
		cfg.IPv6 = []config.IPv6Rule{rule}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	app.setDPEngineFailed(errors.New("unsupported ip6tables"))
	other := rule
	other.ID = "new"
	_, addErr := app.AddIPv6Rule(t.Context(), other)
	_, updateErr := app.UpdateIPv6Rule(t.Context(), rule.ID, server.IPv6RulePatch{Enabled: new(false)})
	deleteErr := app.DeleteIPv6Rule(t.Context(), rule.ID)
	for _, err := range []error{addErr, updateErr, deleteErr} {
		if err == nil || !strings.Contains(err.Error(), errDPEngineFailedMsg) {
			t.Errorf("expected engine failure, got %v", err)
		}
	}
	if len(runner.calls) != 0 || !ipv6RulesEqual(app.IPv6Rules(), []config.IPv6Rule{rule}) {
		t.Fatalf("blocked changes executed %d commands, rules=%v", len(runner.calls), app.IPv6Rules())
	}
}

func TestNotificationPatchAndMasking(t *testing.T) {
	a := newTestApp(t)
	view := a.Notifications()
	if len(view.Channels) != 6 {
		t.Fatalf("channels=%d", len(view.Channels))
	}
	cooldown := 20
	err := a.UpdateNotifications(server.NotificationPatch{
		CooldownMinutes: &cooldown,
		Preferences:     map[string]bool{model.EventPCDN: false},
		Channels: map[string]config.ChannelConfig{
			"telegram": {Enabled: true, Token: "123:SECRET-TOKEN", ChatID: "42"},
		},
	})
	if err != nil {
		t.Fatalf("UpdateNotifications: %v", err)
	}
	view = a.Notifications()
	if view.CooldownMinutes != 20 || view.Preferences[model.EventPCDN] {
		t.Fatalf("view=%+v", view)
	}
	for _, ch := range view.Channels {
		if strings.Contains(ch.Target, "SECRET-TOKEN") {
			t.Fatal("token leaked in masked view")
		}
	}
	bad := 5000
	if err := a.UpdateNotifications(server.NotificationPatch{CooldownMinutes: &bad}); err == nil {
		t.Fatal("out-of-range cooldown accepted")
	}
	if err := a.UpdateNotifications(server.NotificationPatch{Channels: map[string]config.ChannelConfig{"nope": {}}}); err == nil {
		t.Fatal("unknown channel accepted")
	}
	// No channel is reachable from a unit test, so a test send must fail
	// cleanly rather than panic or hang.
	ctx, cancel := context.WithTimeout(context.Background(), 2e9)
	defer cancel()
	if err := a.TestNotification(ctx, "telegram"); err == nil {
		t.Fatal("test send unexpectedly succeeded without network")
	}
}

func TestNotificationPatchPreservesStoredSecrets(t *testing.T) {
	a := newTestApp(t)
	if err := a.UpdateNotifications(server.NotificationPatch{Channels: map[string]config.ChannelConfig{
		"telegram": {Enabled: true, Token: "123:ORIGINAL", ChatID: "42"},
		"webhook":  {Enabled: true, URL: "https://example.com/original"},
	}}); err != nil {
		t.Fatal(err)
	}
	// Re-sending the masked/omitted view (enabled only) must keep both secrets.
	if err := a.UpdateNotifications(server.NotificationPatch{Channels: map[string]config.ChannelConfig{
		"telegram": {Enabled: true},
		"webhook":  {Enabled: true, URL: ""},
	}}); err != nil {
		t.Fatal(err)
	}
	cfg := a.Store().Get().Notifications
	if cfg.Telegram.Token != "123:ORIGINAL" || cfg.Telegram.ChatID != "42" {
		t.Fatalf("telegram secret lost: %+v", cfg.Telegram)
	}
	if cfg.Webhook.URL != "https://example.com/original" {
		t.Fatalf("webhook url lost: %+v", cfg.Webhook)
	}
	// A non-empty credential still overwrites (rotation).
	if err := a.UpdateNotifications(server.NotificationPatch{Channels: map[string]config.ChannelConfig{
		"telegram": {Enabled: true, Token: "456:ROTATED"},
	}}); err != nil {
		t.Fatal(err)
	}
	cfg = a.Store().Get().Notifications
	if cfg.Telegram.Token != "456:ROTATED" {
		t.Fatalf("token rotation failed: %+v", cfg.Telegram)
	}
	// Disabling the channel preserves the stored secret for a later re-enable.
	if err := a.UpdateNotifications(server.NotificationPatch{Channels: map[string]config.ChannelConfig{
		"telegram": {Enabled: false},
	}}); err != nil {
		t.Fatal(err)
	}
	cfg = a.Store().Get().Notifications
	if cfg.Telegram.Token != "456:ROTATED" || cfg.Telegram.Enabled {
		t.Fatalf("disable erased the secret: %+v", cfg.Telegram)
	}
}

func TestNotificationPatchClearsTopicAndGroupWhilePreservingSecrets(t *testing.T) {
	a := newTestApp(t)
	if err := a.UpdateNotifications(server.NotificationPatch{
		Channels: map[string]config.ChannelConfig{
			"pushplus": {Enabled: true, Token: "pp-secret-token", Topic: "home-alerts"},
			"bark":     {Enabled: true, Token: "bark-device-key", Group: "router"},
		},
	}); err != nil {
		t.Fatal(err)
	}
	// Toggling enabled without supplying topic/group preserves both metadata and secrets.
	if err := a.UpdateNotifications(server.NotificationPatch{
		Channels: map[string]config.ChannelConfig{
			"pushplus": {Enabled: false},
			"bark":     {Enabled: false},
		},
	}); err != nil {
		t.Fatal(err)
	}
	cfg := a.Store().Get().Notifications
	if cfg.PushPlus.Token != "pp-secret-token" || cfg.PushPlus.Topic != "home-alerts" {
		t.Fatalf("pushplus metadata lost on omitted patch: %+v", cfg.PushPlus)
	}
	if cfg.Bark.Token != "bark-device-key" || cfg.Bark.Group != "router" {
		t.Fatalf("bark metadata lost on omitted patch: %+v", cfg.Bark)
	}
	// Explicitly clearing topic/group with empty token clears metadata while keeping secrets.
	if err := a.UpdateNotifications(server.NotificationPatch{
		Channels: map[string]config.ChannelConfig{
			"pushplus": {Enabled: true, Topic: ""},
			"bark":     {Enabled: true, Group: ""},
		},
		ChannelMeta: map[string]server.ChannelMetaPresence{
			"pushplus": {HasTopic: true},
			"bark":     {HasGroup: true},
		},
	}); err != nil {
		t.Fatal(err)
	}
	cfg = a.Store().Get().Notifications
	if cfg.PushPlus.Token != "pp-secret-token" || cfg.PushPlus.Topic != "" {
		t.Fatalf("pushplus clear failed: %+v", cfg.PushPlus)
	}
	if cfg.Bark.Token != "bark-device-key" || cfg.Bark.Group != "" {
		t.Fatalf("bark clear failed: %+v", cfg.Bark)
	}
}

func TestSubscribeTelemetryLifecycle(t *testing.T) {
	a := newTestApp(t)
	ch, cancel := a.SubscribeTelemetry()
	if ch == nil {
		t.Fatal("nil channel")
	}
	a.publishTelemetry(model.TrafficSample{RxBps: 1234})
	select {
	case s := <-ch:
		if s.RxBps != 1234 {
			t.Fatalf("sample=%+v", s)
		}
	default:
		t.Fatal("no sample delivered")
	}
	cancel()
	// Double cancel must be safe.
	cancel()
	if _, ok := <-ch; ok {
		t.Fatal("channel not closed")
	}
}

func TestStatusAggregatesStorageAndAdblock(t *testing.T) {
	a := newTestApp(t)
	st := a.Status()
	if st.Storage.PluginTotalBytes <= 0 {
		t.Fatalf("plugin_total_bytes=%d", st.Storage.PluginTotalBytes)
	}
	if st.Storage.PluginFreeBytes <= 0 {
		t.Fatalf("plugin_free_bytes=%d", st.Storage.PluginFreeBytes)
	}
	if st.Storage.PluginInstalledBytes != 0 {
		t.Fatalf("empty plugin_installed_bytes=%d", st.Storage.PluginInstalledBytes)
	}
	if st.Adblock.QuicReject != a.Store().Get().Dataplane.QuicReject {
		t.Fatalf("quic_reject not aggregated: %+v", st.Adblock)
	}
	if err := a.Store().Update(func(c *config.Config) error { c.Dataplane.AntiDOT = true; return nil }); err != nil {
		t.Fatal(err)
	}
	if !a.Status().Adblock.AntiDOT || !a.Adblock().AntiDOT {
		t.Fatal("anti_dot not reflected in aggregate adblock status")
	}
}

func TestOpenAndReloadConfig(t *testing.T) {
	a := newTestApp(t)
	if err := a.SetPasswordHash(mustHash(t)); err != nil {
		t.Fatal(err)
	}
	path := a.Store().Path()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !json.Valid(b) {
		t.Fatal("config is not valid JSON")
	}
	if runtime.GOOS != "windows" {
		st, _ := os.Stat(path)
		if st.Mode().Perm()&0o077 != 0 {
			t.Fatalf("config permissions=%v", st.Mode())
		}
	}
}

func TestBarkMutualExclusion(t *testing.T) {
	a := newTestApp(t)
	if err := a.UpdateNotifications(server.NotificationPatch{Channels: map[string]config.ChannelConfig{
		"bark": {Enabled: true, Token: "old-key", URL: "https://bark.example/old-key"},
	}}); err != nil {
		t.Fatal(err)
	}
	// Switching to a token-only config clears the stale URL.
	if err := a.UpdateNotifications(server.NotificationPatch{Channels: map[string]config.ChannelConfig{
		"bark": {Enabled: true, Token: "new-key"},
	}}); err != nil {
		t.Fatal(err)
	}
	ch := a.Store().Get().Notifications.Bark
	if ch.URL != "" || ch.Token != "new-key" {
		t.Fatalf("bark token switch kept URL: %+v", ch)
	}
	// Switching to a URL-only config clears the stale token.
	if err := a.UpdateNotifications(server.NotificationPatch{Channels: map[string]config.ChannelConfig{
		"bark": {Enabled: true, URL: "https://bark.example/new"},
	}}); err != nil {
		t.Fatal(err)
	}
	ch = a.Store().Get().Notifications.Bark
	if ch.Token != "" || ch.URL != "https://bark.example/new" {
		t.Fatalf("bark URL switch kept token: %+v", ch)
	}
}

func TestAddIPv6RuleRejectsDuplicateID(t *testing.T) {
	a := newTestApp(t)
	a.ip6 = stewards.NewIPv6Guard(&fakeCmdRunner{})
	rule := config.IPv6Rule{ID: "nas-v6", Name: "nas", Suffix: "::beef:1", Ports: []int{443}, Proto: "tcp", Enabled: true}
	if _, err := a.AddIPv6Rule(context.Background(), rule); err != nil {
		t.Fatal(err)
	}
	if _, err := a.AddIPv6Rule(context.Background(), rule); err == nil || !strings.Contains(err.Error(), "已存在") {
		t.Fatalf("duplicate id accepted: %v", err)
	}
	if len(a.IPv6Rules()) != 1 {
		t.Fatalf("rules=%v", a.IPv6Rules())
	}
}

func TestRefreshSubscriptionBounded(t *testing.T) {
	for _, ip := range []string{"127.0.0.1", "::ffff:192.168.5.1", "100.64.0.1", "198.18.0.1", "fe80::1", "::1", "fc00::1"} {
		if publicFeedIP(netip.MustParseAddr(ip)) {
			t.Fatal(ip)
		}
	}
	a := newTestApp(t)
	call := func(req server.FeedRequest) (server.FeedStatus, error) {
		return a.Feed(context.Background(), "adblock", req)
	}
	preview, err := call(server.FeedRequest{Action: "preview", Text: "||ads.example^\n@@||ok.ads.example^\nexample.org/path\n"})
	if err != nil || preview.Count != 1 || preview.Exceptions != 1 || preview.Skipped != 1 || a.Adblock().BlocklistDomains != 0 {
		t.Fatal(preview, err)
	}
	if _, err := call(server.FeedRequest{Action: "apply", Preview: preview.Preview}); err != nil {
		t.Fatal(err)
	}
	if _, err := call(server.FeedRequest{Action: "apply", Preview: preview.Preview}); err == nil {
		t.Fatal("stale preview applied")
	}
	if _, err := call(server.FeedRequest{Action: "preview", Text: strings.Repeat("x", feedLimit+1)}); err == nil {
		t.Fatal("oversize accepted")
	}
	a.dns.SetImport(nil)
	a.restoreFeeds(a.store.Get())
	if a.Adblock().BlocklistDomains != 1 {
		t.Fatal("last good feed lost")
	}
	if _, err := call(server.FeedRequest{Action: "remove"}); err != nil || a.Adblock().BlocklistDomains != 0 {
		t.Fatal(err)
	}
}

func TestUpdateDeviceInSafeModeNeverReappliesCapture(t *testing.T) {
	a := newTestApp(t)
	a.safeMode.Store(true)
	plane := a.dp.(*fakePlane)
	plane.mu.Lock()
	applied := plane.applied
	plane.mu.Unlock()
	role := model.RoleDirectClean
	if _, err := a.UpdateDevice("02:11:22:33:44:03", server.DevicePatch{Role: &role}); err != nil {
		t.Fatal(err)
	}
	plane.mu.Lock()
	defer plane.mu.Unlock()
	if plane.applied != applied {
		t.Fatalf("device edit re-applied capture during safe mode (%d -> %d)", applied, plane.applied)
	}
}

func TestHAStateIncludesCore(t *testing.T) {
	a := newTestApp(t)
	st := a.HAState()
	if st.ProxyMode != model.ModeBypass || st.Core.Running || st.Core.State != "disabled" {
		t.Fatalf("HA state core view mismatch: mode=%s core=%+v", st.ProxyMode, st.Core)
	}
}

func mustHash(t *testing.T) string {
	t.Helper()
	h, err := auth.HashPassword("reload-test-pass")
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func sha256Hex(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// fakeCmdRunner satisfies stewards.CmdRunner for the IPv6 allow-chain tests.
// Every ip6tables invocation succeeds and "-S" reports an empty chain.
type fakeCmdRunner struct {
	mu    sync.Mutex
	calls [][]string
}

func (f *fakeCmdRunner) Run(_ context.Context, name string, args ...string) ([]byte, []byte, error) {
	f.mu.Lock()
	f.calls = append(f.calls, append([]string{name}, args...))
	f.mu.Unlock()
	return nil, nil, nil
}

type failingEngineRunner struct {
	mu    sync.Mutex
	calls [][]string
}

func (r *failingEngineRunner) Run(_ context.Context, name string, args ...string) ([]byte, []byte, error) {
	r.mu.Lock()
	r.calls = append(r.calls, append([]string{name}, args...))
	r.mu.Unlock()
	if name == "iptables" && len(args) == 1 && args[0] == "--version" {
		return []byte("iptables v1.8.7 (nf_tables)\n"), nil, nil
	}
	return nil, nil, errors.New("unexpected dataplane command after engine verification failure")
}

type noopSysctl struct{}

func (noopSysctl) Get(string) (string, error) { return "0", nil }
func (noopSysctl) Set(string, string) error   { return nil }

func TestVerifyEngineFailureKeepsAppInBypassAndBlocksDataplaneMutations(t *testing.T) {
	dir := t.TempDir()
	runner := &failingEngineRunner{}
	dp := dataplane.New(runner, noopSysctl{}, dataplane.Options{
		BrIface:     "br0",
		WanIface:    "ppp0",
		LanCIDR:     "192.168.1.0/24",
		DNSRealPort: 1054,
		ConsolePort: 9099,
		StateFile:   filepath.Join(dir, "run", "ipforward-owned"),
	})
	a, err := New(Options{
		ConfigPath:      filepath.Join(dir, "config", "config.json"),
		RuntimeDir:      filepath.Join(dir, "run"),
		PluginDir:       filepath.Join(dir, "plugins"),
		PluginConfigDir: filepath.Join(dir, "pconf"),
		BinDir:          filepath.Join(dir, "bin"),
		Plane:           dp,
		NoClockWrite:    true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := a.Store().Update(func(c *config.Config) error {
		c.Adblock.Enabled = true
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := a.Start(ctx); err != nil {
		t.Fatalf("App.Start: %v", err)
	}
	defer func() {
		if err := a.Close(context.Background()); err != nil {
			t.Errorf("App.Close after VerifyEngine failure: %v", err)
		}
	}()

	if !dp.EngineFailed() || !a.dpEngineFailed.Load() {
		t.Fatal("expected VerifyEngine failure to be recorded on both Manager and App")
	}
	if st := a.Status(); st.Mode != model.ModeBypass || st.IPv4Proxy || st.DNSCapture {
		t.Fatalf("expected stock bypass status after VerifyEngine failure, got mode=%s ipv4=%v dns=%v", st.Mode, st.IPv4Proxy, st.DNSCapture)
	}
	if ha := a.HAState(); ha.ProxyMode != model.ModeBypass {
		t.Fatalf("expected HAState proxy_mode=bypass, got %s", ha.ProxyMode)
	}

	const wantMsg = "iptables 引擎校验失败，已禁止写入数据面规则，仅保留控制台诊断"
	if _, err := a.SetAdblockEnabled(ctx, true); err == nil || !strings.Contains(err.Error(), wantMsg) {
		t.Fatalf("SetAdblockEnabled(true) = %v, want %q", err, wantMsg)
	}
	if err := dp.Apply(ctx, model.ModeBypass, dataplane.Policy{StandaloneDNS: true}); err == nil || !strings.Contains(err.Error(), wantMsg) {
		t.Fatalf("Manager.Apply = %v, want %q", err, wantMsg)
	}

	runner.mu.Lock()
	calls := append([][]string(nil), runner.calls...)
	runner.mu.Unlock()
	if len(calls) != 1 || len(calls[0]) != 2 || calls[0][0] != "iptables" || calls[0][1] != "--version" {
		t.Fatalf("expected ONLY iptables --version call (zero rule mutations), got %v", calls)
	}
}

func TestSideStoreBlockedWhenDPEngineFailed(t *testing.T) {
	dir := t.TempDir()
	dpRunner := &failingEngineRunner{}
	ssRunner := &failingEngineRunner{}
	dp := dataplane.New(dpRunner, noopSysctl{}, dataplane.Options{
		BrIface:     "br0",
		WanIface:    "ppp0",
		LanCIDR:     "192.168.1.0/24",
		DNSRealPort: 1054,
		ConsolePort: 9099,
		StateFile:   filepath.Join(dir, "run", "ipforward-owned"),
	})
	a, err := New(Options{
		ConfigPath:      filepath.Join(dir, "config", "config.json"),
		RuntimeDir:      filepath.Join(dir, "run"),
		PluginDir:       filepath.Join(dir, "plugins"),
		PluginConfigDir: filepath.Join(dir, "pconf"),
		BinDir:          filepath.Join(dir, "bin"),
		Plane:           dp,
		NoClockWrite:    true,
		FreeSpace:       func(string) (int64, error) { return 1 << 30, nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	a.sidestore = stewards.NewSideStoreReflector(ssRunner, "br0")

	// Seed a snapshot with SideStore enabled BEFORE disabling it in current config.
	if err := a.Store().Update(func(c *config.Config) error {
		c.SideStore.Enabled = true
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	snap, err := a.CreateSnapshot(t.Context(), server.SnapshotCreateRequest{Name: "ss-enabled"})
	if err != nil {
		t.Fatalf("CreateSnapshot: %v", err)
	}

	// 1. App.Start with SideStore.Enabled=true and failing VerifyEngine MUST skip sidestore.Start.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := a.Start(ctx); err != nil {
		t.Fatalf("App.Start: %v", err)
	}
	defer func() { _ = a.Close(context.Background()) }()
	if !a.dpBlocked() {
		t.Fatal("expected a.dpBlocked() == true after VerifyEngine failure")
	}
	ssRunner.mu.Lock()
	startCalls := len(ssRunner.calls)
	ssRunner.mu.Unlock()
	if startCalls != 0 {
		t.Fatalf("App.Start invoked sidestore runner %d times while dpBlocked", startCalls)
	}

	// 2. Manual disable persists false without touching iptables, then manual enable fails closed.
	if st, err := a.SetSideStore(ctx, false); err != nil || st.Enabled {
		t.Fatalf("SetSideStore(false) while dpBlocked: st=%+v err=%v", st, err)
	}
	if _, err := a.SetSideStore(ctx, true); err == nil || !strings.Contains(err.Error(), errDPEngineFailedMsg) {
		t.Fatalf("SetSideStore(true) while dpBlocked = %v, want %q", err, errDPEngineFailedMsg)
	}
	if a.Store().Get().SideStore.Enabled {
		t.Fatal("SetSideStore(true) mutated config while dpBlocked")
	}

	// 3. RestoreSnapshot restoring SideStore.Enabled=true skips sidestore.Start with a warning.
	res, err := a.RestoreSnapshot(ctx, snap.ID, "127.0.0.1")
	if err != nil {
		t.Fatalf("RestoreSnapshot: %v", err)
	}
	foundWarn := false
	for _, w := range res.Warnings {
		if strings.Contains(w, "SideStore") && strings.Contains(w, errDPEngineFailedMsg) {
			foundWarn = true
			break
		}
	}
	if !foundWarn {
		t.Fatalf("expected SideStore dpBlocked warning in RestoreSnapshot result, got warnings=%v", res.Warnings)
	}
	ssRunner.mu.Lock()
	allSSCalls := append([][]string(nil), ssRunner.calls...)
	ssRunner.mu.Unlock()
	if len(allSSCalls) != 0 {
		t.Fatalf("expected zero sidestore runner commands while dpBlocked, got %v", allSSCalls)
	}
}

// memIPTablesRunner is a minimal stateful in-memory iptables/ip runner for
// exercising real *dataplane.Manager behavior inside package app tests.
type memIPTablesRunner struct {
	mu       sync.Mutex
	tables   map[string]map[string][][]string
	calls    []string
	failHook func(name string, args []string) error
}

func newMemIPTablesRunner() *memIPTablesRunner {
	return &memIPTablesRunner{
		tables: map[string]map[string][][]string{
			"filter": {"INPUT": nil, "FORWARD": nil, "OUTPUT": nil},
			"nat":    {"PREROUTING": nil, "POSTROUTING": nil, "OUTPUT": nil},
			"mangle": {"PREROUTING": nil, "POSTROUTING": nil, "INPUT": nil, "OUTPUT": nil, "FORWARD": nil},
		},
	}
}

func (r *memIPTablesRunner) Run(_ context.Context, name string, args ...string) ([]byte, []byte, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls = append(r.calls, name+" "+strings.Join(args, " "))
	if r.failHook != nil {
		if err := r.failHook(name, args); err != nil {
			return nil, []byte(err.Error()), err
		}
	}
	if name == "ip6tables" {
		return nil, []byte("ip6tables unavailable"), exec.ErrNotFound
	}
	if name == "ip" {
		return nil, nil, nil
	}
	if name != "iptables" || len(args) == 0 {
		return nil, []byte("unsupported"), errors.New("unsupported")
	}
	if args[0] == "--version" {
		return []byte("iptables v1.4.13 (legacy)"), nil, nil
	}
	table := "filter"
	idx := 0
	if args[0] == "-t" && len(args) >= 2 {
		table = args[1]
		idx = 2
	}
	t, ok := r.tables[table]
	if !ok || idx >= len(args) {
		return nil, []byte("bad table"), errors.New("bad table")
	}
	op := args[idx]
	rest := args[idx+1:]
	switch op {
	case "-S":
		if len(rest) == 0 {
			return nil, nil, nil
		}
		chain := rest[0]
		rules, exists := t[chain]
		if !exists {
			return nil, []byte("No chain"), errors.New("no chain")
		}
		var b strings.Builder
		if chain != "INPUT" && chain != "FORWARD" && chain != "OUTPUT" && chain != "PREROUTING" && chain != "POSTROUTING" {
			b.WriteString("-N " + chain + "\n")
		}
		for _, rule := range rules {
			b.WriteString("-A " + chain + " " + strings.Join(rule, " ") + "\n")
		}
		return []byte(b.String()), nil, nil
	case "-N":
		chain := rest[0]
		if _, exists := t[chain]; exists {
			return nil, []byte("exists"), errors.New("exists")
		}
		t[chain] = nil
		return nil, nil, nil
	case "-A":
		chain := rest[0]
		if _, exists := t[chain]; !exists {
			return nil, []byte("no chain"), errors.New("no chain")
		}
		t[chain] = append(t[chain], append([]string(nil), rest[1:]...))
		return nil, nil, nil
	case "-I":
		chain := rest[0]
		if _, exists := t[chain]; !exists {
			return nil, []byte("no chain"), errors.New("no chain")
		}
		t[chain] = append([][]string{append([]string(nil), rest[1:]...)}, t[chain]...)
		return nil, nil, nil
	case "-D":
		chain := rest[0]
		want := strings.Join(rest[1:], " ")
		rules, exists := t[chain]
		if !exists {
			return nil, []byte("no chain"), errors.New("no chain")
		}
		for i, rule := range rules {
			if strings.Join(rule, " ") == want {
				t[chain] = append(rules[:i], rules[i+1:]...)
				return nil, nil, nil
			}
		}
		return nil, []byte("no rule"), errors.New("no rule")
	case "-X":
		chain := rest[0]
		if _, exists := t[chain]; !exists {
			return nil, []byte("no chain"), errors.New("no chain")
		}
		for _, rules := range t {
			for _, rule := range rules {
				for i := 0; i < len(rule)-1; i++ {
					if (rule[i] == "-j" || rule[i] == "--jump") && rule[i+1] == chain {
						return nil, []byte("chain in use"), errors.New("in use")
					}
				}
			}
		}
		delete(t, chain)
		return nil, nil, nil
	default:
		return nil, []byte("unsupported op"), errors.New("unsupported op")
	}
}

func (r *memIPTablesRunner) hasChain(table, chain string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	_, ok := r.tables[table][chain]
	return ok
}

func (r *memIPTablesRunner) chainRules(table, chain string) []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []string
	for _, rule := range r.tables[table][chain] {
		out = append(out, strings.Join(rule, " "))
	}
	return out
}

func (r *memIPTablesRunner) callList() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.calls...)
}

func TestReconcileDataplaneCleansOrphanStandaloneDNSCapture(t *testing.T) {
	ctx := context.Background()

	t.Run("stopped_dns_listener_in_bypass_mode", func(t *testing.T) {
		dir := t.TempDir()
		runner := newMemIPTablesRunner()
		dpOpts := dataplane.DefaultOptions()
		dpOpts.StateFile = filepath.Join(dir, "run", "ipforward-owned")
		dp := dataplane.New(runner, noopSysctl{}, dpOpts)
		a, err := New(Options{
			ConfigPath:         filepath.Join(dir, "config", "config.json"),
			RuntimeDir:         filepath.Join(dir, "run"),
			Plane:              dp,
			PluginDir:          filepath.Join(dir, "plugins"),
			PluginConfigDir:    filepath.Join(dir, "pconf"),
			PluginDecompressor: fakeXZ{},
		})
		if err != nil {
			t.Fatal(err)
		}
		a.ip6 = stewards.NewIPv6Guard(&fakeCmdRunner{})
		a.sidestore = stewards.NewSideStoreReflector(&fakeCmdRunner{}, "br0")
		t.Cleanup(func() { _ = a.Close(context.Background()) })

		if err := a.Store().Update(func(c *config.Config) error {
			c.Adblock.Enabled = true
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		// Force standalone DNS capture while :1054 is NOT running (simulated blackhole).
		if err := dp.Apply(ctx, model.ModeBypass, dataplane.Policy{StandaloneDNS: true, DefaultRole: model.RoleSmart}); err != nil {
			t.Fatalf("dp.Apply standalone: %v", err)
		}
		if !dp.Snapshot().DNSCapture || !runner.hasChain("nat", dataplane.ChainDNSRedir) {
			t.Fatal("expected initial standalone DNS capture to be installed")
		}
		if a.dns.Running() {
			t.Fatal("expected :1054 listener to be stopped")
		}

		if err := a.reconcileDataplane(ctx); err != nil {
			t.Fatalf("reconcileDataplane: %v", err)
		}
		if dp.Snapshot().DNSCapture || runner.hasChain("nat", dataplane.ChainDNSRedir) {
			t.Fatalf("reconcileDataplane did not tear down orphan DNS capture: snap=%+v", dp.Snapshot())
		}
		if !runner.hasChain("filter", dataplane.ChainSecGuard) {
			t.Fatal("reconcileDataplane removed ZTEPLUS_SEC_GUARD")
		}
	})

	t.Run("local_dns_disabled_in_config_clears_capture", func(t *testing.T) {
		a, plane := newDecoupleApp(t)
		if err := a.Store().Update(func(c *config.Config) error {
			c.Adblock.Enabled = false
			c.DNS.Upstreams = nil
			c.DNS.Hosts = nil
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		if err := a.dns.Start(); err != nil {
			t.Fatalf("start ephemeral dns listener: %v", err)
		}
		if err := plane.Apply(ctx, model.ModeBypass, dataplane.Policy{StandaloneDNS: true, DefaultRole: model.RoleSmart}); err != nil {
			t.Fatal(err)
		}
		if !plane.DNSCaptureActive() {
			t.Fatal("expected DNSCaptureActive before reconcile")
		}

		if err := a.reconcileDataplane(ctx); err != nil {
			t.Fatalf("reconcileDataplane: %v", err)
		}
		if plane.DNSCaptureActive() {
			t.Fatal("reconcileDataplane kept standalone DNS capture even though localDNSNeeded is false")
		}
	})
}

type shutdownPlane struct {
	Plane
	bypass func(context.Context)
}

func (p shutdownPlane) Bypass(ctx context.Context) error { p.bypass(ctx); return nil }

func TestCloseBypassesBeforeDNSWithExpiredContext(t *testing.T) {
	a, plane := newDecoupleApp(t)
	if err := a.dns.Start(); err != nil {
		t.Fatal(err)
	}
	called := false
	a.dp = shutdownPlane{plane, func(ctx context.Context) {
		called = true
		deadline, ok := ctx.Deadline()
		if !a.dns.Running() || ctx.Err() != nil || !ok || time.Until(deadline) > 5*time.Second {
			t.Errorf("expected live DNS and fresh bounded bypass context, got running=%v ctx=%v", a.dns.Running(), ctx)
		}
	}}
	ctx, cancel := context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
	defer cancel()
	if err := a.Close(ctx); err != nil {
		t.Fatal(err)
	}
	if !called || a.dns.Running() {
		t.Fatalf("bypass called=%v DNS running=%v", called, a.dns.Running())
	}
}
