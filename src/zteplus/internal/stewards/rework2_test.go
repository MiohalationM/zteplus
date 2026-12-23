package stewards

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"zteplus/internal/config"
	"zteplus/internal/model"
)

// ---- sec guard caching ----

// countingRunner records how many external probes ran so the cache test can
// assert that no subprocess is forked while the snapshot is fresh.
type countingRunner struct {
	mu    sync.Mutex
	calls int
	inner *cmdFake
}

func (c *countingRunner) Run(ctx context.Context, name string, args ...string) ([]byte, []byte, error) {
	c.mu.Lock()
	c.calls++
	c.mu.Unlock()
	return c.inner.Run(ctx, name, args...)
}

func (c *countingRunner) count() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.calls
}

func secGuardFixture() *countingRunner {
	f := newCmdFake()
	f.sendcmd["CloudServer"] = `<Tbl name="CloudServer"><Row No="0"><DM name="AutoUpgrade" val="0"/><DM name="ScheduledUpgrade" val="0"/></Row></Tbl>`
	f.sendcmd["TimeUpgrade"] = `<Tbl name="TimeUpgrade"><Row No="0"><DM name="TimerSwitch" val="0"/></Row></Tbl>`
	f.sendcmd["Upgrade"] = `<Tbl name="Upgrade"><Row No="0"><DM name="UpgradeUserCfgEn" val="0"/></Row></Tbl>`
	return &countingRunner{inner: f}
}

func TestSecGuardCheckCachedReusesFreshSnapshot(t *testing.T) {
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	runner := secGuardFixture()
	sg := NewSecGuard(nil, runner, "192.168.5.0/24", func() time.Time { return now })

	first := sg.CheckCached(context.Background(), 30*time.Second)
	if got := runner.count(); got != 3 {
		t.Fatalf("first call forked %d probes, want 3", got)
	}
	if !first.SilentUpgrade.Known {
		t.Fatalf("switches not read: %+v", first.SilentUpgrade)
	}
	// 15 s later the /system health poll must reuse the snapshot.
	now = now.Add(15 * time.Second)
	second := sg.CheckCached(context.Background(), 30*time.Second)
	if got := runner.count(); got != 3 {
		t.Fatalf("cached call forked %d extra probes", got-3)
	}
	if !second.LastCheck.Equal(first.LastCheck) {
		t.Fatalf("cached snapshot changed: %+v vs %+v", second, first)
	}
	// Past maxAge the steward must refresh for real.
	now = now.Add(20 * time.Second)
	third := sg.CheckCached(context.Background(), 30*time.Second)
	if got := runner.count(); got != 6 {
		t.Fatalf("expired snapshot did not refresh: calls=%d", got)
	}
	if !third.LastCheck.After(first.LastCheck) {
		t.Fatalf("refresh kept stale timestamp: %+v", third.LastCheck)
	}
}

func TestSecGuardCheckAlwaysFresh(t *testing.T) {
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	runner := secGuardFixture()
	sg := NewSecGuard(nil, runner, "192.168.5.0/24", func() time.Time { return now })
	sg.CheckCached(context.Background(), time.Hour)
	sg.Check(context.Background())
	if got := runner.count(); got != 6 {
		t.Fatalf("Check did not bypass the cache: calls=%d", got)
	}
	// A non-positive maxAge also forces a fresh read.
	sg.CheckCached(context.Background(), 0)
	if got := runner.count(); got != 9 {
		t.Fatalf("maxAge=0 did not bypass the cache: calls=%d", got)
	}
}

// ---- TLS error categorisation ----

func TestTransportErrorCategoryClassifiesTLS(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want string
	}{
		{"unknown authority", x509.UnknownAuthorityError{}, "tls certificate error"},
		{"invalid cert", x509.CertificateInvalidError{Reason: x509.Expired}, "tls certificate error"},
		{"hostname", x509.HostnameError{Host: "api.example"}, "tls certificate error"},
		{"system roots", x509.SystemRootsError{}, "tls certificate error"},
		{"wrapped", &wrapErr{inner: x509.UnknownAuthorityError{}}, "tls certificate error"},
		{"plain", errors.New("dial tcp: connection refused"), "connection failed"},
	}
	for _, c := range cases {
		if got := transportErrorCategory(c.err); got != c.want {
			t.Fatalf("%s: got %q want %q", c.name, got, c.want)
		}
	}
}

type wrapErr struct{ inner error }

func (w *wrapErr) Error() string { return "post: " + w.inner.Error() }
func (w *wrapErr) Unwrap() error { return w.inner }

// TestNotifyTLSFailureNeverLeaksProviderURL drives a real unknown-authority
// failure and asserts only the sanitized category surfaces.
func TestNotifyTLSFailureNeverLeaksProviderURL(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) }))
	defer srv.Close()
	// An empty pool trusts nothing, so the self-signed test cert is rejected
	// with x509.UnknownAuthorityError exactly like BE5100 without its bundle.
	client := &http.Client{
		Timeout:   3 * time.Second,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: x509.NewCertPool()}},
	}
	center := NewCenter(config.NotificationConfig{
		CooldownMinutes: 1,
		Webhook:         config.ChannelConfig{Enabled: true, URL: srv.URL + "/hook?token=SECRET"},
	}, client, Endpoints{}, time.Now)
	err := center.SendTest(context.Background(), "webhook")
	if err == nil {
		t.Fatal("self-signed endpoint unexpectedly trusted")
	}
	if !strings.Contains(err.Error(), "tls certificate error") {
		t.Fatalf("TLS failure not categorised: %v", err)
	}
	if strings.Contains(err.Error(), "SECRET") || strings.Contains(err.Error(), "127.0.0.1") {
		t.Fatalf("provider URL leaked: %v", err)
	}
}

// ---- lastSent pruning ----

func TestNotifyPrunesExpiredCooldownEntries(t *testing.T) {
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(200) }))
	defer srv.Close()
	cfg := config.NotificationConfig{
		CooldownMinutes: 10,
		Webhook:         config.ChannelConfig{Enabled: true, URL: srv.URL},
	}
	c := NewCenter(cfg, nil, Endpoints{}, func() time.Time { return now })
	for _, mac := range []string{"aa:00:00:00:00:01", "aa:00:00:00:00:02", "aa:00:00:00:00:03"} {
		e := model.Event{Type: model.EventPCDN, Title: "x", Data: map[string]string{"mac": mac}}
		if err := c.Notify(context.Background(), e); err != nil {
			t.Fatal(err)
		}
	}
	c.mu.Lock()
	if len(c.lastSent) != 3 {
		n := len(c.lastSent)
		c.mu.Unlock()
		t.Fatalf("lastSent=%d want 3", n)
	}
	c.mu.Unlock()

	// Move past the cooldown; the next delivery must clear every stale key.
	now = now.Add(11 * time.Minute)
	if err := c.Notify(context.Background(), model.Event{Type: model.EventPCDN, Title: "x", Data: map[string]string{"mac": "aa:00:00:00:00:04"}}); err != nil {
		t.Fatal(err)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.lastSent) != 1 {
		t.Fatalf("stale cooldown keys survived: %v", c.lastSent)
	}
	if _, ok := c.lastSent[model.EventPCDN+"|aa:00:00:00:00:04|webhook"]; !ok {
		t.Fatalf("fresh key missing: %v", c.lastSent)
	}
}

// ---- device retention ----

func TestDeviceRegistryPrunesStaleUncustomisedOfflineClients(t *testing.T) {
	dir := t.TempDir()
	arpPath := filepath.Join(dir, "arp")
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	header := "IP address HW type Flags HW address Mask Device\n"
	const (
		guest  = "02:00:00:00:00:aa"
		named  = "02:00:00:00:00:bb"
		recent = "02:00:00:00:00:cc"
	)
	write := func(rows string) {
		t.Helper()
		if err := os.WriteFile(arpPath, []byte(header+rows), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	row := func(ip, mac string) string { return ip + " 0x1 0x2 " + mac + " * br0\n" }
	write(row("192.168.5.10", guest) + row("192.168.5.11", named) + row("192.168.5.12", recent))

	overrides := map[string]config.DeviceOverride{
		// A user-labelled guest must never be pruned.
		named: {Role: model.RoleSmart, Alias: "客厅音箱", Known: true},
	}
	r := NewDeviceRegistry(arpPath, "", overrides, func() time.Time { return now })
	if list := r.Refresh(); len(list) != 3 {
		t.Fatalf("seed devices=%+v", list)
	}

	// Everyone drops off; `recent` comes back on day 7 so its LastSeen is fresh.
	write("")
	now = now.Add(7 * 24 * time.Hour)
	write(row("192.168.5.12", recent))
	r.Refresh()

	// Day 8: guest has been gone 8 days, the labelled device is customised and
	// `recent` was seen yesterday.
	write("")
	now = now.Add(24 * time.Hour)
	list := r.Refresh()
	byMAC := map[string]model.Device{}
	for _, d := range list {
		byMAC[d.MAC] = d
	}
	if _, ok := byMAC[guest]; ok {
		t.Fatalf("stale uncustomised guest was not pruned: %+v", list)
	}
	if _, ok := byMAC[named]; !ok {
		t.Fatalf("customised device was pruned: %+v", list)
	}
	if _, ok := byMAC[recent]; !ok {
		t.Fatalf("recently seen device was pruned: %+v", list)
	}
}

func TestDeviceRegistryKeepsRecentlyOfflineUncustomisedClient(t *testing.T) {
	dir := t.TempDir()
	arpPath := filepath.Join(dir, "arp")
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	header := "IP address HW type Flags HW address Mask Device\n"
	mac := "02:00:00:00:00:dd"
	if err := os.WriteFile(arpPath, []byte(header+"192.168.5.20 0x1 0x2 "+mac+" * br0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	r := NewDeviceRegistry(arpPath, "", nil, func() time.Time { return now })
	r.Refresh()
	if err := os.WriteFile(arpPath, []byte(header), 0o644); err != nil {
		t.Fatal(err)
	}
	now = now.Add(6 * 24 * time.Hour)
	list := r.Refresh()
	if len(list) != 1 || list[0].Online {
		t.Fatalf("recent offline client pruned early: %+v", list)
	}
}
