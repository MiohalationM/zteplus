package stewards

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"zteplus/internal/config"
	"zteplus/internal/model"
)

func TestVendorOrchFindsOwdptsWithoutAssumingConflict(t *testing.T) {
	root := t.TempDir()
	_ = os.MkdirAll(filepath.Join(root, "net"), 0o755)
	for _, p := range []struct{ pid, comm string }{
		{"100", "uuplugin\n"},
		{"200", "owdpts\n"},
		{"300", "uuplugin-check\n"},
		{"400", "sh\n"},
	} {
		_ = os.MkdirAll(filepath.Join(root, p.pid), 0o755)
		_ = os.WriteFile(filepath.Join(root, p.pid, "comm"), []byte(p.comm), 0o644)
		_ = os.WriteFile(filepath.Join(root, p.pid, "cmdline"), []byte("/usr/sbin/"+strings.TrimSpace(p.comm)+"\x00"), 0o644)
	}
	_ = os.WriteFile(filepath.Join(root, "net", "tcp"), []byte("header\n"), 0o644)
	_ = os.WriteFile(filepath.Join(root, "net", "tcp6"), []byte("header\n"), 0o644)
	_ = os.WriteFile(filepath.Join(root, "400", "cmdline"), []byte("sh\x00-c\x00ps | grep wanchen\x00"), 0o644)
	st := NewVendorOrch(root, []int{14554, 16363}).Scan()
	if !st.Wanchen.Detected || !st.Wanchen.Running || len(st.Wanchen.PIDs) != 1 {
		t.Fatalf("owdpts not detected: %+v", st.Wanchen)
	}
	if st.Conflict || !st.UU.Running || len(st.UU.PIDs) != 1 || !strings.Contains(st.Recommended, "纯净直连") {
		t.Fatalf("incorrect coexistence state: %+v", st)
	}
}

func TestMonitorRedetectsMissingWANInterface(t *testing.T) {
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	proc := &fakeProc{files: map[string]string{
		"/proc/net/route": "Iface Destination Gateway Flags\nppp0 00000000 0100000A 0003\n",
		"/proc/net/dev":   netdevLine(1000, 500),
	}}
	m := NewMonitor(proc, "br-wan0", func() time.Time { return now }, nil)
	m.Tick()
	if m.WAN().Iface != "ppp0" {
		t.Fatalf("missing cached interface was not re-detected: %s", m.WAN().Iface)
	}
}

func TestPCDNUploadOnlyWindowAlerts(t *testing.T) {
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	var events []model.Event
	proc := &fakeProc{files: map[string]string{
		"/proc/net/route": "Iface Destination Gateway Flags\nppp0 00000000 0100000A 0003\n",
		"/proc/net/dev":   netdevLine(0, 0),
	}}
	m := NewMonitor(proc, "ppp0", func() time.Time { return now }, func(e model.Event) { events = append(events, e) })
	m.SetPCDN(PCDNConfig{Enabled: true, RatioThreshold: 0.8, MinUploadMiB: 1, WindowMinutes: 60})
	m.mu.Lock()
	m.buckets.Add(model.TrafficBucket{Time: now.Add(-time.Minute), RxBytes: 0, TxBytes: 2 << 20})
	m.mu.Unlock()
	m.Tick()
	if !m.WAN().PCDNAlert || len(events) != 1 || events[0].Type != model.EventPCDN {
		t.Fatalf("upload-only PCDN window not alerted: %+v events=%+v", m.WAN(), events)
	}
}

func TestPCDNDisabledByDefaultStaysQuiet(t *testing.T) {
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	var events []model.Event
	proc := &fakeProc{files: map[string]string{
		"/proc/net/route": "Iface Destination Gateway Flags\nppp0 00000000 0100000A 0003\n",
		"/proc/net/dev":   netdevLine(0, 0),
	}}
	m := NewMonitor(proc, "ppp0", func() time.Time { return now }, func(e model.Event) { events = append(events, e) })
	if DefaultPCDNConfig().Enabled {
		t.Fatal("DefaultPCDNConfig must ship opt-in")
	}
	m.mu.Lock()
	m.buckets.Add(model.TrafficBucket{Time: now.Add(-time.Minute), RxBytes: 0, TxBytes: 2 << 20})
	m.mu.Unlock()
	m.Tick()
	if m.WAN().PCDNAlert || len(events) != 0 {
		t.Fatalf("default policy raised a false alarm: %+v events=%+v", m.WAN(), events)
	}
}

func TestNotificationErrorsNeverLeakProviderURL(t *testing.T) {
	center := NewCenter(config.NotificationConfig{
		CooldownMinutes: 1,
		Telegram:        config.ChannelConfig{Enabled: true, Token: "123:SECRET-TOKEN", ChatID: "42"},
	}, nil, Endpoints{
		// Port 1 refuses instantly; the raw transport error would embed the URL.
		Telegram: "http://127.0.0.1:1/botSECRET-TOKEN/",
	}, time.Now)
	err := center.SendTest(context.Background(), "telegram")
	if err == nil {
		t.Fatal("delivery unexpectedly succeeded")
	}
	if strings.Contains(err.Error(), "SECRET") || strings.Contains(err.Error(), "127.0.0.1") {
		t.Fatalf("transport error leaked the provider URL: %v", err)
	}
}
