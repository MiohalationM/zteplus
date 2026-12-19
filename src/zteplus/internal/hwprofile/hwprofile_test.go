package hwprofile

import (
	"context"
	"io/fs"
	"os"
	"testing"
	"time"
)

type fakeDirEntry struct{ name string }

func (d fakeDirEntry) Name() string               { return d.name }
func (d fakeDirEntry) IsDir() bool                { return false }
func (d fakeDirEntry) Type() fs.FileMode          { return 0 }
func (d fakeDirEntry) Info() (fs.FileInfo, error) { return fakeFileInfo{d.name}, nil }

type fakeFileInfo struct{ name string }

func (f fakeFileInfo) Name() string       { return f.name }
func (f fakeFileInfo) Size() int64        { return 0 }
func (f fakeFileInfo) Mode() fs.FileMode  { return 0o755 }
func (f fakeFileInfo) ModTime() time.Time { return time.Time{} }
func (f fakeFileInfo) IsDir() bool        { return false }
func (f fakeFileInfo) Sys() any           { return nil }

type fakeFS struct {
	files map[string]string
	stats map[string]bool
	dirs  map[string][]string
}

func (f *fakeFS) ReadFile(path string) ([]byte, error) {
	if v, ok := f.files[path]; ok {
		return []byte(v), nil
	}
	return nil, os.ErrNotExist
}

func (f *fakeFS) Stat(path string) (os.FileInfo, error) {
	if f.stats[path] {
		return fakeFileInfo{path}, nil
	}
	if _, ok := f.files[path]; ok {
		return fakeFileInfo{path}, nil
	}
	return nil, os.ErrNotExist
}

func (f *fakeFS) ReadDir(path string) ([]os.DirEntry, error) {
	names, ok := f.dirs[path]
	if !ok {
		return nil, os.ErrNotExist
	}
	out := make([]os.DirEntry, len(names))
	for i, n := range names {
		out[i] = fakeDirEntry{n}
	}
	return out, nil
}

type fakeCmd struct {
	out map[string]string
}

func (f fakeCmd) Run(_ context.Context, name string, args ...string) ([]byte, []byte, error) {
	key := name
	for _, a := range args {
		key += " " + a
	}
	if v, ok := f.out[key]; ok {
		return []byte(v), nil, nil
	}
	return nil, nil, os.ErrNotExist
}

func TestProbeBE5100StandardTier(t *testing.T) {
	fs := &fakeFS{
		files: map[string]string{
			"/proc/capability/boardtype":               "type       : SR7100\ncpuname    : ZX279133\ncpuprocess : 2\ntotalram   : 512M\nflashsize  : 128M\n",
			"/proc/meminfo":                            "MemTotal:         422640 kB\nMemAvailable:     255000 kB\n",
			"/proc/sys/net/netfilter/nf_conntrack_max": "20000\n",
			"/proc/zte/sys/ffe/ffeinfo":                "version:3.6.6\nmax flow:40000\n",
			"/proc/capability/portinfo":                "wan : 1\nlan : 2\nusb : 0\nwifi : 2\n",
			"/proc/capability/ethernetmac": "IfName Speed Duplex\n" +
				"eth0 1000Mbps full\neth1 1000Mbps full\neth2 1000Mbps full\nwan_lport: 0\n",
			"/sys/class/net/eth0/carrier": "1\n",
			"/sys/class/net/eth1/carrier": "0\n",
			"/sys/class/net/eth2/carrier": "1\n",
		},
		stats: map[string]bool{
			"/sbin/iw": true,
		},
	}

	p := Probe(context.Background(), fs, nil)
	if p.Tier != TierStandard {
		t.Fatalf("BE5100 tier = %q, want standard", p.Tier)
	}
	if p.Limits.CoreMemoryLimitMB != 128 || p.Limits.GoMemoryLimitMB != 64 || p.Limits.PluginMemoryCapMB != 32 || p.Limits.MaxSnapshots != 5 || p.Limits.AdblockMaxRules != 800_000 || p.Limits.AdblockFlashBudget != 8<<20 {
		t.Fatalf("BE5100 limits drifted from baseline: %+v", p.Limits)
	}
	if p.EffectiveCoreMemoryMB(0) != 128 || p.EffectiveCoreMemoryMB(128) != 128 {
		t.Fatalf("unexpected effective core mem on standard tier")
	}
	if p.WiFiVendor != "mediatek" || p.HasMLO || p.USB.Present {
		t.Fatalf("unexpected BE5100 peripherals: wifi=%s mlo=%v usb=%+v", p.WiFiVendor, p.HasMLO, p.USB)
	}
	if p.HasCapability(Cap25G) || p.HasCapability(CapUSB) || p.HasCapability(CapProRAM) {
		t.Fatalf("BE5100 should not advertise pro/25g/usb caps: %v", p.Capabilities)
	}
	if !p.HasCapability(CapWiFiMediaTek) {
		t.Fatalf("BE5100 missing wifi_mediatek cap: %v", p.Capabilities)
	}
	if len(p.Ports) != 3 || p.Ports[0].Role != "wan" || !p.Ports[0].LinkUp || p.Ports[2].Role != "lan" || !p.Ports[2].LinkUp {
		t.Fatalf("BE5100 ports mismatch: %+v", p.Ports)
	}
}

func TestProbeSR7410ProTier(t *testing.T) {
	fs := &fakeFS{
		files: map[string]string{
			"/proc/capability/boardtype":               "type       : SR7410\ncpuname    : ZX279133\ncpuprocess : 2\ntotalram   : 1024M\nflashsize  : 256M\n",
			"/proc/meminfo":                            "MemTotal:         679284 kB\nMemAvailable:     398000 kB\n",
			"/proc/sys/net/netfilter/nf_conntrack_max": "60000\n",
			"/proc/zte/sys/ffe/ffeinfo":                "version:3.6.6\nmax flow:120000\n",
			"/proc/capability/portinfo":                "wan : 16\nlan : 3\nusb : 1\nwifi : 2\n",
			"/proc/capability/ethernetmac": "IfName Speed Duplex\n" +
				"eth0 2500Mbps full\neth1 2500Mbps full\neth2 1000Mbps full\neth3 1000Mbps full\neth4 1000Mbps full\nwan_lport: 0\n",
			"/sys/class/net/eth0/carrier": "1\n",
			"/sys/class/net/eth1/carrier": "0\n",
		},
		stats: map[string]bool{
			"/sbin/apstats":       true,
			"/sbin/wlanconfig":    true,
			"/sbin/iw":            true,
			"/sys/class/net/mld0": true,
		},
		dirs: map[string][]string{
			"/sys/bus/usb/devices": {"usb1", "usb2", "1-0:1.0", "2-0:1.0", "2-1", "2-1:1.0"},
		},
	}
	cmd := fakeCmd{out: map[string]string{
		"sendcmd 1 DB p SambaCfg": `<Tbl name="SambaCfg"><Row No="0"><DM name="EnableSmb" val="1"/><DM name="NetbiosName" val="Sambashare-ZTE"/></Row></Tbl>`,
	}}

	p := Probe(context.Background(), fs, cmd)
	if p.Tier != TierPro {
		t.Fatalf("SR7410 tier = %q, want pro", p.Tier)
	}
	if p.Limits.CoreMemoryLimitMB != 256 || p.Limits.GoMemoryLimitMB != 128 || p.Limits.PluginMemoryCapMB != 96 || p.Limits.DNSCacheCeiling != 24576 || p.Limits.MaxSnapshots != 10 || p.Limits.AdblockMaxRules != 1_500_000 || p.Limits.AdblockFlashBudget != 14<<20 {
		t.Fatalf("SR7410 limits mismatch: %+v", p.Limits)
	}
	// Auto & legacy 128/32 defaults scale up cleanly, while custom overrides stay respected.
	if p.EffectiveCoreMemoryMB(0) != 256 || p.EffectiveCoreMemoryMB(128) != 256 || p.EffectiveCoreMemoryMB(192) != 192 {
		t.Fatalf("unexpected effective core mem scaling")
	}
	if p.EffectivePluginMemoryCapMB(0) != 96 || p.EffectivePluginMemoryCapMB(32) != 96 || p.EffectivePluginMemoryCapMB(48) != 48 {
		t.Fatalf("unexpected effective plugin mem scaling")
	}
	if p.ConntrackMax != 60000 || p.FFEMaxFlows != 120000 {
		t.Fatalf("conntrack/ffe mismatch: %d / %d", p.ConntrackMax, p.FFEMaxFlows)
	}
	if p.WiFiVendor != "qualcomm" || !p.HasMLO {
		t.Fatalf("wifi mismatch: vendor=%s mlo=%v", p.WiFiVendor, p.HasMLO)
	}
	if !p.USB.Present || p.USB.Ports != 1 || p.USB.ConnectedDevices != 1 || !p.USB.SambaEnabled || p.USB.NetbiosName != "Sambashare-ZTE" {
		t.Fatalf("USB mismatch: %+v", p.USB)
	}
	for _, wantCap := range []string{CapProRAM, Cap25G, CapUSB, CapMLO, CapWiFiQualcomm} {
		if !p.HasCapability(wantCap) {
			t.Errorf("SR7410 missing expected capability %q (have %v)", wantCap, p.Capabilities)
		}
	}
	if len(p.Ports) != 5 || p.Ports[0].MaxSpeedMbps != 2500 || p.Ports[1].MaxSpeedMbps != 2500 || p.Ports[4].MaxSpeedMbps != 1000 {
		t.Fatalf("SR7410 ports mismatch: %+v", p.Ports)
	}
}

func TestClassifyTierFallbackWithoutBoardType(t *testing.T) {
	if got := ClassifyTier(0, 413<<20); got != TierStandard {
		t.Fatalf("413 MiB MemTotal = %q, want standard", got)
	}
	if got := ClassifyTier(0, 663<<20); got != TierPro {
		t.Fatalf("663 MiB MemTotal = %q, want pro", got)
	}
	if got := ClassifyTier(0, 1500<<20); got != TierUltra {
		t.Fatalf("1500 MiB MemTotal = %q, want ultra", got)
	}
	// Per-tier plugin memory safety ceilings protect 512 MiB routers from oversized configs.
	std := Profile{Tier: TierStandard}
	if got := std.EffectivePluginMemoryCapMB(128); got != 64 {
		t.Fatalf("standard EffectivePluginMemoryCapMB(128) = %d, want 64", got)
	}
	pro := Profile{Tier: TierPro}
	if got := pro.EffectivePluginMemoryCapMB(200); got != 128 {
		t.Fatalf("pro EffectivePluginMemoryCapMB(200) = %d, want 128", got)
	}
	// Gigabit boardtype suffix & bounded Samba XML parsing.
	if got := parseMegabytes("2G"); got != 2048 {
		t.Fatalf("parseMegabytes(2G) = %d, want 2048", got)
	}
	if en, nb := parseSambaCfg([]byte(`<DM name='EnableSmb'/><DM name='NetbiosName' val='ZTE-Box'/>`)); en || nb != "ZTE-Box" {
		t.Fatalf("parseSambaCfg leaked val across tags: en=%v nb=%q", en, nb)
	}
}

func TestCoreMemoryCeilingsPartialLimitsMLD1AndProRAMFloor(t *testing.T) {
	// Per-tier upper safety ceilings for EffectiveCoreMemoryMB.
	if got := (Profile{Tier: TierStandard}).EffectiveCoreMemoryMB(512); got != 192 {
		t.Fatalf("standard EffectiveCoreMemoryMB(512) = %d, want 192", got)
	}
	if got := (Profile{Tier: TierPro}).EffectiveCoreMemoryMB(512); got != 384 {
		t.Fatalf("pro EffectiveCoreMemoryMB(512) = %d, want 384", got)
	}
	if got := (Profile{Tier: TierUltra}).EffectiveCoreMemoryMB(1024); got != 768 {
		t.Fatalf("ultra EffectiveCoreMemoryMB(1024) = %d, want 768", got)
	}
	// Partial TierLimits must fill zero-valued fields from tier defaults.
	partial := Profile{Tier: TierPro, Limits: TierLimits{CoreMemoryLimitMB: 300}}
	eff := partial.EffectiveLimits()
	if eff.CoreMemoryLimitMB != 300 || eff.DNSCacheCeiling != 24576 || eff.AdblockMaxRules != 1_500_000 {
		t.Fatalf("partial effectiveLimits did not fill zero fields: %+v", eff)
	}
	// Without boardtype, 663 MiB MemTotal classifies as TierPro and sets RAMMB >= 768 + mld1 MLO detection.
	fs := &fakeFS{
		files: map[string]string{
			"/proc/meminfo": "MemTotal: 678912 kB\n",
		},
		stats: map[string]bool{
			"/sys/class/net/mld1": true,
		},
	}
	p := Probe(context.Background(), fs, nil)
	if p.Tier != TierPro || p.RAMMB < 768 || !p.HasMLO || !p.HasCapability(CapProRAM) || !p.HasCapability(CapMLO) {
		t.Fatalf("Pro fallback without boardtype / mld1 failed: %+v", p)
	}
}
