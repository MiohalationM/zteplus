package config

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDefaultDNSIsSafe(t *testing.T) {
	d := Default().DNS
	if d.Strategy != "fastest" || !d.StockFallback || !d.CacheEnabled || d.CacheSize != 2048 ||
		d.MinTTL != 30 || d.MaxTTL != 600 || d.AntiPollution {
		t.Fatalf("unexpected DNS defaults: %+v", d)
	}
}

// TestLegacyConfigWithoutDNSKeyKeepsSafeDefaults is the upgrade redline: an
// old config.json has no "dns" key and must still enable stock fallback and
// caching so the router never loses DNS.
func TestLegacyConfigWithoutDNSKeyKeepsSafeDefaults(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	legacy := `{"schema_version":1,"listen":"0.0.0.0:9099",
		"core":{"driver":"legacy-core","xz_path":"/Plugin/zteplus/core/legacy-core.xz","api_secret":"x"},
		"proxy":{"mode":"hybrid","tun_stack":"system","fake_ip_cidr":"198.18.0.0/16"},
		"dataplane":{"lan_cidr":"192.168.5.0/24"},
		"adblock":{"enabled":true,"block_mode":"nxdomain","lists":[]}}`
	if err := os.WriteFile(path, []byte(legacy), 0o600); err != nil {
		t.Fatal(err)
	}
	store, err := Open(path)
	if err != nil {
		t.Fatalf("legacy config rejected: %v", err)
	}
	got := store.Get().DNS
	if !got.StockFallback {
		t.Fatal("legacy upgrade lost StockFallback")
	}
	if !got.CacheEnabled {
		t.Fatal("legacy upgrade lost CacheEnabled")
	}
	if got.Strategy != "fastest" || got.CacheSize != 2048 || got.MinTTL != 30 || got.MaxTTL != 600 {
		t.Fatalf("legacy upgrade lost defaults: %+v", got)
	}
	if len(got.Upstreams) != 0 {
		t.Fatalf("legacy upgrade invented upstreams: %+v", got.Upstreams)
	}
}

// TestPartialDNSBlockFillsDefaults covers a hand-edited block that only sets
// one field: the omitted safety switches must keep their true defaults.
func TestPartialDNSBlockFillsDefaults(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	partial := `{"schema_version":1,"listen":"0.0.0.0:9099",
		"core":{"driver":"legacy-core","xz_path":"/Plugin/zteplus/core/legacy-core.xz","api_secret":"x"},
		"proxy":{"mode":"hybrid","tun_stack":"system","fake_ip_cidr":"198.18.0.0/16"},
		"dataplane":{"lan_cidr":"192.168.5.0/24"},
		"adblock":{"enabled":true,"block_mode":"nxdomain","lists":[]},
		"dns":{"strategy":"race","upstreams":[{"id":"ali","name":"阿里","address":"https://223.5.5.5/dns-query","role":"domestic","enabled":true}]}}`
	if err := os.WriteFile(path, []byte(partial), 0o600); err != nil {
		t.Fatal(err)
	}
	store, err := Open(path)
	if err != nil {
		t.Fatalf("partial DNS block rejected: %v", err)
	}
	got := store.Get().DNS
	if got.Strategy != "race" || len(got.Upstreams) != 1 {
		t.Fatalf("explicit fields lost: %+v", got)
	}
	if got.CacheSize != 2048 || got.MaxTTL != 600 || got.MinTTL != 30 {
		t.Fatalf("defaults not filled: %+v", got)
	}
	if !got.StockFallback || !got.CacheEnabled {
		t.Fatalf("absent booleans must default to true: %+v", got)
	}
}

// TestExplicitFalseDNSBooleansAreHonoured proves a deliberate false survives.
func TestExplicitFalseDNSBooleansAreHonoured(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	cfg := Default()
	cfg.DNS.StockFallback = false
	cfg.DNS.CacheEnabled = false
	cfg.DNS.Upstreams = []DNSUpstream{{ID: "ali", Name: "阿里", Address: "https://223.5.5.5/dns-query", Role: "domestic", Enabled: true}}
	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	store, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	got := store.Get().DNS
	if got.StockFallback || got.CacheEnabled {
		t.Fatalf("explicit false was overridden: %+v", got)
	}
}

func TestDNSValidateAcceptsShapes(t *testing.T) {
	d := DefaultDNS()
	d.Upstreams = []DNSUpstream{
		{ID: "alidns-doh", Name: "阿里 DNS (DoH)", Address: "https://223.5.5.5/dns-query", Role: "domestic", Enabled: true},
		{ID: "dnspod-dot", Name: "腾讯 DNSPod (DoT)", Address: "tls://1.12.12.12:853", Role: "domestic", Enabled: true},
		{ID: "cf-doh", Name: "Cloudflare", Address: "https://1.1.1.1/dns-query", Role: "overseas", Enabled: true},
		{ID: "stock", Name: "原厂", Address: "stock", Role: "domestic", Enabled: true},
		{ID: "local", Name: "本地", Address: "192.168.5.1:53", Role: "domestic", Enabled: true},
	}
	if err := d.Validate(); err != nil {
		t.Fatalf("valid DNS config rejected: %v", err)
	}
}

func TestDNSValidateRejectsUnsafeConfigs(t *testing.T) {
	cases := map[string]func(*DNSConfig){
		"no domestic upstream and no fallback": func(d *DNSConfig) {
			d.StockFallback = false
			d.Upstreams = []DNSUpstream{{ID: "cf", Name: "CF", Address: "https://1.1.1.1/dns-query", Role: "overseas", Enabled: true}}
		},
		"bad strategy": func(d *DNSConfig) { d.Strategy = "smart" },
		"too many upstreams": func(d *DNSConfig) {
			d.Upstreams = nil
			for i := 0; i <= MaxDNSUpstreams; i++ {
				id := "u-" + string(rune('a'+i))
				d.Upstreams = append(d.Upstreams, DNSUpstream{ID: id, Name: id, Address: "https://1.1.1.1/dns-query", Role: "domestic", Enabled: true})
			}
		},
		"duplicate id": func(d *DNSConfig) {
			d.Upstreams = []DNSUpstream{
				{ID: "a", Name: "a", Address: "https://1.1.1.1/dns-query", Role: "domestic", Enabled: true},
				{ID: "a", Name: "b", Address: "https://1.1.1.1/dns-query", Role: "domestic", Enabled: true},
			}
		},
		"bad id charset": func(d *DNSConfig) {
			d.Upstreams = []DNSUpstream{{ID: "Bad ID", Name: "a", Address: "https://1.1.1.1/dns-query", Role: "domestic", Enabled: true}}
		},
		"bad role": func(d *DNSConfig) {
			d.Upstreams = []DNSUpstream{{ID: "a", Name: "a", Address: "https://1.1.1.1/dns-query", Role: "other", Enabled: true}}
		},
		"empty name": func(d *DNSConfig) {
			d.Upstreams = []DNSUpstream{{ID: "a", Name: "", Address: "https://1.1.1.1/dns-query", Role: "domestic", Enabled: true}}
		},
		"long name": func(d *DNSConfig) {
			d.Upstreams = []DNSUpstream{{ID: "a", Name: strings.Repeat("长", 49), Address: "https://1.1.1.1/dns-query", Role: "domestic", Enabled: true}}
		},
		"control char in name": func(d *DNSConfig) {
			d.Upstreams = []DNSUpstream{{ID: "a", Name: "bad\nname", Address: "https://1.1.1.1/dns-query", Role: "domestic", Enabled: true}}
		},
		"userinfo in DoH": func(d *DNSConfig) {
			d.Upstreams = []DNSUpstream{{ID: "a", Name: "a", Address: "https://user:pw@1.1.1.1/dns-query", Role: "domestic", Enabled: true}}
		},
		"fragment in DoH": func(d *DNSConfig) {
			d.Upstreams = []DNSUpstream{{ID: "a", Name: "a", Address: "https://1.1.1.1/dns-query#x", Role: "domestic", Enabled: true}}
		},
		"bad scheme": func(d *DNSConfig) {
			d.Upstreams = []DNSUpstream{{ID: "a", Name: "a", Address: "quic://1.1.1.1:853", Role: "domestic", Enabled: true}}
		},
		"bad DoT port": func(d *DNSConfig) {
			d.Upstreams = []DNSUpstream{{ID: "a", Name: "a", Address: "tls://1.1.1.1:99999", Role: "domestic", Enabled: true}}
		},
		"plaintext hostname": func(d *DNSConfig) {
			d.Upstreams = []DNSUpstream{{ID: "a", Name: "a", Address: "dns.example:53", Role: "domestic", Enabled: true}}
		},
		"plaintext with path": func(d *DNSConfig) {
			d.Upstreams = []DNSUpstream{{ID: "a", Name: "a", Address: "192.168.5.1:53/x", Role: "domestic", Enabled: true}}
		},
		"private DoH": func(d *DNSConfig) {
			d.Upstreams = []DNSUpstream{{ID: "a", Name: "a", Address: "https://192.168.5.9/dns-query", Role: "domestic", Enabled: true}}
		},
		"loopback DoT": func(d *DNSConfig) {
			d.Upstreams = []DNSUpstream{{ID: "a", Name: "a", Address: "tls://127.0.0.1:853", Role: "domestic", Enabled: true}}
		},
		"overseas plaintext UDP": func(d *DNSConfig) {
			d.Upstreams = []DNSUpstream{{ID: "ov-udp", Name: "ov", Address: "8.8.8.8:53", Role: "overseas", Enabled: true}}
		},
		"public non-53 UDP": func(d *DNSConfig) {
			d.Upstreams = []DNSUpstream{{ID: "pub-non53", Name: "p", Address: "114.114.114.114:5353", Role: "domestic", Enabled: true}}
		},
		"cache size too small":       func(d *DNSConfig) { d.CacheSize = 16 },
		"cache size too large":       func(d *DNSConfig) { d.CacheSize = DNSCacheCeiling + 1 },
		"min above max":              func(d *DNSConfig) { d.MinTTL = 900; d.MaxTTL = 60 },
		"min out of range":           func(d *DNSConfig) { d.MinTTL = -1 },
		"max too small":              func(d *DNSConfig) { d.MaxTTL = 5 },
		"auto_probe_hours negative":  func(d *DNSConfig) { d.AutoProbeHours = -1 },
		"auto_probe_hours too large": func(d *DNSConfig) { d.AutoProbeHours = 169 },
	}
	for name, mutate := range cases {
		d := DefaultDNS()
		mutate(&d)
		if err := d.Validate(); err == nil {
			t.Fatalf("%s accepted", name)
		}
	}
}

func TestDNSValidateAllowsDisabledDomesticWithFallback(t *testing.T) {
	d := DefaultDNS()
	d.StockFallback = true
	d.Upstreams = []DNSUpstream{
		{ID: "cf", Name: "CF", Address: "https://1.1.1.1/dns-query", Role: "overseas", Enabled: true},
		{ID: "ali", Name: "阿里", Address: "https://223.5.5.5/dns-query", Role: "domestic", Enabled: false},
	}
	if err := d.Validate(); err != nil {
		t.Fatalf("stock fallback should keep this valid: %v", err)
	}
	// The same config without fallback is unsafe.
	d.StockFallback = false
	if err := d.Validate(); err == nil {
		t.Fatal("config with no domestic resolver accepted without fallback")
	}
}

func TestConfigCloneIsolatesUpstreams(t *testing.T) {
	c := Default()
	c.DNS.Upstreams = []DNSUpstream{{ID: "a", Name: "a", Address: "https://1.1.1.1/dns-query", Role: "domestic", Enabled: true}}
	clone := c.Clone()
	clone.DNS.Upstreams[0].Address = "https://9.9.9.9/dns-query"
	if c.DNS.Upstreams[0].Address != "https://1.1.1.1/dns-query" {
		t.Fatal("Clone shared the upstream slice")
	}
}

func TestValidateDNSAddress(t *testing.T) {
	for _, ok := range []string{
		"stock",
		"https://223.5.5.5/dns-query",
		"tls://1.12.12.12",
		"tls://dns.alidns.com:853",
		"192.168.5.1:53",
		"127.0.0.1:53",
		"127.0.0.1:1054",
		"114.114.114.114:53",
		"180.184.1.1:53",
		"223.5.5.5:53",
		"[2400:3200::1]:53",
	} {
		if err := ValidateDNSAddress(ok); err != nil {
			t.Fatalf("%s rejected: %v", ok, err)
		}
	}
	for _, bad := range []string{
		"",
		"https://",
		"https://1.1.1.1",
		"https://255.255.255.255/dns-query",
		"tls://",
		"tls://host:0",
		"1.1.1.1",
		"8.8.8.8:5353",
		"223.5.5.5:5353",
		"0.0.0.0:53",
		"[::]:53",
		"255.255.255.255:53",
		"224.0.0.1:53",
		"dns.example:53",
		"https://10.0.0.1/dns-query",
	} {
		if err := ValidateDNSAddress(bad); err == nil {
			t.Fatalf("%q accepted", bad)
		}
	}
}

func TestDNSAutoProbeAndExpandedLimits(t *testing.T) {
	d := DefaultDNS()
	if d.AutoProbeHours != 0 || d.AutoApply {
		t.Fatalf("auto probe must ship opt-in: %+v", d)
	}
	d.AutoProbeHours = 24
	d.AutoApply = true
	d.CacheSize = DNSCacheCeiling
	for i := 0; i < MaxDNSUpstreams; i++ {
		id := "u-" + string(rune('a'+i))
		d.Upstreams = append(d.Upstreams, DNSUpstream{
			ID: id, Name: id, Address: "https://223.5.5.5/dns-query", Role: "domestic", Enabled: true,
		})
	}
	if err := d.Validate(); err != nil {
		t.Fatalf("valid expanded DNS config rejected: %v", err)
	}
	// Verify Normalize does not overwrite explicit auto_probe_hours/auto_apply when other fields are zero.
	onlyAuto := DNSConfig{AutoProbeHours: 12, AutoApply: true}
	onlyAuto.Normalize()
	if onlyAuto.AutoProbeHours != 12 || !onlyAuto.AutoApply || onlyAuto.Strategy != "fastest" {
		t.Fatalf("Normalize clobbered explicit auto_probe fields: %+v", onlyAuto)
	}
	// Turning auto_probe_hours off (0) must reset auto_apply to false.
	d.AutoProbeHours = 0
	if err := d.Validate(); err != nil {
		t.Fatalf("disabling auto_probe_hours failed validate: %v", err)
	}
	if d.AutoApply {
		t.Fatal("AutoApply stayed true after AutoProbeHours was set to 0")
	}
	onlyAuto.AutoProbeHours = 0
	onlyAuto.Normalize()
	if onlyAuto.AutoApply {
		t.Fatal("Normalize did not reset AutoApply when AutoProbeHours == 0")
	}
}
