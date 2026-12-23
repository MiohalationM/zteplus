package config

import (
	"encoding/json"
	"strings"
	"testing"
)

// TestDNSHostsValidation covers the LAN custom-domain contract.
func TestDNSHostsValidation(t *testing.T) {
	base := func(hosts ...DNSHost) DNSConfig {
		d := DefaultDNS()
		d.Upstreams = []DNSUpstream{
			{ID: "alidns-doh", Name: "阿里", Address: "https://223.5.5.5/dns-query", Role: "domestic", Enabled: true},
		}
		d.Hosts = hosts
		return d
	}
	t.Run("accepts LAN and multi-label names", func(t *testing.T) {
		for _, domain := range []string{"nas", "nas.lan", "home.example.com", "NAS.LAN.", "a-b.c1.lan"} {
			d := base(DNSHost{Domain: domain, IP: "192.168.5.10", Enabled: true})
			if err := d.Validate(); err != nil {
				t.Fatalf("%q rejected: %v", domain, err)
			}
			if strings.ToLower(d.Hosts[0].Domain) != d.Hosts[0].Domain || strings.HasSuffix(d.Hosts[0].Domain, ".") {
				t.Fatalf("%q was not normalized: %q", domain, d.Hosts[0].Domain)
			}
		}
	})
	t.Run("accepts IPv4 and IPv6", func(t *testing.T) {
		d := base(
			DNSHost{Domain: "nas.lan", IP: "192.168.5.10", Enabled: true},
			DNSHost{Domain: "v6.lan", IP: "fd00::10", Enabled: true},
		)
		if err := d.Validate(); err != nil {
			t.Fatalf("valid addresses rejected: %v", err)
		}
	})
	t.Run("rejects bad domains", func(t *testing.T) {
		for _, domain := range []string{
			"", " ", "nas lan", "*.lan", "-nas.lan", "nas-.lan", "nas..lan",
			"192.168.5.10", "::1", "nas_lan", "nas/lan", "nas\nlan",
			strings.Repeat("a", 64) + ".lan", strings.Repeat("a.", 127) + "a",
		} {
			d := base(DNSHost{Domain: domain, IP: "192.168.5.10", Enabled: true})
			if err := d.Validate(); err == nil {
				t.Fatalf("domain %q accepted", domain)
			}
		}
	})
	t.Run("rejects duplicate normalized domains", func(t *testing.T) {
		d := base(
			DNSHost{Domain: "NAS.LAN", IP: "192.168.5.10", Enabled: true},
			DNSHost{Domain: "nas.lan.", IP: "192.168.5.11", Enabled: false},
		)
		if err := d.Validate(); err == nil {
			t.Fatal("duplicate domains accepted")
		}
	})
	t.Run("rejects bad IPs", func(t *testing.T) {
		for _, ip := range []string{"", "0.0.0.0", "224.0.0.1", "::", "ff02::1", "192.168.5", "not-an-ip", "::ffff:192.168.5.10"} {
			d := base(DNSHost{Domain: "nas.lan", IP: ip, Enabled: true})
			if err := d.Validate(); err == nil {
				t.Fatalf("ip %q accepted", ip)
			}
		}
	})
	t.Run("bounds count and note length", func(t *testing.T) {
		hosts := make([]DNSHost, MaxDNSHosts+1)
		for i := range hosts {
			hosts[i] = DNSHost{Domain: "h" + string(rune('a'+i%26)) + itoaSmall(i), IP: "192.168.5.10", Enabled: true}
		}
		d := base(hosts...)
		if err := d.Validate(); err == nil {
			t.Fatal("more than 64 hosts accepted")
		}
		d = base(DNSHost{Domain: "nas.lan", IP: "192.168.5.10", Enabled: true, Note: strings.Repeat("备", 65)})
		if err := d.Validate(); err == nil {
			t.Fatal("over-long note accepted")
		}
		d = base(DNSHost{Domain: "nas.lan", IP: "192.168.5.10", Enabled: true, Note: "坏\t备注"})
		if err := d.Validate(); err == nil {
			t.Fatal("control char in note accepted")
		}
	})
}

func itoaSmall(n int) string {
	if n == 0 {
		return "0"
	}
	var buf [8]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	return string(buf[i:])
}

// TestDNSHostsBackwardCompatible proves an old config.json without "hosts"
// still loads and clones cleanly.
func TestDNSHostsBackwardCompatible(t *testing.T) {
	var d DNSConfig
	if err := json.Unmarshal([]byte(`{"strategy":"fastest","stock_fallback":true,"cache_enabled":true,"cache_size":2048,"min_ttl":30,"max_ttl":600}`), &d); err != nil {
		t.Fatal(err)
	}
	d.Normalize()
	if err := d.Validate(); err != nil {
		t.Fatalf("legacy dns block rejected: %v", err)
	}
	if len(d.Hosts) != 0 {
		t.Fatalf("hosts invented: %+v", d.Hosts)
	}
}

// TestCloneDeepCopiesHosts proves a draft edit cannot mutate the live config.
func TestCloneDeepCopiesHosts(t *testing.T) {
	cfg := Default()
	cfg.DNS.Hosts = []DNSHost{{Domain: "nas.lan", IP: "192.168.5.10", Enabled: true}}
	clone := cfg.Clone()
	clone.DNS.Hosts[0].IP = "192.168.5.99"
	if cfg.DNS.Hosts[0].IP != "192.168.5.10" {
		t.Fatal("Clone shared the hosts slice")
	}
}
