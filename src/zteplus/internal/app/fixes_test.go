package app

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"zteplus/internal/config"
	"zteplus/internal/core"
	"zteplus/internal/stewards"
)

// TestStageChinaIPRulesAcceptsUpToPublishedLimit pins the size gate to
// maxChinaIPRuleBytes: the old 1 MiB constant rejected valid 1-2 MiB bundles.
func TestStageChinaIPRulesAcceptsUpToPublishedLimit(t *testing.T) {
	a := newTestApp(t)
	dir := t.TempDir()
	src := filepath.Join(dir, "china-ip.mrs")

	stage := func(size int) error {
		t.Helper()
		if err := os.WriteFile(src, bytes.Repeat([]byte{0x7f}, size), 0o600); err != nil {
			t.Fatal(err)
		}
		cfg := a.Store().Get()
		cfg.Core.Driver = "meow-rs"
		cfg.Core.ChinaIPRulesPath = src
		return a.stageChinaIPRules(cfg)
	}

	// Slightly above the old 1 MiB cap but inside the published 2 MiB cap.
	if err := stage(1<<20 + 1024); err != nil {
		t.Fatalf("1 MiB+ rule file rejected: %v", err)
	}
	if a.chinaIPRules == "" {
		t.Fatal("staged rule path not published")
	}
	if err := stage(maxChinaIPRuleBytes); err != nil {
		t.Fatalf("exactly 2 MiB rejected: %v", err)
	}
	if err := stage(maxChinaIPRuleBytes + 1); err == nil {
		t.Fatal("rule file above the published limit was accepted")
	}
}

// TestResolverConfigHelpersAgree proves the boot-time helper and the running
// resolver builder share one implementation and differ only in the stock
// address source.
func TestResolverConfigHelpersAgree(t *testing.T) {
	a := newTestApp(t)
	cfg := a.Store().Get()
	cfg.DNS.Upstreams = []config.DNSUpstream{
		{ID: "dom", Name: "domestic", Address: "https://223.5.5.5/dns-query", Role: "domestic", Enabled: true},
		{ID: "ovs", Name: "overseas", Address: "https://1.1.1.1/dns-query", Role: "overseas", Enabled: true},
	}
	cfg.DNS.StockFallback = true

	want := core.StockDNS(firstNonEmpty(cfg.Adblock.Upstream, cfg.Proxy.DNSUpserver), cfg.Proxy.BindAddress)
	boot := resolverConfigFor(cfg)
	if boot == nil {
		t.Fatal("boot helper returned nil for a usable config")
	}
	live := a.resolverConfig(cfg)
	if boot.StockAddress != want || live.StockAddress != want {
		t.Fatalf("stock addresses differ: boot=%q live=%q want=%q", boot.StockAddress, live.StockAddress, want)
	}
	if len(live.Upstreams) != 1 || live.Upstreams[0].ID != "dom" {
		t.Fatalf("overseas upstream leaked into :1054: %+v", live.Upstreams)
	}
	if len(boot.Upstreams) != 1 || boot.Upstreams[0] != live.Upstreams[0] {
		t.Fatalf("helpers disagree: boot=%+v live=%+v", boot.Upstreams, live.Upstreams)
	}

	// No upstream and no stock fallback must yield the legacy path.
	empty := config.Config{}
	if rc := resolverConfigFor(empty); rc != nil {
		t.Fatalf("empty config produced %+v", rc)
	}
	if rc := buildResolverConfig(empty, ""); len(rc.Upstreams) != 0 || rc.StockAddress != "" {
		t.Fatalf("empty config produced %+v", rc)
	}
}

// TestNotifyHTTPClientUsesBundledCA proves the notification transport trusts
// the BE5100 bundle when it exists and falls back to the system pool otherwise.
func TestNotifyHTTPClientUsesBundledCA(t *testing.T) {
	dir := t.TempDir()

	plain := notifyHTTPClient(filepath.Join(dir, "absent.crt"))
	if plain.Timeout != 10*time.Second {
		t.Fatalf("timeout=%v", plain.Timeout)
	}
	plainTr, ok := plain.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("unexpected transport %T", plain.Transport)
	}
	if !plainTr.DisableKeepAlives {
		t.Fatal("notify transport must not leak idle HTTPS sockets")
	}
	if plainTr.TLSClientConfig == nil || plainTr.TLSClientConfig.RootCAs != nil {
		t.Fatal("missing bundle must leave RootCAs nil so the system pool applies")
	}

	path := filepath.Join(dir, "ca-certificates.crt")
	if err := os.WriteFile(path, testBundlePEM(t), 0o600); err != nil {
		t.Fatal(err)
	}
	withCA := notifyHTTPClient(path)
	tr, ok := withCA.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("unexpected transport %T", withCA.Transport)
	}
	if tr.TLSClientConfig == nil || tr.TLSClientConfig.RootCAs == nil {
		t.Fatal("bundled CA was not installed on the notify transport")
	}
	if tr.TLSClientConfig.MinVersion != tls.VersionTLS12 {
		t.Fatalf("min TLS version=%x", tr.TLSClientConfig.MinVersion)
	}
}

// TestPublicFeedIPRejectsReservedBlocks keeps the hoisted prefix table honest.
func TestPublicFeedIPRejectsReservedBlocks(t *testing.T) {
	for _, ip := range []string{
		"0.1.2.3", "100.64.0.1", "192.0.0.5", "192.0.2.1", "198.18.0.1",
		"198.51.100.1", "203.0.113.9", "240.0.0.1", "2001::1", "2001:db8::1", "2002::1",
	} {
		if publicFeedIP(netip.MustParseAddr(ip)) {
			t.Fatalf("reserved address accepted: %s", ip)
		}
	}
	for _, ip := range []string{"1.1.1.1", "223.5.5.5", "2606:4700:4700::1111"} {
		if !publicFeedIP(netip.MustParseAddr(ip)) {
			t.Fatalf("public address rejected: %s", ip)
		}
	}
}

// probeCounter counts how many switch reads the guard performed.
type probeCounter struct {
	mu    sync.Mutex
	calls int
}

func (p *probeCounter) Run(context.Context, string, ...string) ([]byte, []byte, error) {
	p.mu.Lock()
	p.calls++
	p.mu.Unlock()
	return nil, []byte("sendcmd unavailable"), os.ErrNotExist
}

func (p *probeCounter) count() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.calls
}

// TestSecurityReusesCachedSnapshot proves the 15 s health poll no longer
// forks iptables + sendcmd on every request.
func TestSecurityReusesCachedSnapshot(t *testing.T) {
	a := newTestApp(t)
	probes := &probeCounter{}
	a.sec = stewards.NewSecGuard(a.dp, probes, a.Store().Get().Dataplane.LanCIDR, time.Now)

	first := a.Security()
	if probes.count() == 0 {
		t.Fatal("first poll did not probe")
	}
	before := probes.count()
	second := a.Security()
	if probes.count() != before {
		t.Fatalf("second poll re-ran the probes: %d -> %d", before, probes.count())
	}
	if !second.LastCheck.Equal(first.LastCheck) {
		t.Fatalf("cached snapshot changed: %v vs %v", second.LastCheck, first.LastCheck)
	}
	if !first.SecGuard {
		t.Fatal("cached snapshot lost the guard state")
	}
}

func testBundlePEM(t *testing.T) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "app-test-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}
