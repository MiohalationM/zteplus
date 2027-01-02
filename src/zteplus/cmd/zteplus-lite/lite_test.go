package main

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"go/parser"
	"go/token"
	"hash/crc32"
	"io"
	"math/big"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

func TestConfigRoundTripAndValidation(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")

	cfg, err := LoadConfig(cfgPath)
	if err != nil {
		t.Fatalf("LoadConfig missing: %v", err)
	}
	if cfg.UpstreamPreset != "alidns-dot" || !cfg.DNSHijack || !cfg.IPv6DNSGuard {
		t.Fatalf("unexpected defaults: %+v", cfg)
	}

	salt, hash, err := HashPassword("strongpass123")
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}
	if !VerifyPassword(salt, hash, "strongpass123") {
		t.Fatal("VerifyPassword failed on valid password")
	}
	if VerifyPassword(salt, hash, "wrongpass123") {
		t.Fatal("VerifyPassword accepted wrong password")
	}
	if _, _, err := HashPassword("short"); err == nil {
		t.Fatal("expected short password error")
	}

	cfg.PasswordSalt = salt
	cfg.PasswordHash = hash
	cfg.Whitelist = []string{"Good.Example.com.", "good.example.com"}
	cfg.Blacklist = []string{"Bad.Example.com"}
	cfg.Hosts = map[string]string{"NAS.LAN.": "192.168.5.100"}
	cfg.WOLPresets = []WOLPreset{{Name: "书房主机", MAC: "aa-bb-cc-dd-ee-ff"}}
	cfg.AdblockURL = "https://example.com/ads.txt"
	cfg.MaxRules = 999999 // clamped to default 35000
	cfg.CacheSize = 99999 // clamped to default 2048

	if err := SaveConfigAtomic(cfgPath, cfg); err != nil {
		t.Fatalf("SaveConfigAtomic: %v", err)
	}
	loaded, err := LoadConfig(cfgPath)
	if err != nil {
		t.Fatalf("LoadConfig reload: %v", err)
	}
	if loaded.MaxRules != DefaultMaxRules || loaded.CacheSize != DefaultCacheSize {
		t.Fatalf("caps not enforced: rules=%d cache=%d", loaded.MaxRules, loaded.CacheSize)
	}
	if len(loaded.Whitelist) != 1 || loaded.Whitelist[0] != "good.example.com" {
		t.Fatalf("whitelist not normalized: %v", loaded.Whitelist)
	}
	if loaded.Hosts["nas.lan"] != "192.168.5.100" {
		t.Fatalf("hosts not normalized: %v", loaded.Hosts)
	}
	if len(loaded.WOLPresets) != 1 || loaded.WOLPresets[0].Name != "书房主机" || loaded.WOLPresets[0].MAC != "AA:BB:CC:DD:EE:FF" {
		t.Fatalf("wol preset mismatch: %+v", loaded.WOLPresets)
	}
	if !VerifyPassword(loaded.PasswordSalt, loaded.PasswordHash, "strongpass123") {
		t.Fatal("password hash did not survive round-trip")
	}

	// Negative validation cases
	for name, mut := range map[string]func(*Config){
		"bad preset":     func(c *Config) { c.UpstreamPreset = "bogus" },
		"bad custom":     func(c *Config) { c.UpstreamPreset = "custom"; c.CustomUpstream = "notaddr" },
		"bad block mode": func(c *Config) { c.BlockMode = "drop" },
		"bad iface":      func(c *Config) { c.LANInterface = "br0;rm" },
		"bad host ip":    func(c *Config) { c.Hosts = map[string]string{"a.lan": "999.1.1.1"} },
		"bad url scheme": func(c *Config) { c.AdblockURL = "file:///etc/passwd" },
		"bad mac":        func(c *Config) { c.WOLPresets = []WOLPreset{{Name: "x", MAC: "zz"}} },
	} {
		bad := DefaultConfig()
		mut(&bad)
		if err := bad.Normalize(); err == nil {
			t.Errorf("expected error for %s", name)
		}
	}
}

func TestJSONParserAndSortStrings(t *testing.T) {
	raw := []byte(`{"s":"hello\n\"world\"\t\u4e2d\u6587","b":true,"n":null,"i":42,"a":["x","y"],"o":{"k":"v"}}`)
	obj, err := parseJSONObject(raw)
	if err != nil {
		t.Fatalf("parseJSONObject: %v", err)
	}
	s, ok, err := jStr(obj, "s")
	if err != nil || !ok || s != "hello\n\"world\"\t中文" {
		t.Fatalf("unexpected string: %q ok=%v err=%v", s, ok, err)
	}
	if _, err := parseJSONObject([]byte(`{"a":1} trailing`)); err == nil {
		t.Fatal("expected trailing garbage error")
	}
	if _, err := parseJSONObject([]byte("{\"a\":\"\x01\"}")); err == nil {
		t.Fatal("expected control char error")
	}
	var w jsonW
	w.o()
	w.fv2("f", 1205)
	w.e()
	if got := w.b.String(); got != `{"f":12.05}` {
		t.Fatalf("fv2 got %s", got)
	}

	// Verify heapsort against stdlib sort.Strings on 1000 items.
	a := make([]string, 1000)
	b := make([]string, 1000)
	for i := range a {
		v := fmt.Sprintf("dom-%04d.example.com", (i*7919)%1000)
		a[i], b[i] = v, v
	}
	sortStrings(a)
	sort.Strings(b)
	for i := range a {
		if a[i] != b[i] {
			t.Fatalf("sort mismatch at %d: %s != %s", i, a[i], b[i])
		}
	}
}

func gzipCompress(t *testing.T, data []byte, level int, extra, name, comment string) []byte {
	t.Helper()
	var buf bytes.Buffer
	gw, err := gzip.NewWriterLevel(&buf, level)
	if err != nil {
		t.Fatal(err)
	}
	gw.Extra = []byte(extra)
	gw.Name = name
	gw.Comment = comment
	if _, err := gw.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := gw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestGunzipMatchesStdlib(t *testing.T) {
	var rep bytes.Buffer
	for i := 0; i < 400; i++ {
		fmt.Fprintf(&rep, "0.0.0.0 ad-%03d.tracker.example.com\n", i%50)
	}
	cases := []struct {
		name    string
		data    []byte
		level   int
		extra   string
		fname   string
		comment string
	}{
		{"empty", nil, gzip.DefaultCompression, "", "", ""},
		{"fixed_small", []byte("hello world"), gzip.DefaultCompression, "", "", ""},
		{"stored", []byte("stored uncompressed block 123456"), gzip.NoCompression, "", "", ""},
		{"dynamic_large", rep.Bytes(), gzip.BestCompression, "EX", "ads.txt", "test comment"},
		{"fast_headers", rep.Bytes()[:800], gzip.BestSpeed, "", "f.txt", "c"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			gz := gzipCompress(t, tc.data, tc.level, tc.extra, tc.fname, tc.comment)
			got, err := gunzipBytes(gz, 1<<20)
			if err != nil {
				t.Fatalf("gunzipBytes: %v", err)
			}
			if !bytes.Equal(got, tc.data) {
				t.Fatalf("mismatch: got %d bytes want %d bytes", len(got), len(tc.data))
			}
		})
	}
	// Limit check (zip-bomb defense)
	gz := gzipCompress(t, rep.Bytes(), gzip.BestCompression, "", "", "")
	if _, err := gunzipBytes(gz, 100); err == nil {
		t.Fatal("expected maxOut limit error")
	}
	// Corrupted CRC check
	gz[len(gz)-8] ^= 0xff
	if _, err := gunzipBytes(gz, 1<<20); err == nil {
		t.Fatal("expected crc32 mismatch error")
	}
}

func TestAdblockParsingMatchingAndFeedPriority(t *testing.T) {
	cases := []struct {
		line string
		want string
		ok   bool
	}{
		{"0.0.0.0 ads.example.com # comment", "ads.example.com", true},
		{"127.0.0.1 track.example.com", "track.example.com", true},
		{":: v6ad.example.com", "v6ad.example.com", true},
		{"||banner.example.com^", "banner.example.com", true},
		{"||pop.example.com^$important", "pop.example.com", true},
		{"||skip.example.com^$third-party", "", false},
		{"@@||allow.example.com^", "", false},
		{"! comment line", "", false},
		{"# comment line", "", false},
		{"0.0.0.0 localhost", "", false},
		{"127.0.0.1 1.2.3.4", "", false},
		{"plain.ads.test", "plain.ads.test", true},
		{"singlelabel", "", false},
	}
	for _, tc := range cases {
		got, ok := parseAdblockLine(tc.line)
		if ok != tc.ok || got != tc.want {
			t.Errorf("parseAdblockLine(%q) = (%q, %v), want (%q, %v)", tc.line, got, ok, tc.want, tc.ok)
		}
	}

	dataDir := t.TempDir()
	runDir := t.TempDir()
	gzAds := gzipCompress(t, []byte("||fromflash.test^\n0.0.0.0 ads.example.com\n"), gzip.DefaultCompression, "", "", "")
	if err := os.WriteFile(filepath.Join(dataDir, "ads.txt.gz"), gzAds, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dataDir, "ads.txt"), []byte("fromplain.test\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg := DefaultConfig()
	cfg.Whitelist = []string{"ok.ads.example.com"}
	cfg.Blacklist = []string{"manual.bad.test"}
	ab := NewAdblock()
	n, src, err := ab.Reload(cfg, dataDir, runDir)
	if err != nil || n != 2 || src != "flash:ads.txt.gz" {
		t.Fatalf("Reload flash gz: n=%d src=%s err=%v", n, src, err)
	}
	// Precedence checks + suffix match
	if blocked, r := ab.Match("sub.ads.example.com"); !blocked || r != "adblock" {
		t.Fatalf("expected subdomain blocked, got %v %s", blocked, r)
	}
	if blocked, r := ab.Match("a.ok.ads.example.com"); blocked || r != "whitelist" {
		t.Fatalf("expected whitelist override, got %v %s", blocked, r)
	}
	if blocked, r := ab.Match("x.manual.bad.test"); !blocked || r != "blacklist" {
		t.Fatalf("expected blacklist block, got %v %s", blocked, r)
	}

	// RAM ads-live.txt takes precedence over flash ads.txt.gz
	if err := os.WriteFile(filepath.Join(runDir, "ads-live.txt"), []byte("ramonly.test\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	n, src, err = ab.Reload(cfg, dataDir, runDir)
	if err != nil || n != 1 || src != "ram:ads-live.txt" {
		t.Fatalf("Reload ram live: n=%d src=%s err=%v", n, src, err)
	}

	// Ring buffer caps at 50 entries, newest first.
	for i := 1; i <= 65; i++ {
		ab.RecordBlocked(fmt.Sprintf("d%d.test", i), "A", "192.168.5.10", "adblock")
	}
	recent := ab.RecentBlocked()
	if len(recent) != 50 || recent[0].Domain != "d65.test" || recent[49].Domain != "d16.test" {
		t.Fatalf("ring mismatch: len=%d first=%s last=%s", len(recent), recent[0].Domain, recent[len(recent)-1].Domain)
	}

	// SSRF checks
	blockedIPs := []string{
		"127.0.0.1", "::1", "10.0.0.5", "172.16.1.1", "192.168.5.1",
		"169.254.169.254", "100.64.1.1", "198.18.0.1", "198.19.1.2",
		"0.0.0.0", "fc00::1", "fe80::1", "::ffff:127.0.0.1",
	}
	for _, s := range blockedIPs {
		if !isBlockedSSRFAddr(netip.MustParseAddr(s)) {
			t.Errorf("SSRF failed to block %s", s)
		}
	}
	for _, s := range []string{"223.5.5.5", "1.12.12.12", "2606:4700:4700::1111"} {
		if isBlockedSSRFAddr(netip.MustParseAddr(s)) {
			t.Errorf("SSRF falsely blocked %s", s)
		}
	}
	if _, _, err := ab.RefreshFromURL(context.Background(), "http://127.0.0.1:9999/ads.txt", cfg, runDir, nil); err == nil {
		t.Fatal("expected RefreshFromURL SSRF rejection")
	}
}

func TestHTTPClientResponseParsing(t *testing.T) {
	// Chunked + gzip
	body := []byte("||chunked-gz.test^\n")
	gz := gzipCompress(t, body, gzip.DefaultCompression, "", "", "")
	raw := fmt.Sprintf("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Encoding: gzip\r\n\r\n%x\r\n%s\r\n0\r\n\r\n", len(gz), gz)
	status, _, got, err := readHTTPClientResponse(bufio.NewReader(strings.NewReader(raw)), 1024)
	if err != nil || status != 200 || !bytes.Equal(got, body) {
		t.Fatalf("chunked+gzip: status=%d got=%q err=%v", status, got, err)
	}
	// Oversized content-length rejected
	big := "HTTP/1.1 200 OK\r\nContent-Length: 9999999\r\n\r\n"
	if _, _, _, err := readHTTPClientResponse(bufio.NewReader(strings.NewReader(big)), 1024); err == nil {
		t.Fatal("expected oversized response error")
	}
}

func buildDNSQuery(id uint16, name string, qtype uint16) []byte {
	var buf bytes.Buffer
	var hdr [12]byte
	binary.BigEndian.PutUint16(hdr[0:2], id)
	binary.BigEndian.PutUint16(hdr[2:4], 0x0100) // RD=1
	binary.BigEndian.PutUint16(hdr[4:6], 1)
	buf.Write(hdr[:])
	for _, lbl := range strings.Split(strings.TrimSuffix(name, "."), ".") {
		buf.WriteByte(byte(len(lbl)))
		buf.WriteString(lbl)
	}
	buf.WriteByte(0)
	var qt [4]byte
	binary.BigEndian.PutUint16(qt[0:2], qtype)
	binary.BigEndian.PutUint16(qt[2:4], dnsClassIN)
	buf.Write(qt[:])
	return buf.Bytes()
}

func makeSelfSignedCAAndServer(t *testing.T) (caPEM []byte, caPool *x509.CertPool, serverCert tls.Certificate) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "zteplus-lite-test"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:              []string{"dot.test"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	caPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	caPool = x509.NewCertPool()
	caPool.AppendCertsFromPEM(caPEM)
	serverCert, err = tls.X509KeyPair(caPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	return caPEM, caPool, serverCert
}

func TestDNSServerDoTHostsAdblockCacheAndFallback(t *testing.T) {
	caPEM, caPool, srvCert := makeSelfSignedCAAndServer(t)

	// Verify LoadCAPool loads .crt.gz properly
	tmpData := t.TempDir()
	tmpRun := t.TempDir()
	if err := os.WriteFile(filepath.Join(tmpData, "ca-certificates.crt.gz"), gzipCompress(t, caPEM, gzip.DefaultCompression, "", "", ""), 0o600); err != nil {
		t.Fatal(err)
	}
	if pool, ok := LoadCAPool(tmpData, tmpRun); !ok || pool == nil {
		t.Fatal("LoadCAPool failed on ca-certificates.crt.gz")
	}

	// Start mock DoT server on loopback (supports persistent reuse!)
	dotLn, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{srvCert}, MinVersion: tls.VersionTLS12})
	if err != nil {
		t.Fatal(err)
	}
	defer dotLn.Close()
	go func() {
		for {
			c, err := dotLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				for {
					var lb [2]byte
					if _, err := io.ReadFull(conn, lb[:]); err != nil {
						return
					}
					req := make([]byte, binary.BigEndian.Uint16(lb[:]))
					if _, err := io.ReadFull(conn, req); err != nil {
						return
					}
					q, err := parseDNSQuery(req)
					if err != nil {
						return
					}
					resp := buildIPResponse(req, q, netip.MustParseAddr("1.2.3.4"), 120)
					binary.BigEndian.PutUint16(lb[:], uint16(len(resp)))
					_, _ = conn.Write(lb[:])
					_, _ = conn.Write(resp)
				}
			}(c)
		}
	}()

	// Start mock UDP fallback server on loopback
	udpPC, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer udpPC.Close()
	go func() {
		buf := make([]byte, 1500)
		for {
			n, addr, err := udpPC.ReadFrom(buf)
			if err != nil {
				return
			}
			q, err := parseDNSQuery(buf[:n])
			if err != nil {
				continue
			}
			resp := buildIPResponse(buf[:n], q, netip.MustParseAddr("5.6.7.8"), 60)
			_, _ = udpPC.WriteTo(resp, addr)
		}
	}()

	cfg := DefaultConfig()
	cfg.Hosts = map[string]string{"nas.lan": "192.168.5.100"}
	cfg.Blacklist = []string{"ads.example.com"}
	ab := NewAdblock()
	ab.SetListsOnly(true, nil, cfg.Blacklist)

	srv := NewDNSServer(cfg, ab, caPool, true)
	srv.overrideUpstreams = func() ([]UpstreamTarget, []UpstreamTarget) {
		return []UpstreamTarget{{Addr: dotLn.Addr().String(), TLS: true, SNI: "dot.test"}},
			[]UpstreamTarget{{Addr: udpPC.LocalAddr().String()}}
	}
	if err := srv.Start("127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	// 1. Custom LAN Host A -> 192.168.5.100, AAAA -> empty NOERROR
	resp := srv.HandlePacket(buildDNSQuery(1, "nas.lan", dnsTypeA), "192.168.5.20")
	if !bytes.Equal(resp[len(resp)-4:], []byte{192, 168, 5, 100}) {
		t.Fatalf("unexpected host A response: %x", resp)
	}
	respV6 := srv.HandlePacket(buildDNSQuery(2, "nas.lan", dnsTypeAAAA), "192.168.5.20")
	if respV6[3]&0x0F != dnsRcodeOK || binary.BigEndian.Uint16(respV6[6:8]) != 0 {
		t.Fatalf("expected empty NOERROR for IPv4-only host AAAA")
	}

	// 2. Adblock zero mode (A -> 0.0.0.0, AAAA -> ::)
	bResp := srv.HandlePacket(buildDNSQuery(3, "sub.ads.example.com", dnsTypeA), "192.168.5.20")
	if !bytes.Equal(bResp[len(bResp)-4:], []byte{0, 0, 0, 0}) {
		t.Fatalf("expected 0.0.0.0 sinkhole, got %x", bResp)
	}
	bResp6 := srv.HandlePacket(buildDNSQuery(4, "sub.ads.example.com", dnsTypeAAAA), "192.168.5.20")
	if !bytes.Equal(bResp6[len(bResp6)-16:], make([]byte, 16)) {
		t.Fatalf("expected :: sinkhole, got %x", bResp6)
	}

	// 3. Adblock nxdomain mode
	cfg.BlockMode = "nxdomain"
	srv.ApplyConfig(cfg)
	nx := srv.HandlePacket(buildDNSQuery(5, "ads.example.com", dnsTypeA), "192.168.5.20")
	if nx[3]&0x0F != dnsRcodeNXDomain {
		t.Fatalf("expected NXDOMAIN, got rcode=%d", nx[3]&0x0F)
	}

	// 4. DoT query over UDP listener + cache hit on second query with new TXID
	udpAddr, tcpAddr := srv.LocalAddr()
	uResp, err := queryUDP(udpAddr, buildDNSQuery(0x1234, "ok.example.com", dnsTypeA))
	if err != nil || !bytes.Equal(uResp[len(uResp)-4:], []byte{1, 2, 3, 4}) {
		t.Fatalf("UDP DoT query failed: err=%v resp=%x", err, uResp)
	}
	tResp, err := queryTCP(tcpAddr, buildDNSQuery(0x5678, "ok.example.com", dnsTypeA))
	if err != nil || binary.BigEndian.Uint16(tResp[0:2]) != 0x5678 || !bytes.Equal(tResp[len(tResp)-4:], []byte{1, 2, 3, 4}) {
		t.Fatalf("TCP cached query failed: err=%v resp=%x", err, tResp)
	}
	st := srv.Stats()
	if st.DoTQueries != 1 || st.CacheHits != 1 || st.Blocked != 3 || st.HostsHits != 2 {
		t.Fatalf("unexpected stats: %+v", st)
	}

	// 5. Fallback to UDP when DoT is unreachable
	srv.cache.clear()
	srv.overrideUpstreams = func() ([]UpstreamTarget, []UpstreamTarget) {
		return []UpstreamTarget{{Addr: "127.0.0.1:1", TLS: true, SNI: "bad.test"}},
			[]UpstreamTarget{{Addr: udpPC.LocalAddr().String()}}
	}
	fbResp := srv.HandlePacket(buildDNSQuery(99, "fallback.test", dnsTypeA), "192.168.5.20")
	if !bytes.Equal(fbResp[len(fbResp)-4:], []byte{5, 6, 7, 8}) {
		t.Fatalf("expected UDP fallback 5.6.7.8, got %x", fbResp)
	}
	if !srv.Stats().DoTBackoff || srv.Stats().UDPFallbacks != 1 {
		t.Fatalf("expected dot_backoff=true and udp_fallbacks=1, got %+v", srv.Stats())
	}

	// 6. Compression loop protection
	loop := make([]byte, 14)
	binary.BigEndian.PutUint16(loop[4:6], 1)
	loop[12], loop[13] = 0xC0, 0x0C // pointer to itself
	if _, err := parseDNSQuery(loop); err == nil {
		t.Fatal("expected compression loop error")
	}

	// 7. Cache eviction cap
	c := newDNSCache(4)
	now := time.Now()
	for i := 0; i < 10; i++ {
		c.put(fmt.Sprintf("k%d", i), buildDNSQuery(uint16(i), "a.test", 1), time.Duration(60+i)*time.Second, now)
	}
	if c.size() != 4 {
		t.Fatalf("cache cap failed: size=%d", c.size())
	}
}

type mockRunner struct {
	mu      sync.Mutex
	cmds    []string
	failV4  bool
	failV6  bool
	prerout string
	input   string
	uuVal   string
	onRun   func(name string, args []string)
}

func (m *mockRunner) Run(_ context.Context, name string, args ...string) (string, error) {
	line := name + " " + strings.Join(args, " ")
	m.mu.Lock()
	m.cmds = append(m.cmds, line)
	cb := m.onRun
	failV4, failV6 := m.failV4, m.failV6
	prerout, input, uuVal := m.prerout, m.input, m.uuVal
	m.mu.Unlock()
	if cb != nil {
		cb(name, args)
	}
	if failV4 && name == "iptables" {
		return "not found", errors.New("iptables unavailable")
	}
	if failV6 && name == "ip6tables" {
		return "not found", errors.New("ip6tables unavailable")
	}
	if name == "iptables" && len(args) >= 4 && args[2] == "-S" && args[3] == "PREROUTING" {
		return prerout, nil
	}
	if name == "iptables" && len(args) >= 4 && args[2] == "-S" && args[3] == "INPUT" {
		if input != "" {
			return input, nil
		}
		return "-P INPUT ACCEPT\n", nil
	}
	if name == "ip6tables" && len(args) >= 4 && args[2] == "-S" {
		return "-P " + args[3] + " ACCEPT\n", nil
	}
	if name == "sendcmd" && len(args) == 4 && args[2] == "p" && args[3] == "QDCfg" {
		return `<Tbl name="QDCfg"><Row No="0"><DM name="QdUUplugindEnable" val="` + uuVal + `"/></Row></Tbl>`, nil
	}
	if name == "sendcmd" && len(args) == 7 && args[2] == "set" && args[5] == "QdUUplugindEnable" {
		m.mu.Lock()
		m.uuVal = args[6]
		m.mu.Unlock()
		return "", nil
	}
	return "", nil
}

func TestDataplaneReconcileAndRemove(t *testing.T) {
	mr := &mockRunner{prerout: "-P PREROUTING ACCEPT\n", input: "-P INPUT ACCEPT\n"}
	dp := NewDataplane(mr)
	cfg := DefaultConfig()

	st := dp.Reconcile(context.Background(), cfg)
	if !st.IPv4HijackActive || !st.LiteGuardActive || !st.IPv6GuardActive || st.IPv6GuardStatus != "active" {
		t.Fatalf("unexpected dataplane status: %+v", st)
	}
	joined := strings.Join(mr.cmds, "\n")
	for _, want := range []string{
		"iptables -t filter -A ZTEPLUS_LITE_GUARD -i lo -j RETURN",
		"iptables -t filter -A ZTEPLUS_LITE_GUARD -i br0 -j RETURN",
		"iptables -t filter -A ZTEPLUS_LITE_GUARD -p tcp --dport 9099 -j DROP",
		"iptables -t filter -A ZTEPLUS_LITE_GUARD -p udp --dport 1055 -j DROP",
		"iptables -t filter -A ZTEPLUS_LITE_GUARD -p tcp --dport 1055 -j DROP",
		"iptables -t filter -I INPUT 1 -j ZTEPLUS_LITE_GUARD",
		"iptables -t nat -A ZTEPLUS_DNS_REDIR -m mark ! --mark 0/0xffffffff -j RETURN",
		"iptables -t nat -I PREROUTING 1 -j ZTEPLUS_DNS_REDIR",
		"ip6tables -t filter -A ZTEPLUS_DNS6_GUARD -m mark ! --mark 0/0xffffffff -j RETURN",
		"ip6tables -t filter -I INPUT 1 -j ZTEPLUS_DNS6_GUARD",
		"ip6tables -t filter -I FORWARD 1 -j ZTEPLUS_DNS6_GUARD",
		"--dport 853 -j REJECT --reject-with icmp6-port-unreachable",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("missing expected cmd %q in:\n%s", want, joined)
		}
	}

	// Idempotent reconcile when jumps are already at head
	mr.cmds = nil
	mr.prerout = "-P PREROUTING ACCEPT\n-A PREROUTING -j ZTEPLUS_DNS_REDIR\n"
	mr.input = "-P INPUT ACCEPT\n-A INPUT -j ZTEPLUS_LITE_GUARD\n"
	dp.Reconcile(context.Background(), cfg)
	idemp := strings.Join(mr.cmds, "\n")
	if strings.Contains(idemp, "-I PREROUTING 1") || strings.Contains(idemp, "-I INPUT 1 -j ZTEPLUS_LITE_GUARD") {
		t.Fatalf("should not re-insert jumps already at head: %v", mr.cmds)
	}

	// ZTEPLUS_LITE_GUARD remains active even when dns_hijack is false
	mr.cmds = nil
	offCfg := DefaultConfig()
	offCfg.DNSHijack = false
	st = dp.Reconcile(context.Background(), offCfg)
	if !st.LiteGuardActive || st.IPv4HijackActive {
		t.Fatalf("expected guard active with hijack off, got %+v", st)
	}

	// Graceful degradation when ip6tables fails
	mr.failV6 = true
	st = dp.Reconcile(context.Background(), cfg)
	if !st.IPv4HijackActive || !st.LiteGuardActive || st.IPv6GuardStatus != "unavailable" {
		t.Fatalf("expected IPv4+guard active + IPv6 unavailable, got %+v", st)
	}

	// Fail-closed: when iptables fails, ZTEPLUS_LITE_GUARD is NEVER removed/flushed.
	mr.cmds = nil
	mr.failV4 = true
	st = dp.Reconcile(context.Background(), cfg)
	if st.LiteGuardActive || st.IPv4HijackActive || st.LiteGuardError == "" {
		t.Fatalf("expected clean fallback without iptables, got %+v", st)
	}
	failJoined := strings.Join(mr.cmds, "\n")
	for _, forbidden := range []string{
		"-D INPUT -j ZTEPLUS_LITE_GUARD",
		"-X ZTEPLUS_LITE_GUARD",
	} {
		if strings.Contains(failJoined, forbidden) {
			t.Fatalf("fail-closed violated: saw %q in:\n%s", forbidden, failJoined)
		}
	}

	// Clean remove flushes & deletes all chains
	mr.cmds = nil
	mr.failV4 = false
	mr.failV6 = false
	dp.Remove(context.Background())
	rem := strings.Join(mr.cmds, "\n")
	for _, want := range []string{
		"iptables -t filter -D INPUT -j ZTEPLUS_LITE_GUARD",
		"iptables -t filter -F ZTEPLUS_LITE_GUARD",
		"iptables -t filter -X ZTEPLUS_LITE_GUARD",
		"iptables -t nat -D PREROUTING -j ZTEPLUS_DNS_REDIR",
		"iptables -t nat -X ZTEPLUS_DNS_REDIR",
		"ip6tables -t filter -D INPUT -j ZTEPLUS_DNS6_GUARD",
		"ip6tables -t filter -D FORWARD -j ZTEPLUS_DNS6_GUARD",
		"ip6tables -t filter -X ZTEPLUS_DNS6_GUARD",
	} {
		if !strings.Contains(rem, want) {
			t.Errorf("missing cleanup cmd %q", want)
		}
	}
}

func TestSystemParsersUUAndWOL(t *testing.T) {
	// TempSensor all 3 formats
	for raw, want := range map[string]int{
		"52\n":                       52,
		"temp: 51 C  volt: 865 mV\n": 51,
		"power:on\nvoltage:882 (mV)\ntemper value: 43\n": 43,
	} {
		got, ok := parseTempSensor(raw)
		if !ok || got != want {
			t.Errorf("parseTempSensor(%q) = (%d,%v), want %d", raw, got, ok, want)
		}
	}
	tot, avail, used := parseMemInfo("MemTotal: 262144 kB\nMemFree: 50000 kB\nBuffers: 10000 kB\nCached: 40000 kB\n")
	if tot != 262144 || avail != 100000 || used != 162144 {
		t.Fatalf("parseMemInfo: tot=%d avail=%d used=%d", tot, avail, used)
	}
	if up := parseUptime("12345.67 999.12\n"); up != 12345 {
		t.Fatalf("parseUptime=%d", up)
	}

	// Fake /proc with uuplugin
	proc := t.TempDir()
	pidDir := filepath.Join(proc, "4321")
	if err := os.MkdirAll(pidDir, 0o700); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(pidDir, "comm"), []byte("uuplugin\n"), 0o600)
	_ = os.WriteFile(filepath.Join(pidDir, "status"), []byte("Name:\tuuplugin\nVmRSS:\t  6144 kB\n"), 0o600)

	mr := &mockRunner{uuVal: "1"}
	sys := NewSysInspector(mr, t.TempDir())
	sys.procRoot = proc
	uu := sys.UUStatus(context.Background())
	if !uu.Supported || !uu.Enabled || !uu.Running || uu.RSSKB != 6144 {
		t.Fatalf("unexpected UUStatus: %+v", uu)
	}
	uu2, err := sys.SetUUEnabled(context.Background(), false)
	if err != nil || uu2.Enabled {
		t.Fatalf("SetUUEnabled(false): %+v err=%v", uu2, err)
	}
	cmds := strings.Join(mr.cmds, "\n")
	if !strings.Contains(cmds, "sendcmd 1 DB set QDCfg 0 QdUUplugindEnable 0") || !strings.Contains(cmds, "killall uuplugin") {
		t.Fatalf("unexpected UU disable cmds: %s", cmds)
	}

	// WOL magic packet bytes
	pkt, norm, err := buildMagicPacket("aa-bb-cc-dd-ee-ff")
	if err != nil || norm != "AA:BB:CC:DD:EE:FF" {
		t.Fatalf("buildMagicPacket: norm=%s err=%v", norm, err)
	}
	wantMAC := []byte{0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF}
	if !bytes.Equal(pkt[:6], []byte{0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF}) {
		t.Fatalf("bad magic header: %x", pkt[:6])
	}
	for i := 0; i < 16; i++ {
		if !bytes.Equal(pkt[6+i*6:12+i*6], wantMAC) {
			t.Fatalf("bad magic repetition %d", i)
		}
	}
}

func doRawHTTP(t *testing.T, addr, method, path, body string, headers map[string]string) (int, map[string]string, string) {
	t.Helper()
	conn, err := net.DialTimeout("tcp4", addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	var sb strings.Builder
	fmt.Fprintf(&sb, "%s %s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n", method, path, addr)
	for k, v := range headers {
		fmt.Fprintf(&sb, "%s: %s\r\n", k, v)
	}
	if body != "" {
		fmt.Fprintf(&sb, "Content-Type: application/json\r\nContent-Length: %d\r\n", len(body))
	}
	sb.WriteString("\r\n")
	sb.WriteString(body)
	if _, err := io.WriteString(conn, sb.String()); err != nil {
		t.Fatal(err)
	}
	status, hdrs, raw, err := readHTTPClientResponse(bufio.NewReaderSize(conn, 4096), 64<<10)
	if err != nil {
		t.Fatal(err)
	}
	return status, hdrs, string(raw)
}

func TestHTTPServerAuthConfigAndSecurity(t *testing.T) {
	dir := t.TempDir()
	runDir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	cfg := DefaultConfig()
	mr := &mockRunner{prerout: "-P PREROUTING ACCEPT\n", uuVal: "1"}
	ab := NewAdblock()
	dnsSrv := NewDNSServer(cfg, ab, nil, false)
	dnsSrv.running.Store(true)
	app := &App{
		configPath: cfgPath,
		dataDir:    dir,
		runDir:     runDir,
		cfg:        cfg,
		auth:       NewAuthManager(),
		adblock:    ab,
		dns:        dnsSrv,
		dataplane:  NewDataplane(mr),
		sys:        NewSysInspector(mr, dir),
		stopCh:     make(chan struct{}),
		wolFn: func(mac, _ string) (string, []string, error) {
			n, err := normalizeMAC(mac)
			return n, []string{"255.255.255.255:9"}, err
		},
	}
	if err := app.StartHTTP("127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	defer app.CloseHTTP()
	addr := app.httpLn.Addr().String()
	port := extractPort(addr, 0)

	// Embedded UI <= 20 KiB, zero external links, contains Beta label
	if len(uiHTML) > 20*1024 {
		t.Fatalf("ui.html exceeds 20 KiB: %d", len(uiHTML))
	}
	st, hdrs, body := doRawHTTP(t, addr, "GET", "/", "", nil)
	if st != 200 || !strings.Contains(hdrs["content-type"], "text/html") || !strings.Contains(body, "ZTEPlus-Lite") || !strings.Contains(body, "Beta") {
		t.Fatalf("GET / failed: st=%d hdrs=%v", st, hdrs)
	}
	if strings.Contains(body, "https://cdn") || strings.Contains(body, "fonts.googleapis") {
		t.Fatal("ui.html contains external assets")
	}

	// Health endpoint & helper
	if err := runHealthCheck(port); err != nil {
		t.Fatalf("runHealthCheck: %v", err)
	}

	// Protected route requires auth
	if st, _, _ := doRawHTTP(t, addr, "GET", "/api/status", "", nil); st != 401 {
		t.Fatalf("expected 401 unauth, got %d", st)
	}

	// First-visit setup sets HttpOnly; SameSite=Strict cookie without leaking token in body; second setup rejected
	st, hdrs, body = doRawHTTP(t, addr, "POST", "/api/auth/setup", `{"password":"mysecretpassword"}`, nil)
	if st != 200 || !strings.Contains(hdrs["set-cookie"], "HttpOnly; SameSite=Strict") || strings.Contains(body, `"token"`) {
		t.Fatalf("setup failed or leaked token: st=%d cookie=%q body=%s", st, hdrs["set-cookie"], body)
	}
	cookie := strings.SplitN(hdrs["set-cookie"], ";", 2)[0]
	// Authorization: Bearer compatibility still works when token is passed directly.
	bearerTok := strings.TrimPrefix(cookie, sessionCookieName+"=")
	if st, _, _ := doRawHTTP(t, addr, "GET", "/api/status", "", map[string]string{"Authorization": "Bearer " + bearerTok}); st != 200 {
		t.Fatalf("Bearer compatibility failed: got %d", st)
	}
	if st, _, _ := doRawHTTP(t, addr, "POST", "/api/auth/setup", `{"password":"anotherpassword"}`, nil); st != 409 {
		t.Fatalf("expected 409 on second setup, got %d", st)
	}

	// Cross-origin POST blocked
	if st, _, _ := doRawHTTP(t, addr, "POST", "/api/config", `{"dns_hijack":false}`, map[string]string{
		"Cookie": cookie, "Origin": "https://evil.example",
	}); st != 403 {
		t.Fatalf("expected 403 CSRF block, got %d", st)
	}

	// Oversized Content-Length (> 256 KiB) rejected
	if st, _, _ := doRawHTTP(t, addr, "POST", "/api/config", "", map[string]string{
		"Cookie": cookie, "Content-Length": "300000",
	}); st != 400 {
		t.Fatalf("expected 400 oversized body, got %d", st)
	}

	// Save config ignores password_hash tampering & persists hosts
	st, _, body = doRawHTTP(t, addr, "POST", "/api/config", `{"password_hash":"evil","hosts":{"router.lan":"192.168.5.1"},"whitelist":["safe.test"]}`, map[string]string{"Cookie": cookie})
	if st != 200 || !strings.Contains(body, `"router.lan":"192.168.5.1"`) {
		t.Fatalf("save config failed: st=%d body=%s", st, body)
	}
	if app.getConfig().PasswordHash == "evil" {
		t.Fatal("password_hash tampered via /api/config")
	}

	// Status excludes secret hash/salt
	st, _, body = doRawHTTP(t, addr, "GET", "/api/status", "", map[string]string{"Cookie": cookie})
	if st != 200 || strings.Contains(body, "password_hash") || strings.Contains(body, "password_salt") {
		t.Fatalf("status leaked secrets or failed: st=%d body=%s", st, body)
	}

	// WOL mock + preset save
	st, _, body = doRawHTTP(t, addr, "POST", "/api/wol", `{"mac":"11:22:33:44:55:66","name":"PC","save":true}`, map[string]string{"Cookie": cookie})
	if st != 200 || !strings.Contains(body, "11:22:33:44:55:66") {
		t.Fatalf("wol failed: st=%d body=%s", st, body)
	}

	// UU toggle
	st, _, body = doRawHTTP(t, addr, "POST", "/api/uu", `{"enabled":false}`, map[string]string{"Cookie": cookie})
	if st != 200 || !strings.Contains(body, `"enabled":false`) {
		t.Fatalf("uu failed: st=%d body=%s", st, body)
	}

	// Change password revokes old cookie and does not echo token in body
	st, hdrs, body = doRawHTTP(t, addr, "POST", "/api/auth/password", `{"old_password":"mysecretpassword","new_password":"newsecretpassword"}`, map[string]string{"Cookie": cookie})
	if st != 200 || strings.Contains(body, `"token"`) {
		t.Fatalf("change password failed or leaked token: st=%d body=%s", st, body)
	}
	newCookie := strings.SplitN(hdrs["set-cookie"], ";", 2)[0]
	if st, _, _ := doRawHTTP(t, addr, "GET", "/api/status", "", map[string]string{"Cookie": cookie}); st != 401 {
		t.Fatalf("old cookie should be revoked, got %d", st)
	}
	if st, _, _ := doRawHTTP(t, addr, "GET", "/api/status", "", map[string]string{"Cookie": newCookie}); st != 200 {
		t.Fatalf("new cookie should work, got %d", st)
	}

	// Brute-force lockout after 5 failures
	for i := 0; i < 5; i++ {
		if st, _, _ := doRawHTTP(t, addr, "POST", "/api/auth/login", `{"password":"wrongpassword"}`, nil); st != 401 {
			t.Fatalf("fail %d expected 401, got %d", i, st)
		}
	}
	if st, _, _ := doRawHTTP(t, addr, "POST", "/api/auth/login", `{"password":"newsecretpassword"}`, nil); st != 429 {
		t.Fatalf("expected 429 lockout, got %d", st)
	}
}

func sendRawBytes(t *testing.T, addr, req string) (int, map[string]string, string) {
	t.Helper()
	conn, err := net.DialTimeout("tcp4", addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.WriteString(conn, req); err != nil {
		t.Fatal(err)
	}
	status, hdrs, raw, err := readHTTPClientResponse(bufio.NewReaderSize(conn, 4096), 64<<10)
	if err != nil {
		t.Fatal(err)
	}
	return status, hdrs, string(raw)
}

func newTestApp(t *testing.T, mr *mockRunner) (*App, string) {
	t.Helper()
	dir := t.TempDir()
	runDir := t.TempDir()
	cfg := DefaultConfig()
	ab := NewAdblock()
	dnsSrv := NewDNSServer(cfg, ab, nil, false)
	dnsSrv.running.Store(true)
	app := &App{
		configPath: filepath.Join(dir, "config.json"),
		dataDir:    dir,
		runDir:     runDir,
		cfg:        cfg,
		auth:       NewAuthManager(),
		adblock:    ab,
		dns:        dnsSrv,
		dataplane:  NewDataplane(mr),
		sys:        NewSysInspector(mr, dir),
		stopCh:     make(chan struct{}),
		wolFn: func(mac, _ string) (string, []string, error) {
			n, err := normalizeMAC(mac)
			return n, []string{"255.255.255.255:9"}, err
		},
	}
	if err := app.StartHTTP("127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	return app, app.httpLn.Addr().String()
}

func TestSecurityHardeningHTTPAndConcurrency(t *testing.T) {
	mr := &mockRunner{prerout: "-P PREROUTING ACCEPT\n", input: "-P INPUT ACCEPT\n"}
	app, addr := newTestApp(t, mr)
	defer app.CloseHTTP()

	// CSP header present
	st, hdrs, _ := doRawHTTP(t, addr, "GET", "/", "", nil)
	if st != 200 || !strings.Contains(hdrs["content-security-policy"], "default-src 'none'") {
		t.Fatalf("missing CSP header: st=%d hdrs=%v", st, hdrs)
	}

	// P0: Concurrent setup -> strictly one 200, rest 409
	const nSetup = 10
	var wg sync.WaitGroup
	codes := make(chan int, nSetup)
	start := make(chan struct{})
	for i := 0; i < nSetup; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-start
			body := fmt.Sprintf(`{"password":"secretpassword-%d"}`, idx)
			code, _, _ := doRawHTTP(t, addr, "POST", "/api/auth/setup", body, nil)
			codes <- code
		}(i)
	}
	close(start)
	wg.Wait()
	close(codes)
	okCnt, conflictCnt := 0, 0
	for c := range codes {
		switch c {
		case 200:
			okCnt++
		case 409:
			conflictCnt++
		default:
			t.Fatalf("unexpected concurrent setup status %d", c)
		}
	}
	if okCnt != 1 || conflictCnt != nSetup-1 {
		t.Fatalf("concurrent setup expected 1x200 + %dx409, got ok=%d conflict=%d", nSetup-1, okCnt, conflictCnt)
	}

	tok, err := app.auth.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	cookie := sessionCookieName + "=" + tok

	// P0: Concurrent config updates + WOL preset saves (no race / lost presets)
	start2 := make(chan struct{})
	for i := 0; i < 6; i++ {
		wg.Add(2)
		go func(idx int) {
			defer wg.Done()
			<-start2
			b := fmt.Sprintf(`{"mac":"00:11:22:33:44:%02X","name":"pc-%d","save":true}`, idx, idx)
			code, _, resp := doRawHTTP(t, addr, "POST", "/api/wol", b, map[string]string{"Cookie": cookie})
			if code != 200 {
				t.Errorf("wol %d failed: %d %s", idx, code, resp)
			}
		}(i)
		go func(idx int) {
			defer wg.Done()
			<-start2
			b := fmt.Sprintf(`{"block_mode":"%s"}`, map[int]string{0: "zero", 1: "nxdomain"}[idx%2])
			code, _, resp := doRawHTTP(t, addr, "POST", "/api/config", b, map[string]string{"Cookie": cookie})
			if code != 200 {
				t.Errorf("config %d failed: %d %s", idx, code, resp)
			}
		}(i)
	}
	close(start2)
	wg.Wait()
	if got := len(app.getConfig().WOLPresets); got != 6 {
		t.Fatalf("lost WOL preset update: got %d want 6", got)
	}

	// P1: HTTP/1.1 parser boundary checks
	var h64 strings.Builder
	h64.WriteString("GET /api/health HTTP/1.1\r\nHost: " + addr + "\r\n")
	for i := 0; i < 63; i++ {
		fmt.Fprintf(&h64, "X-H%d: 1\r\n", i)
	}
	h64.WriteString("\r\n")
	if code, _, body := sendRawBytes(t, addr, h64.String()); code != 200 {
		t.Fatalf("64 headers should pass, got %d %s", code, body)
	}

	var h65 strings.Builder
	h65.WriteString("GET /api/health HTTP/1.1\r\nHost: " + addr + "\r\n")
	for i := 0; i < 64; i++ {
		fmt.Fprintf(&h65, "X-H%d: 1\r\n", i)
	}
	h65.WriteString("\r\n")
	if code, _, body := sendRawBytes(t, addr, h65.String()); code != 400 || !strings.Contains(body, "too many headers") {
		t.Fatalf("65 headers should fail with too many headers, got %d %s", code, body)
	}

	dupCL := "POST /api/config HTTP/1.1\r\nHost: " + addr + "\r\nCookie: " + cookie + "\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\n{}"
	if code, _, body := sendRawBytes(t, addr, dupCL); code != 400 {
		t.Fatalf("duplicate Content-Length should return 400, got %d %s", code, body)
	}

	teIdentity := "POST /api/config HTTP/1.1\r\nHost: " + addr + "\r\nCookie: " + cookie + "\r\nTransfer-Encoding: identity\r\n\r\n"
	if code, _, body := sendRawBytes(t, addr, teIdentity); code != 400 {
		t.Fatalf("non-empty Transfer-Encoding should return 400, got %d %s", code, body)
	}

	badVer := "GET /api/health HTTP/1.2\r\nHost: " + addr + "\r\n\r\n"
	if code, _, body := sendRawBytes(t, addr, badVer); code != 400 {
		t.Fatalf("HTTP/1.2 should return 400, got %d %s", code, body)
	}

	ver10 := "GET /api/health HTTP/1.0\r\nHost: " + addr + "\r\n\r\n"
	if code, _, body := sendRawBytes(t, addr, ver10); code != 200 {
		t.Fatalf("HTTP/1.0 should return 200, got %d %s", code, body)
	}

	// P1: Same-origin checks (scheme + effective port + Referer)
	originCases := []struct {
		name string
		hdrs map[string]string
		want bool
	}{
		{"same scheme+host+port", map[string]string{"host": "192.168.5.1:9099", "origin": "http://192.168.5.1:9099"}, true},
		{"cross port :80 explicit", map[string]string{"host": "192.168.5.1:9099", "origin": "http://192.168.5.1:80"}, false},
		{"cross port default :80", map[string]string{"host": "192.168.5.1:9099", "origin": "http://192.168.5.1"}, false},
		{"https reverse proxy same host+port", map[string]string{"host": "192.168.5.1:9099", "origin": "https://192.168.5.1:9099"}, true},
		{"https reverse proxy default :443", map[string]string{"host": "router.lan", "origin": "https://router.lan"}, true},
		{"https cross port vs :9099", map[string]string{"host": "192.168.5.1:9099", "origin": "https://192.168.5.1"}, false},
		{"https cross host", map[string]string{"host": "192.168.5.1:9099", "origin": "https://evil.example:9099"}, false},
		{"disallowed scheme ftp", map[string]string{"host": "192.168.5.1:9099", "origin": "ftp://192.168.5.1:9099"}, false},
		{"default :80 match", map[string]string{"host": "192.168.5.1", "origin": "http://192.168.5.1:80"}, true},
		{"referer cross port", map[string]string{"host": "192.168.5.1:9099", "referer": "http://192.168.5.1/admin"}, false},
		{"referer same origin", map[string]string{"host": "192.168.5.1:9099", "referer": "http://192.168.5.1:9099/"}, true},
		{"ipv6 same port", map[string]string{"host": "[::1]:9099", "origin": "http://[::1]:9099"}, true},
		{"ipv6 cross port", map[string]string{"host": "[::1]:9099", "origin": "http://[::1]"}, false},
		{"null origin", map[string]string{"host": "192.168.5.1:9099", "origin": "null"}, false},
	}
	for _, tc := range originCases {
		if got := checkSameOrigin(httpReq{headers: tc.hdrs}); got != tc.want {
			t.Errorf("checkSameOrigin(%s) = %v, want %v", tc.name, got, tc.want)
		}
	}
	// Live HTTP cross-port Origin rejection
	if code, _, _ := doRawHTTP(t, addr, "POST", "/api/config", `{"dns_hijack":false}`, map[string]string{
		"Cookie": cookie, "Origin": "http://127.0.0.1:80",
	}); code != 403 {
		t.Fatalf("expected 403 cross-port Origin block, got %d", code)
	}

	// P2: handleChangePassword shares login rate limit on wrong old_password
	for i := 0; i < 5; i++ {
		if code, _, _ := doRawHTTP(t, addr, "POST", "/api/auth/password", `{"old_password":"wrongoldpass","new_password":"newvalidpass1"}`, map[string]string{"Cookie": cookie}); code != 401 {
			t.Fatalf("change password fail %d expected 401, got %d", i, code)
		}
	}
	if code, _, _ := doRawHTTP(t, addr, "POST", "/api/auth/password", `{"old_password":"wrongoldpass","new_password":"newvalidpass1"}`, map[string]string{"Cookie": cookie}); code != 429 {
		t.Fatalf("expected 429 lockout on change password, got %d", code)
	}

	// P2: AuthManager.failTimes hard cap at 256 keys
	am := NewAuthManager()
	for i := 0; i < 400; i++ {
		am.RecordFail(fmt.Sprintf("10.0.%d.%d", i/256, i%256))
	}
	am.mu.Lock()
	nKeys := len(am.failTimes)
	am.mu.Unlock()
	if nKeys > maxFailKeys {
		t.Fatalf("failTimes exceeded hard cap %d: got %d", maxFailKeys, nKeys)
	}
}

func TestGracefulShutdownDrainsBeforeDataplaneRemove(t *testing.T) {
	entered := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	var mu sync.Mutex
	var events []string
	mr := &mockRunner{
		prerout: "-P PREROUTING ACCEPT\n",
		input:   "-P INPUT ACCEPT\n",
		onRun: func(name string, args []string) {
			cmd := name + " " + strings.Join(args, " ")
			if strings.Contains(cmd, "iptables -t nat -A ZTEPLUS_DNS_REDIR") {
				once.Do(func() {
					close(entered)
					<-release
				})
				mu.Lock()
				events = append(events, "reconcile_redir")
				mu.Unlock()
			}
			if strings.Contains(cmd, "iptables -t nat -X ZTEPLUS_DNS_REDIR") {
				mu.Lock()
				events = append(events, "remove_redir")
				mu.Unlock()
			}
		},
	}
	app, addr := newTestApp(t, mr)
	tok, err := app.auth.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	reqDone := make(chan int, 1)
	go func() {
		code, _, _ := doRawHTTP(t, addr, "POST", "/api/config", `{"dns_hijack":true}`, map[string]string{
			"Cookie": sessionCookieName + "=" + tok,
		})
		reqDone <- code
	}()
	<-entered
	shutDone := make(chan struct{})
	go func() {
		shutdown(app, app.dns, app.dataplane)
		close(shutDone)
	}()
	// Ensure shutdown waits for in-flight HTTP request before removing rules.
	time.Sleep(50 * time.Millisecond)
	mu.Lock()
	premature := len(events) > 0
	mu.Unlock()
	if premature {
		close(release)
		t.Fatalf("dp.Remove ran before in-flight POST /api/config drained: %v", events)
	}
	close(release)
	<-shutDone
	if code := <-reqDone; code != 200 {
		t.Fatalf("in-flight config POST failed: %d", code)
	}
	mu.Lock()
	defer mu.Unlock()
	lastReconcile := -1
	lastRemove := -1
	for i, ev := range events {
		if ev == "reconcile_redir" {
			lastReconcile = i
		}
		if ev == "remove_redir" {
			lastRemove = i
		}
	}
	if lastReconcile < 0 || lastRemove <= lastReconcile {
		t.Fatalf("expected remove_redir strictly after reconcile_redir, got %v", events)
	}
}

func TestSysInspectorCollectConcurrentRaceFree(t *testing.T) {
	mr := &mockRunner{
		onRun: func(name string, _ []string) {
			if name == "sendcmd" {
				time.Sleep(5 * time.Millisecond)
			}
		},
	}
	proc := t.TempDir()
	_ = os.WriteFile(filepath.Join(proc, "uptime"), []byte("100.0 50.0\n"), 0o600)
	_ = os.WriteFile(filepath.Join(proc, "meminfo"), []byte("MemTotal: 262144 kB\nMemAvailable: 120000 kB\n"), 0o600)
	sys := NewSysInspector(mr, t.TempDir())
	sys.procRoot = proc

	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			st := sys.Collect(context.Background())
			if st.Model == "" || st.Firmware == "" {
				t.Errorf("empty identity: %+v", st)
			}
		}()
	}
	wg.Wait()
}

func TestAdblockHardening(t *testing.T) {
	httpsBase := parsedURL{scheme: "https", host: "origin.example.com", port: "443", target: "/lists/ads.txt"}
	// HTTPS -> HTTP downgrade rejected
	if _, err := nextRedirectURL(httpsBase, "origin.example.com", "http://cdn.example.com/ads.txt"); err == nil {
		t.Fatal("expected HTTPS -> HTTP downgrade rejection")
	}
	if _, err := nextRedirectURL(httpsBase, "origin.example.com", "HTTP://cdn.example.com/ads.txt"); err == nil {
		t.Fatal("expected HTTPS -> HTTP uppercase downgrade rejection")
	}
	// Protocol-relative redirect preserves scheme
	got, err := nextRedirectURL(httpsBase, "origin.example.com", "//cdn.example.com/ads.txt")
	if err != nil || got != "https://cdn.example.com/ads.txt" {
		t.Fatalf("protocol-relative https redirect = (%q, %v)", got, err)
	}
	httpBase := parsedURL{scheme: "http", host: "origin.example.com", port: "80", target: "/lists/ads.txt"}
	got, err = nextRedirectURL(httpBase, "origin.example.com", "//cdn.example.com/ads.txt")
	if err != nil || got != "http://cdn.example.com/ads.txt" {
		t.Fatalf("protocol-relative http redirect = (%q, %v)", got, err)
	}
	// Overly long line is drained completely; tail is NOT parsed as a rule
	longLine := strings.Repeat("a", 5000) + " ||victim.example.com^\n0.0.0.0 real-ad.example.com\n"
	rules, err := parseAdblockStream(strings.NewReader(longLine), 100)
	if err != nil {
		t.Fatalf("parseAdblockStream: %v", err)
	}
	if len(rules) != 1 || rules[0] != "real-ad.example.com" {
		t.Fatalf("unexpected rules after long line drain: %v", rules)
	}
	// Concurrent refresh guard
	ab := NewAdblock()
	ab.refreshMu.Lock()
	_, _, err = ab.RefreshFromURL(context.Background(), "https://223.5.5.5/ads.txt", DefaultConfig(), t.TempDir(), nil)
	ab.refreshMu.Unlock()
	if !errors.Is(err, errRefreshInProgress) {
		t.Fatalf("expected errRefreshInProgress, got %v", err)
	}
	// Streaming chunked body > 8 KiB scratch
	bigPayload := bytes.Repeat([]byte("0.0.0.0 ad.example.com\n"), 3000) // ~69 KiB
	chunked := fmt.Sprintf("%x\r\n%s\r\n0\r\n\r\n", len(bigPayload), bigPayload)
	dec, err := readChunkedBody(bufio.NewReader(strings.NewReader(chunked)), 1<<20)
	if err != nil || !bytes.Equal(dec, bigPayload) {
		t.Fatalf("streaming chunked read failed: len=%d err=%v", len(dec), err)
	}
	// Expanded SSRF blacklist + trailing dot + control chars
	for _, s := range []string{
		"64:ff9b::127.0.0.1", "2002:7f00:0001::", "240.0.0.1",
		"192.0.2.1", "198.51.100.5", "203.0.113.9", "255.255.255.255",
	} {
		if !isBlockedSSRFAddr(netip.MustParseAddr(s)) {
			t.Errorf("SSRF failed to block %s", s)
		}
	}
	for _, host := range []string{"localhost.", "LOCALHOST.", "printer.local."} {
		if _, err := resolveSafeIP(context.Background(), host); err == nil {
			t.Errorf("resolveSafeIP failed to block %s", host)
		}
	}
	for _, badURL := range []string{
		"https://example.com/a\x00b",
		"https://example.com/a\x1fb",
		"https://example.com/a\x7fb",
	} {
		if _, err := parseHTTPURL(badURL); err == nil {
			t.Errorf("parseHTTPURL failed to reject %q", badURL)
		}
	}
}

func TestP2ConfigDNSAndJSONFixes(t *testing.T) {
	// Rune-safe WOLPreset.Name truncation (60 Chinese chars -> 48 valid runes)
	cfg := DefaultConfig()
	cfg.WOLPresets = []WOLPreset{{Name: strings.Repeat("书", 60), MAC: "aa:bb:cc:dd:ee:ff"}}
	if err := cfg.Normalize(); err != nil {
		t.Fatalf("Normalize Chinese WOL name: %v", err)
	}
	gotName := cfg.WOLPresets[0].Name
	if len([]rune(gotName)) != 48 || gotName != strings.Repeat("书", 48) {
		t.Fatalf("bad rune truncation: runes=%d bytes=%d", len([]rune(gotName)), len(gotName))
	}

	// Config caps
	tooMany := make([]string, maxListEntries+1)
	for i := range tooMany {
		tooMany[i] = fmt.Sprintf("d%d.example.com", i)
	}
	cWL := DefaultConfig()
	cWL.Whitelist = tooMany
	if err := cWL.Normalize(); err == nil {
		t.Fatal("expected whitelist cap error")
	}
	cBL := DefaultConfig()
	cBL.Blacklist = tooMany
	if err := cBL.Normalize(); err == nil {
		t.Fatal("expected blacklist cap error")
	}
	cHosts := DefaultConfig()
	cHosts.Hosts = make(map[string]string, maxHostEntries+1)
	for i := 0; i <= maxHostEntries; i++ {
		cHosts.Hosts[fmt.Sprintf("h%d.lan", i)] = "192.168.5.10"
	}
	if err := cHosts.Normalize(); err == nil {
		t.Fatal("expected hosts cap error")
	}
	cURL := DefaultConfig()
	cURL.AdblockURL = "https://example.com/" + strings.Repeat("a", maxAdblockURL)
	if err := cURL.Normalize(); err == nil {
		t.Fatal("expected adblock_url length cap error")
	}

	// parseCustomUpstreams rejects loopback / unspecified / localhost & self port
	for _, bad := range []string{"127.0.0.1:53", "[::1]:53", "0.0.0.0:53", "localhost:53", "foo.localhost.:53"} {
		if _, err := parseCustomUpstreams(bad); err == nil {
			t.Errorf("parseCustomUpstreams should reject %q", bad)
		}
	}
	if err := rejectSelfUpstreams([]UpstreamTarget{{Addr: "192.168.5.1:1055"}}, "192.168.5.1:1055"); err == nil {
		t.Fatal("rejectSelfUpstreams should reject self listen_dns address")
	}

	// Non-A/AAAA hosts query falls through without incrementing hostsHits; TC=1 not cached
	udpPC, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer udpPC.Close()
	go func() {
		buf := make([]byte, 1500)
		for {
			n, addr, err := udpPC.ReadFrom(buf)
			if err != nil {
				return
			}
			q, err := parseDNSQuery(buf[:n])
			if err != nil {
				continue
			}
			resp := buildEmptyNoError(buf[:n], q)
			if q.Name == "tc.example.com" {
				resp[2] |= 0x02 // TC=1
			}
			_, _ = udpPC.WriteTo(resp, addr)
		}
	}()
	dcfg := DefaultConfig()
	dcfg.Hosts = map[string]string{"nas.lan": "192.168.5.100"}
	srv := NewDNSServer(dcfg, NewAdblock(), nil, false)
	srv.overrideUpstreams = func() ([]UpstreamTarget, []UpstreamTarget) {
		return []UpstreamTarget{{Addr: udpPC.LocalAddr().String()}}, nil
	}
	srv.HandlePacket(buildDNSQuery(10, "nas.lan", 16), "192.168.5.20") // TXT
	if st := srv.Stats(); st.HostsHits != 0 || st.UDPQueries != 1 {
		t.Fatalf("TXT query for host should fall through without hostsHits: %+v", st)
	}
	// TC=1 response returned by upstream (via mock DoT) must not be cached
	_, caPool, srvCert := makeSelfSignedCAAndServer(t)
	tcDot, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{srvCert}, MinVersion: tls.VersionTLS12})
	if err != nil {
		t.Fatal(err)
	}
	defer tcDot.Close()
	go func() {
		c, err := tcDot.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		var lb [2]byte
		if _, err := io.ReadFull(c, lb[:]); err == nil {
			req := make([]byte, binary.BigEndian.Uint16(lb[:]))
			if _, err := io.ReadFull(c, req); err == nil {
				if q, err := parseDNSQuery(req); err == nil {
					r := buildEmptyNoError(req, q)
					r[2] |= 0x02
					binary.BigEndian.PutUint16(lb[:], uint16(len(r)))
					_, _ = c.Write(lb[:])
					_, _ = c.Write(r)
				}
			}
		}
	}()
	srvTC := NewDNSServer(dcfg, NewAdblock(), caPool, true)
	srvTC.overrideUpstreams = func() ([]UpstreamTarget, []UpstreamTarget) {
		return []UpstreamTarget{{Addr: tcDot.Addr().String(), TLS: true, SNI: "dot.test"}}, nil
	}
	beforeCache := srvTC.Stats().CacheEntries
	srvTC.HandlePacket(buildDNSQuery(12, "tc.example.com", dnsTypeA), "192.168.5.20")
	if srvTC.Stats().CacheEntries != beforeCache {
		t.Fatalf("TC=1 response must not be cached: before=%d after=%d", beforeCache, srvTC.Stats().CacheEntries)
	}
	srv.Close()
	srvTC.Close()

	// JSON surrogate boundary fix: lone low/high surrogate must NOT swallow following \uXXXX
	for raw, want := range map[string]string{
		`{"s":"\uDC00\u0041"}`:       "\uFFFDA",
		`{"s":"\uD83D\u0041"}`:       "\uFFFDA",
		`{"s":"\uDC00\uD83D\uDE00"}`: "\uFFFD😀",
		`{"s":"\uD83D\uDE00"}`:       "😀",
	} {
		obj, err := parseJSONObject([]byte(raw))
		if err != nil {
			t.Fatalf("parseJSONObject(%s): %v", raw, err)
		}
		got, _, _ := jStr(obj, "s")
		if got != want {
			t.Errorf("parseJSONObject(%s) = %q, want %q", raw, got, want)
		}
	}
	if _, err := parseJSONObject([]byte(`{"s":"\uD83D\uZZZZ"}`)); err == nil {
		t.Fatal("expected error for invalid escape after lone high surrogate")
	}
}

func TestForbiddenImports(t *testing.T) {
	forbidden := map[string]bool{
		"net/http":      true,
		"encoding/json": true,
		"regexp":        true,
		"os/exec":       true,
		"compress/gzip": true,
		"html/template": true,
	}
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	checked := 0
	for _, ent := range entries {
		name := ent.Name()
		if ent.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, name, nil, parser.ImportsOnly)
		if err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}
		checked++
		for _, imp := range f.Imports {
			p := strings.Trim(imp.Path.Value, `"`)
			if forbidden[p] {
				t.Errorf("%s imports forbidden package %q", name, p)
			}
		}
	}
	if checked == 0 {
		t.Fatal("no non-test Go files checked")
	}
}

func withTestLogger(t *testing.T, maxSize int64) string {
	t.Helper()
	logPath := filepath.Join(t.TempDir(), "lite.log")
	appLogger.mu.Lock()
	prevPath := appLogger.path
	prevMax := appLogger.maxSize
	prevFile := appLogger.file
	prevSize := appLogger.size
	appLogger.file = nil
	appLogger.mu.Unlock()
	if err := initLogger(logPath, maxSize); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		closeLogger()
		appLogger.mu.Lock()
		appLogger.path = prevPath
		appLogger.maxSize = prevMax
		appLogger.file = prevFile
		appLogger.size = prevSize
		appLogger.mu.Unlock()
	})
	return logPath
}

func TestBoundedLoggerRotation(t *testing.T) {
	logPath := withTestLogger(t, 256)
	for i := 0; i < 20; i++ {
		logMsg("entry %02d payload=%s", i, strings.Repeat("x", 30))
	}
	st, err := os.Stat(logPath)
	if err != nil {
		t.Fatal(err)
	}
	if st.Size() > 256 {
		t.Fatalf("active log exceeded maxSize: %d > 256", st.Size())
	}
	if _, err := os.Stat(logPath + ".1"); err != nil {
		t.Fatalf("expected rotated backup .1: %v", err)
	}
	// Oversized single line is truncated to maxLogLineBytes + header margin.
	logPath2 := withTestLogger(t, maxLiteLogBytes)
	logMsg("big=%s", strings.Repeat("A", 5000))
	data, err := os.ReadFile(logPath2)
	if err != nil {
		t.Fatal(err)
	}
	if len(data) > maxLogLineBytes+100 {
		t.Fatalf("oversized log line not truncated: len=%d", len(data))
	}
}

func TestWorkerPanicRecovery(t *testing.T) {
	logPath := withTestLogger(t, maxLiteLogBytes)

	// 1. DNS UDP & TCP workers recover panic and continue serving.
	var shouldPanic sync.Mutex
	boom := true
	cfg := DefaultConfig()
	srv := NewDNSServer(cfg, NewAdblock(), nil, false)
	srv.overrideUpstreams = func() ([]UpstreamTarget, []UpstreamTarget) {
		shouldPanic.Lock()
		p := boom
		shouldPanic.Unlock()
		if p {
			panic("dns boom")
		}
		return nil, nil
	}
	if err := srv.Start("127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	udpAddr, tcpAddr := srv.LocalAddr()

	// UDP panic query (times out waiting for reply, daemon stays alive)
	uconn, err := net.DialTimeout("udp4", udpAddr, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_ = uconn.SetDeadline(time.Now().Add(150 * time.Millisecond))
	_, _ = uconn.Write(buildDNSQuery(1, "panic-udp.test", dnsTypeA))
	var tmp [64]byte
	_, _ = uconn.Read(tmp[:])
	_ = uconn.Close()

	// TCP panic query (connection closed cleanly by deferred cleanup)
	tconn, err := net.DialTimeout("tcp4", tcpAddr, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_ = tconn.SetDeadline(time.Now().Add(300 * time.Millisecond))
	q := buildDNSQuery(2, "panic-tcp.test", dnsTypeA)
	var lb [2]byte
	binary.BigEndian.PutUint16(lb[:], uint16(len(q)))
	_, _ = tconn.Write(lb[:])
	_, _ = tconn.Write(q)
	_, _ = tconn.Read(tmp[:])
	_ = tconn.Close()

	shouldPanic.Lock()
	boom = false
	shouldPanic.Unlock()
	// Subsequent query succeeds (returns ServFail cleanly because no upstreams).
	if resp, err := queryUDP(udpAddr, buildDNSQuery(3, "after.test", dnsTypeA)); err != nil || resp[3]&0x0F != dnsRcodeServFail {
		t.Fatalf("DNS server did not survive worker panic: err=%v resp=%x", err, resp)
	}

	// 2. HTTP worker recovers panic and continues serving.
	mr := &mockRunner{}
	app, addr := newTestApp(t, mr)
	defer app.CloseHTTP()
	app.wolFn = func(mac, _ string) (string, []string, error) {
		panic("http boom")
	}
	tok, err := app.auth.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	conn, err := net.DialTimeout("tcp4", addr, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_ = conn.SetDeadline(time.Now().Add(500 * time.Millisecond))
	raw := "POST /api/wol HTTP/1.1\r\nHost: " + addr + "\r\nCookie: " + sessionCookieName + "=" + tok + "\r\nContent-Length: 27\r\n\r\n{\"mac\":\"11:22:33:44:55:66\"}"
	_, _ = io.WriteString(conn, raw)
	_, _ = io.ReadAll(conn)
	_ = conn.Close()

	if st, _, _ := doRawHTTP(t, addr, "GET", "/api/health", "", nil); st != 200 {
		t.Fatalf("HTTP server did not survive worker panic: status=%d", st)
	}

	logData, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	logs := string(logData)
	for _, want := range []string{"panic in dns udp worker: dns boom", "panic in dns tcp worker: dns boom", "panic in http worker: http boom"} {
		if !strings.Contains(logs, want) {
			t.Errorf("missing panic log %q in:\n%s", want, logs)
		}
	}
}

type richMockRunner struct {
	mu      sync.Mutex
	cmds    []string
	outputs map[string]string
	errs    map[string]error
}

func (r *richMockRunner) Run(_ context.Context, name string, args ...string) (string, error) {
	key := name + " " + strings.Join(args, " ")
	r.mu.Lock()
	r.cmds = append(r.cmds, key)
	out := r.outputs[key]
	err := r.errs[key]
	r.mu.Unlock()
	return out, err
}

func TestDataplaneZeroFlushLockRetryAndMarkCompat(t *testing.T) {
	logPath := withTestLogger(t, maxLiteLogBytes)

	// 1. Healthy chains including -m tcp / -m udp and ip6tables v1.4.13 "--mark 0x0" -> 0 write ops!
	rm := &richMockRunner{
		outputs: map[string]string{
			"iptables -t filter -S ZTEPLUS_LITE_GUARD": strings.Join([]string{
				"-N ZTEPLUS_LITE_GUARD",
				"-A ZTEPLUS_LITE_GUARD -i lo -j RETURN",
				"-A ZTEPLUS_LITE_GUARD -i br0 -j RETURN",
				"-A ZTEPLUS_LITE_GUARD -p tcp -m tcp --dport 9099 -j DROP",
				"-A ZTEPLUS_LITE_GUARD -p udp -m udp --dport 1055 -j DROP",
				"-A ZTEPLUS_LITE_GUARD -p tcp -m tcp --dport 1055 -j DROP",
			}, "\n"),
			"iptables -t filter -S INPUT": "-P INPUT ACCEPT\n-A INPUT -j ZTEPLUS_LITE_GUARD\n",
			"iptables -t nat -S ZTEPLUS_DNS_REDIR": strings.Join([]string{
				"-N ZTEPLUS_DNS_REDIR",
				"-A ZTEPLUS_DNS_REDIR -m mark ! --mark 0x0/0xffffffff -j RETURN",
				"-A ZTEPLUS_DNS_REDIR -i br0 -p udp -m udp --dport 53 -j REDIRECT --to-ports 1055",
				"-A ZTEPLUS_DNS_REDIR -i br0 -p tcp -m tcp --dport 53 -j REDIRECT --to-ports 1055",
			}, "\n"),
			"iptables -t nat -S PREROUTING": "-P PREROUTING ACCEPT\n-A PREROUTING -j ZTEPLUS_DNS_REDIR\n",
			"ip6tables -t filter -S ZTEPLUS_DNS6_GUARD": strings.Join([]string{
				"-N ZTEPLUS_DNS6_GUARD",
				"-A ZTEPLUS_DNS6_GUARD -m mark ! --mark 0x0 -j RETURN",
				"-A ZTEPLUS_DNS6_GUARD -i br0 -p udp -m udp --dport 53 -j REJECT --reject-with icmp6-port-unreachable",
				"-A ZTEPLUS_DNS6_GUARD -i br0 -p udp -m udp --dport 853 -j REJECT --reject-with icmp6-port-unreachable",
				"-A ZTEPLUS_DNS6_GUARD -i br0 -p tcp -m tcp --dport 53 -j REJECT --reject-with icmp6-port-unreachable",
				"-A ZTEPLUS_DNS6_GUARD -i br0 -p tcp -m tcp --dport 853 -j REJECT --reject-with icmp6-port-unreachable",
			}, "\n"),
			"ip6tables -t filter -S INPUT":   "-P INPUT ACCEPT\n-A INPUT -j ZTEPLUS_DNS6_GUARD\n",
			"ip6tables -t filter -S FORWARD": "-P FORWARD ACCEPT\n-A FORWARD -j ZTEPLUS_DNS6_GUARD\n",
		},
	}
	dp := NewDataplane(rm)
	cfg := DefaultConfig()
	st := dp.Reconcile(context.Background(), cfg)
	if !st.LiteGuardActive || !st.IPv4HijackActive || !st.IPv6GuardActive {
		t.Fatalf("expected all healthy, got %+v", st)
	}
	for _, cmd := range rm.cmds {
		if !strings.Contains(cmd, " -S ") {
			t.Fatalf("healthy reconcile issued write command %q (all=%v)", cmd, rm.cmds)
		}
	}

	// 2. Lock error on ZTEPLUS_LITE_GUARD / ZTEPLUS_DNS_REDIR / ZTEPLUS_DNS6_GUARD -> no flush, no delete, logged once.
	rm.cmds = nil
	lockErr := errors.New("iptables -t filter -S ZTEPLUS_LITE_GUARD: exit 4 (Another app is currently holding the xtables lock)")
	rm.errs = map[string]error{
		"iptables -t filter -S ZTEPLUS_LITE_GUARD":  lockErr,
		"iptables -t nat -S ZTEPLUS_DNS_REDIR":      errors.New("iptables: Resource temporarily unavailable"),
		"ip6tables -t filter -S ZTEPLUS_DNS6_GUARD": errors.New("ip6tables: exit 4 (xtables lock)"),
	}
	dp.Reconcile(context.Background(), cfg)
	dp.Reconcile(context.Background(), cfg) // repeat same error -> must NOT log duplicate line
	for _, cmd := range rm.cmds {
		for _, bad := range []string{" -F ", " -D ", " -X ", " -A ", " -I "} {
			if strings.Contains(cmd, bad) {
				t.Fatalf("lock error triggered destructive command %q", cmd)
			}
		}
	}
	logBytes, _ := os.ReadFile(logPath)
	if cnt := strings.Count(string(logBytes), "dataplane state change:"); cnt != 1 {
		t.Fatalf("expected state change logged exactly once, got %d:\n%s", cnt, string(logBytes))
	}

	// Recover -> logs recovery transition once.
	rm.errs = nil
	dp.Reconcile(context.Background(), cfg)
	logBytes, _ = os.ReadFile(logPath)
	if cnt := strings.Count(string(logBytes), "dataplane state change:"); cnt != 2 {
		t.Fatalf("expected recovery transition logged once (total 2), got %d:\n%s", cnt, string(logBytes))
	}

	// Verify exit 40 is NOT misclassified as lock exit 4.
	if isLockError("iptables", errors.New("iptables: exit 40 (other error)")) {
		t.Fatal("exit 40 falsely matched lock error")
	}
	if !isLockError("iptables", errors.New("iptables -t filter -S X: exit 4 (busy)")) {
		t.Fatal("exit 4 should match lock error")
	}

	// 3. Real OSRunner.Run retries xtables lock (fails twice with exit 4, succeeds on 3rd attempt).
	binDir := t.TempDir()
	cntFile := filepath.Join(binDir, "count")
	script := filepath.Join(binDir, "iptables")
	sh := "#!/bin/sh\n" +
		"c=$(cat '" + cntFile + "' 2>/dev/null || echo 0)\n" +
		"c=$((c+1))\n" +
		"echo \"$c\" > '" + cntFile + "'\n" +
		"if [ \"$c\" -lt 3 ]; then echo 'Another app is currently holding the xtables lock' >&2; exit 4; fi\n" +
		"echo 'ok-attempt-3'\n"
	if err := os.WriteFile(script, []byte(sh), 0o755); err != nil {
		t.Fatal(err)
	}
	out, err := (OSRunner{}).Run(context.Background(), script, "-t", "filter", "-S")
	if err != nil || strings.TrimSpace(out) != "ok-attempt-3" {
		t.Fatalf("OSRunner xtables retry failed: out=%q err=%v", out, err)
	}
}

func TestDNSCacheByteCapDotPoolAndMonotonicBackoff(t *testing.T) {
	// Entry > 4096 bytes rejected.
	c := newDNSCache(2048)
	now := time.Now()
	c.put("too-big", make([]byte, maxCacheEntryBytes+1), 60*time.Second, now)
	if c.size() != 0 || c.bytes() != 0 {
		t.Fatalf("oversized entry should be rejected: size=%d bytes=%d", c.size(), c.bytes())
	}

	// Total bytes strictly capped at maxCacheBytes (1,500,000 B) before hitting entry cap 2048.
	payload := make([]byte, 4000)
	for i := 0; i < 600; i++ {
		c.put(fmt.Sprintf("k%04d.example.com", i), payload, time.Duration(60+i)*time.Second, now)
	}
	if c.bytes() > maxCacheBytes {
		t.Fatalf("cache bytes exceeded cap: %d > %d", c.bytes(), maxCacheBytes)
	}
	if c.size() >= 600 {
		t.Fatalf("expected byte-cap eviction before 600 entries, got size=%d", c.size())
	}

	// Bounded replacement on same key updates byte accounting cleanly.
	k := "dup.example.com"
	c2 := newDNSCache(16)
	c2.put(k, make([]byte, 100), 60*time.Second, now)
	c2.put(k, make([]byte, 50), 60*time.Second, now)
	if want := len(k) + 50; c2.bytes() != want {
		t.Fatalf("replace byte count mismatch: got %d want %d", c2.bytes(), want)
	}

	// dotPool holds up to 3 idle connections per upstream and evicts oldest on 4th.
	pool := newDotPool()
	if pool.sessionCache == nil {
		t.Fatal("expected LRU TLS session cache initialized")
	}
	key := "223.5.5.5:853|dns.alidns.com"
	var conns [4]*tls.Conn
	for i := range conns {
		c1, c2 := net.Pipe()
		defer c1.Close()
		defer c2.Close()
		conns[i] = tls.Client(c1, &tls.Config{ServerName: "dns.alidns.com"})
		pool.put(key, conns[i])
	}
	got1, got2, got3, got4 := pool.take(key), pool.take(key), pool.take(key), pool.take(key)
	if got1 != conns[3] || got2 != conns[2] || got3 != conns[1] || got4 != nil {
		t.Fatalf("unexpected dotPool LIFO/cap behavior: got=[%p %p %p %p]", got1, got2, got3, got4)
	}

	// Monotonic backoff uses offset from bootTime (never unix wall nanos).
	srv := NewDNSServer(DefaultConfig(), NewAdblock(), nil, false)
	srv.dotBackoffUntil.Store(monoNowNano() + int64(5*time.Second))
	if !srv.Stats().DoTBackoff {
		t.Fatal("expected monotonic DoTBackoff=true")
	}
	srv.dotBackoffUntil.Store(monoNowNano() - 1)
	if srv.Stats().DoTBackoff {
		t.Fatal("expected expired monotonic DoTBackoff=false")
	}
}

func TestJSONMaxNodesAndInvalidUTF8(t *testing.T) {
	// [0,0,...] with 8193 elements rejected by maxJSONNodes.
	var sb strings.Builder
	sb.WriteString(`{"a":[`)
	for i := 0; i < maxJSONNodes+1; i++ {
		if i > 0 {
			sb.WriteByte(',')
		}
		sb.WriteByte('0')
	}
	sb.WriteString(`]}`)
	if _, err := parseJSONObject([]byte(sb.String())); err == nil || !strings.Contains(err.Error(), "too many nodes") {
		t.Fatalf("expected maxJSONNodes error, got %v", err)
	}

	// Invalid UTF-8 bytes replaced with \ufffd; valid UTF-8 preserved.
	var w jsonW
	w.s("ok-中文-\xff\xfe-end-\uFFFD")
	got := w.b.String()
	want := "\"ok-中文-\\ufffd\\ufffd-end-\uFFFD\""
	if got != want {
		t.Fatalf("jsonW.s invalid UTF-8 mismatch:\ngot:  %s\nwant: %s", got, want)
	}
}

func TestHTTPWriteDeadlineNotPrematureAndSetupRateLimit(t *testing.T) {
	// Footer text present in ui.html
	if !strings.Contains(string(uiHTML), "版本升级与恢复请使用 ZTEPlus 工具箱") {
		t.Fatal("ui.html missing expected footer text")
	}

	mr := &mockRunner{prerout: "-P PREROUTING ACCEPT\n", input: "-P INPUT ACCEPT\n"}
	prevTimeout := httpWriteTimeout
	httpWriteTimeout = 120 * time.Millisecond
	defer func() { httpWriteTimeout = prevTimeout }()

	app, addr := newTestApp(t, mr)
	defer app.CloseHTTP()

	// Slow handler (220ms > 120ms write timeout) must NOT fail because deadline starts in writeResponse.
	app.wolFn = func(mac, _ string) (string, []string, error) {
		time.Sleep(220 * time.Millisecond)
		n, err := normalizeMAC(mac)
		return n, []string{"255.255.255.255:9"}, err
	}
	tok, err := app.auth.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	if st, _, body := doRawHTTP(t, addr, "POST", "/api/wol", `{"mac":"11:22:33:44:55:66"}`, map[string]string{
		"Cookie": sessionCookieName + "=" + tok,
	}); st != 200 {
		t.Fatalf("slow handler truncated by premature write deadline: st=%d body=%s", st, body)
	}

	// handleSetup rate limiting: 5 bad attempts -> 6th returns 429.
	for i := 0; i < 5; i++ {
		if st, _, _ := doRawHTTP(t, addr, "POST", "/api/auth/setup", `{"password":"short"}`, nil); st != 400 {
			t.Fatalf("setup bad attempt %d expected 400, got %d", i, st)
		}
	}
	if st, _, _ := doRawHTTP(t, addr, "POST", "/api/auth/setup", `{"password":"validlongpassword"}`, nil); st != 429 {
		t.Fatalf("expected 429 rate limit on handleSetup, got %d", st)
	}
}

func TestAdblockStreamHeadersRedirectAndSSRFAllowlist(t *testing.T) {
	// 1. 64 response headers allowed; 65 rejected (endOfHeaders enforced).
	var h64 strings.Builder
	h64.WriteString("HTTP/1.1 200 OK\r\n")
	for i := 0; i < 64; i++ {
		fmt.Fprintf(&h64, "X-H%d: 1\r\n", i)
	}
	h64.WriteString("Content-Length: 2\r\n\r\nok")
	// 64 headers total (63 X-H + Content-Length) + blank line passes:
	var h64Exact strings.Builder
	h64Exact.WriteString("HTTP/1.1 200 OK\r\n")
	for i := 0; i < 63; i++ {
		fmt.Fprintf(&h64Exact, "X-H%d: 1\r\n", i)
	}
	h64Exact.WriteString("Content-Length: 2\r\n\r\nok")
	if st, _, body, err := readHTTPClientResponse(bufio.NewReader(strings.NewReader(h64Exact.String())), 1024); err != nil || st != 200 || string(body) != "ok" {
		t.Fatalf("64 response headers should succeed: st=%d body=%q err=%v", st, body, err)
	}
	// 65 headers fails with "too many headers".
	if _, _, _, err := readHTTPClientResponse(bufio.NewReader(strings.NewReader(h64.String())), 1024); err == nil || !strings.Contains(err.Error(), "too many headers") {
		t.Fatalf("65 response headers should fail with too many headers, got %v", err)
	}

	// 2. Large gzip (> 128 KiB, crosses 64 KiB flush + 32 KiB window) & CRC32 table match stdlib.
	var large bytes.Buffer
	for i := 0; i < 5000; i++ {
		fmt.Fprintf(&large, "0.0.0.0 tracker-%04d.ads.example.com\n", i%250)
	}
	if got, want := crc32IEEE(large.Bytes()), crc32.ChecksumIEEE(large.Bytes()); got != want {
		t.Fatalf("crc32IEEE mismatch: got %#x want %#x", got, want)
	}
	largeGZ := gzipCompress(t, large.Bytes(), gzip.DefaultCompression, "EX", "big.txt", "cm")
	dec, err := gunzipBytes(largeGZ, 1<<20)
	if err != nil || !bytes.Equal(dec, large.Bytes()) {
		t.Fatalf("streaming gunzip >128KiB failed: len=%d err=%v", len(dec), err)
	}

	// 3. SSRF public allowlist.
	for _, s := range []string{
		"192.0.0.1", "224.0.0.1", "2001::1", "2001:db8::1", "2001:2::1",
		"100::1", "fec0::1", "fe80::1%eth0", "2606:4700:4700::1111%eth0",
	} {
		if !isBlockedSSRFAddr(netip.MustParseAddr(s)) {
			t.Errorf("SSRF allowlist failed to block %s", s)
		}
	}
	for _, s := range []string{"223.5.5.5", "1.12.12.12", "2606:4700:4700::1111"} {
		if isBlockedSSRFAddr(netip.MustParseAddr(s)) {
			t.Errorf("SSRF allowlist falsely blocked %s", s)
		}
	}

	// 4. 2-hop redirect (302 -> 307 -> 200 gzip) streamed via .feed.raw / .feed.dec and cleaned up.
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				line, err := readLimitedLine(bufio.NewReader(c), 1024)
				if err != nil {
					return
				}
				switch {
				case strings.Contains(line, "GET /hop0 "):
					_, _ = io.WriteString(c, "HTTP/1.1 302 Found\r\nLocation: /hop1\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
				case strings.Contains(line, "GET /hop1 "):
					_, _ = io.WriteString(c, "HTTP/1.1 307 Temporary Redirect\r\nLocation: /final\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
				case strings.Contains(line, "GET /final "):
					gz := gzipCompress(t, []byte("||redir-ok.example.com^\n0.0.0.0 ads2.example.com\n"), gzip.DefaultCompression, "", "", "")
					fmt.Fprintf(c, "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: %d\r\nConnection: close\r\n\r\n", len(gz))
					_, _ = c.Write(gz)
				case strings.Contains(line, "GET /loop"):
					var idx int
					fmt.Sscanf(line, "GET /loop%d ", &idx)
					fmt.Fprintf(c, "HTTP/1.1 302 Found\r\nLocation: /loop%d\r\nContent-Length: 0\r\nConnection: close\r\n\r\n", idx+1)
				}
			}(conn)
		}
	}()

	runDir := t.TempDir()
	ab := NewAdblock()
	cfg := DefaultConfig()
	localResolve := func(context.Context, string) (netip.Addr, error) {
		return netip.MustParseAddr("127.0.0.1"), nil
	}
	baseURL := "http://" + ln.Addr().String()
	nRules, _, err := ab.refreshFromURLWith(context.Background(), baseURL+"/hop0", cfg, runDir, nil, localResolve, nil)
	if err != nil || nRules != 2 {
		t.Fatalf("2-hop gzip redirect refresh failed: n=%d err=%v", nRules, err)
	}
	if blocked, _ := ab.Match("sub.redir-ok.example.com"); !blocked {
		t.Fatal("expected rule from 2-hop gzip feed to match")
	}
	for _, tmpName := range []string{".feed.raw", ".feed.dec"} {
		if _, err := os.Stat(filepath.Join(runDir, tmpName)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("expected temp file %s removed, err=%v", tmpName, err)
		}
	}
	// 5-hop redirect exhausts redirectsLeft=4.
	if _, _, err := ab.refreshFromURLWith(context.Background(), baseURL+"/loop0", cfg, runDir, nil, localResolve, nil); err == nil {
		t.Fatal("expected 5-hop redirect to fail")
	}
}

func TestPasswordPBKDF2LegacyAndConfigNoopWrite(t *testing.T) {
	saltHex, hashStr, err := HashPassword("strongpass123")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(hashStr, "pbkdf2-sha256$32768$") {
		t.Fatalf("expected PBKDF2-SHA256 format, got %q", hashStr)
	}
	if !VerifyPassword(saltHex, hashStr, "strongpass123") {
		t.Fatal("PBKDF2 VerifyPassword failed")
	}
	if VerifyPassword(saltHex, hashStr, "wrongpass123") {
		t.Fatal("PBKDF2 VerifyPassword accepted wrong password")
	}
	// Tampered iteration count rejected.
	if VerifyPassword(saltHex, strings.Replace(hashStr, "$32768$", "$999999999$", 1), "strongpass123") {
		t.Fatal("expected absurd iteration count rejected")
	}

	// Legacy 4,096-round unprefixed hex SHA-256 remains 100% compatible.
	legacySalt := []byte("0123456789abcdef")
	legacySaltHex := hex.EncodeToString(legacySalt)
	h := sha256.New()
	h.Write(legacySalt)
	h.Write([]byte{':'})
	h.Write([]byte("oldpassword1"))
	sum := h.Sum(nil)
	for i := 1; i < 4096; i++ {
		h.Reset()
		h.Write(sum)
		h.Write(legacySalt)
		sum = h.Sum(sum[:0])
	}
	legacyHashHex := hex.EncodeToString(sum)
	if !VerifyPassword(legacySaltHex, legacyHashHex, "oldpassword1") {
		t.Fatal("legacy 4096-round hash verification failed")
	}
	if VerifyPassword(legacySaltHex, legacyHashHex, "wrongoldpass") {
		t.Fatal("legacy hash accepted wrong password")
	}

	// SaveConfigAtomic skips rewriting identical bytes & cleanupTempFiles removes stale .config.tmp.*.
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	cfg := DefaultConfig()
	if err := SaveConfigAtomic(cfgPath, cfg); err != nil {
		t.Fatal(err)
	}
	past := time.Now().Add(-10 * time.Second).Truncate(time.Second)
	if err := os.Chtimes(cfgPath, past, past); err != nil {
		t.Fatal(err)
	}
	if err := SaveConfigAtomic(cfgPath, cfg); err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if !st.ModTime().Equal(past) {
		t.Fatalf("SaveConfigAtomic rewrote unchanged file: mtime=%v want=%v", st.ModTime(), past)
	}
	stale := filepath.Join(dir, ".config.tmp.12345")
	_ = os.WriteFile(stale, []byte("tmp"), 0o600)
	cleanupTempFiles(dir, ".config.tmp.")
	if _, err := os.Stat(stale); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected stale temp file removed, err=%v", err)
	}
}

func TestSysInspectorOnceDefaultAndUUCache(t *testing.T) {
	// Default fallback model is "ZTE Router".
	proc := t.TempDir()
	mr := &mockRunner{uuVal: "1"}
	sys := NewSysInspector(mr, t.TempDir())
	sys.procRoot = proc
	st := sys.Collect(context.Background())
	if st.Model != "ZTE Router" {
		t.Fatalf("expected default fallback model 'ZTE Router', got %q", st.Model)
	}

	// Concurrent first Collect calls invoke sendcmd DevInfo exactly once & never see "unknown".
	var devCalls int
	var mu sync.Mutex
	rm := &richMockRunner{
		outputs: map[string]string{
			"sendcmd 1 DB p DevInfo": `<DM name="ModelName" val="ZXHN-TEST"/><DM name="SoftwareVer" val="V9.9"/>`,
			"sendcmd 1 DB p QDCfg":   `<DM name="QdUUplugindEnable" val="1"/>`,
		},
	}
	sys2 := NewSysInspector(&countingRunner{inner: rm, devCalls: &devCalls, mu: &mu, delay: 15 * time.Millisecond}, t.TempDir())
	sys2.procRoot = proc
	var wg sync.WaitGroup
	for i := 0; i < 12; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			s := sys2.Collect(context.Background())
			if s.Firmware != "V9.9" || s.Model != "ZXHN-TEST" {
				t.Errorf("saw incomplete identity: %+v", s)
			}
		}()
	}
	wg.Wait()
	if devCalls != 1 {
		t.Fatalf("expected DevInfo probed once, got %d", devCalls)
	}

	// UUStatus caches for 30s; SetUUEnabled invalidates cache immediately.
	rm.cmds = nil
	u1 := sys2.UUStatus(context.Background())
	u2 := sys2.UUStatus(context.Background())
	if !u1.Enabled || !u2.Enabled {
		t.Fatalf("unexpected UUStatus: %+v %+v", u1, u2)
	}
	qdCount := 0
	for _, cmd := range rm.cmds {
		if cmd == "sendcmd 1 DB p QDCfg" {
			qdCount++
		}
	}
	if qdCount != 1 {
		t.Fatalf("expected UUStatus cached (1 QDCfg query), got %d (%v)", qdCount, rm.cmds)
	}
	rm.outputs["sendcmd 1 DB p QDCfg"] = `<DM name="QdUUplugindEnable" val="0"/>`
	u3, err := sys2.SetUUEnabled(context.Background(), false)
	if err != nil || u3.Enabled {
		t.Fatalf("SetUUEnabled failed to invalidate cache: u3=%+v err=%v", u3, err)
	}
}

type countingRunner struct {
	inner    CmdRunner
	devCalls *int
	mu       *sync.Mutex
	delay    time.Duration
}

func (c *countingRunner) Run(ctx context.Context, name string, args ...string) (string, error) {
	if name == "sendcmd" && len(args) == 4 && args[3] == "DevInfo" {
		time.Sleep(c.delay)
		c.mu.Lock()
		*c.devCalls++
		c.mu.Unlock()
	}
	return c.inner.Run(ctx, name, args...)
}

func TestVersionMatchesVersionFile(t *testing.T) {
	raw, err := os.ReadFile("VERSION")
	if err != nil {
		t.Fatalf("read VERSION: %v", err)
	}
	fileVer := strings.TrimSuffix(strings.TrimSuffix(string(raw), "\n"), "\r")
	if fileVer == "" || strings.ContainsAny(fileVer, "\r\n \t") {
		t.Fatalf("VERSION must contain a single non-empty version token, got %q", string(raw))
	}
	core, pre, hasPre := strings.Cut(fileVer, "-")
	coreParts := strings.Split(core, ".")
	if len(coreParts) != 3 {
		t.Fatalf("VERSION core %q must have 3 dot-separated numeric parts", core)
	}
	for _, p := range coreParts {
		if p == "" {
			t.Fatalf("VERSION core %q has empty numeric part", core)
		}
		for i := 0; i < len(p); i++ {
			if p[i] < '0' || p[i] > '9' {
				t.Fatalf("VERSION core %q contains non-digit %q", core, p[i])
			}
		}
	}
	if hasPre {
		if pre == "" {
			t.Fatalf("VERSION %q has empty prerelease suffix", fileVer)
		}
		for i := 0; i < len(pre); i++ {
			ch := pre[i]
			ok := (ch >= '0' && ch <= '9') || (ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') || ch == '.' || ch == '-'
			if !ok {
				t.Fatalf("VERSION prerelease %q contains invalid char %q", pre, ch)
			}
		}
	}
	if Version != fileVer {
		t.Fatalf("config.go default Version=%q != VERSION file %q", Version, fileVer)
	}
}

func TestCPUAffinityHelpersAndSystemFields(t *testing.T) {
	online, maxProcs, _ := unlockAllCPUs()
	if online <= 0 || maxProcs <= 0 {
		t.Fatalf("unexpected unlockAllCPUs result: online=%d maxProcs=%d", online, maxProcs)
	}

	cases := map[string]int{
		"":        0,
		"0":       1,
		"0-1":     2,
		"0,2-3":   3,
		"0-1,1-2": 3,
		"bad,5":   1,
	}
	for raw, want := range cases {
		if got := parseCPUList(raw); got != want {
			t.Errorf("parseCPUList(%q) = %d, want %d", raw, got, want)
		}
	}

	// applyGOMAXPROCS respects explicit GOMAXPROCS env var and clamps to min(online, 2).
	prev := runtime.GOMAXPROCS(1)
	defer runtime.GOMAXPROCS(prev)
	t.Setenv("GOMAXPROCS", "")
	if got := applyGOMAXPROCS(4); got != 2 {
		t.Fatalf("applyGOMAXPROCS(4) with unset env = %d, want 2", got)
	}
	runtime.GOMAXPROCS(1)
	t.Setenv("GOMAXPROCS", "1")
	if got := applyGOMAXPROCS(4); got != 1 {
		t.Fatalf("applyGOMAXPROCS(4) with GOMAXPROCS=1 = %d, want 1", got)
	}

	procDir := t.TempDir()
	sysDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(procDir, "self"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(procDir, "self", "status"), []byte("VmRSS:\t4096 kB\nVmSize:\t12345 kB\nCpus_allowed_list:\t0-1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(sysDir, "devices", "system", "cpu"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sysDir, "devices", "system", "cpu", "online"), []byte("0-1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	insp := NewSysInspector(&mockRunner{}, t.TempDir())
	insp.procRoot = procDir
	insp.sysRoot = sysDir
	st := insp.Collect(context.Background())
	if st.CPUsAllowed != "0-1" || st.CPUOnline != 2 {
		t.Fatalf("unexpected CPU fields: allowed=%q online=%d", st.CPUsAllowed, st.CPUOnline)
	}
}

func TestSplitDNSValidationMatchingAndCacheIsolation(t *testing.T) {
	cfg := DefaultConfig()
	cfg.ListenDNS = "192.0.2.1:1055"
	cfg.SplitDNS = []SplitDNSRule{
		{Domain: ".LAN.Home.", Upstream: "192.168.6.2"},
		{Domain: "corp.internal", Upstream: "10.0.0.2:53"},
		{Domain: "nas.local", Upstream: "172.16.1.2:53"},
		{Domain: "dot.internal", Upstream: "192.168.6.2:853#dns.internal"},
		{Domain: "v6.internal", Upstream: "fd00::2"},
		{Domain: "LAN.HOME", Upstream: "192.168.6.9:53"}, // duplicate overrides and stays sorted
	}
	if err := cfg.Normalize(); err != nil {
		t.Fatalf("Normalize valid split_dns failed: %v", err)
	}
	if len(cfg.SplitDNS) != 5 {
		t.Fatalf("expected 5 deduplicated rules, got %+v", cfg.SplitDNS)
	}
	wantMap := map[string]string{
		"lan.home":      "192.168.6.9:53",
		"corp.internal": "10.0.0.2:53",
		"nas.local":     "172.16.1.2:53",
		"dot.internal":  "192.168.6.2:853#dns.internal",
		"v6.internal":   "[fd00::2]:53",
	}
	for _, r := range cfg.SplitDNS {
		if wantMap[r.Domain] != r.Upstream {
			t.Fatalf("rule %s = %q, want %q", r.Domain, r.Upstream, wantMap[r.Domain])
		}
	}

	// JSON round-trip
	rawCfg := marshalConfigFile(cfg)
	cfgPath := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(cfgPath, rawCfg, 0o600); err != nil {
		t.Fatal(err)
	}
	reloaded, err := LoadConfig(cfgPath)
	if err != nil || len(reloaded.SplitDNS) != 5 {
		t.Fatalf("LoadConfig split_dns round-trip failed: err=%v got=%+v", err, reloaded.SplitDNS)
	}

	// Negative validation cases
	tooMany := make([]SplitDNSRule, maxSplitDNSEntries+1)
	for i := range tooMany {
		tooMany[i] = SplitDNSRule{Domain: fmt.Sprintf("d%d.lan", i), Upstream: "192.168.6.2:53"}
	}
	for name, rules := range map[string][]SplitDNSRule{
		"loopback v4":  {{Domain: "a.lan", Upstream: "127.0.0.1:53"}},
		"loopback v6":  {{Domain: "a.lan", Upstream: "[::1]:53"}},
		"unspecified":  {{Domain: "a.lan", Upstream: "0.0.0.0:53"}},
		"multicast":    {{Domain: "a.lan", Upstream: "224.0.0.1:53"}},
		"self listen":  {{Domain: "a.lan", Upstream: "192.0.2.1:1055"}},
		"empty domain": {{Domain: "...", Upstream: "192.168.6.2:53"}},
		"comma list":   {{Domain: "a.lan", Upstream: "192.168.6.2:53,192.168.6.3:53"}},
		"empty sni":    {{Domain: "a.lan", Upstream: "192.168.6.2:853#"}},
		"too many":     tooMany,
	} {
		bad := DefaultConfig()
		bad.ListenDNS = "192.0.2.1:1055"
		bad.SplitDNS = rules
		if err := bad.Normalize(); err == nil {
			t.Errorf("expected error for split_dns case %q", name)
		}
	}

	// Longest suffix match verification
	tbl := map[string]UpstreamTarget{
		"openai.com":     {Addr: "192.168.6.2:53"},
		"api.openai.com": {Addr: "192.168.6.3:53"},
	}
	if u, ok := matchSplitDNSLocked(tbl, "v1.api.openai.com"); !ok || u.Addr != "192.168.6.3:53" {
		t.Fatalf("expected api.openai.com match, got %+v ok=%v", u, ok)
	}
	if u, ok := matchSplitDNSLocked(tbl, "chat.openai.com"); !ok || u.Addr != "192.168.6.2:53" {
		t.Fatalf("expected openai.com match, got %+v ok=%v", u, ok)
	}
	if _, ok := matchSplitDNSLocked(tbl, "notopenai.com"); ok {
		t.Fatal("notopenai.com must not match openai.com")
	}

	// Live mock UDP servers: default upstream returns 198.51.100.1, split returns 198.51.100.2.
	startMockUDP := func(ip netip.Addr) (*net.UDPConn, string) {
		pc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
		if err != nil {
			t.Fatal(err)
		}
		go func() {
			buf := make([]byte, 512)
			for {
				n, ra, err := pc.ReadFromUDP(buf)
				if err != nil {
					return
				}
				q, err := parseDNSQuery(buf[:n])
				if err != nil {
					continue
				}
				_, _ = pc.WriteToUDP(buildIPResponse(buf[:n], q, ip, 60), ra)
			}
		}()
		t.Cleanup(func() { _ = pc.Close() })
		return pc, pc.LocalAddr().String()
	}
	_, defAddr := startMockUDP(netip.MustParseAddr("198.51.100.1"))
	_, splitAddr := startMockUDP(netip.MustParseAddr("198.51.100.2"))

	ad := NewAdblock()
	srvCfg := DefaultConfig()
	srvCfg.Hosts = map[string]string{"host.openai.com": "192.168.5.9"}
	srvCfg.Blacklist = []string{"ads.openai.com"}
	srvCfg.Whitelist = []string{"ok.ads.openai.com"}
	if _, _, err := ad.Reload(srvCfg, t.TempDir(), t.TempDir()); err != nil {
		t.Fatal(err)
	}
	srv := NewDNSServer(srvCfg, ad, nil, false)
	srv.overrideUpstreams = func() ([]UpstreamTarget, []UpstreamTarget) {
		return []UpstreamTarget{{Addr: defAddr}}, nil
	}
	srv.cfgMu.Lock()
	srv.splitDNS = map[string]UpstreamTarget{
		"openai.com": {Addr: splitAddr},
	}
	srv.cfgMu.Unlock()

	extractIP := func(pkt []byte) string {
		if len(pkt) < 4 {
			return ""
		}
		return net.IP(pkt[len(pkt)-4:]).String()
	}

	// Precedence 1: LAN Hosts beats Split-DNS
	if ip := extractIP(srv.HandlePacket(buildDNSQuery(1, "host.openai.com", dnsTypeA), "192.168.5.2")); ip != "192.168.5.9" {
		t.Fatalf("hosts should beat split-dns, got %s", ip)
	}
	// Precedence 2: Adblock beats Split-DNS
	if ip := extractIP(srv.HandlePacket(buildDNSQuery(2, "ads.openai.com", dnsTypeA), "192.168.5.2")); ip != "0.0.0.0" {
		t.Fatalf("adblock should beat split-dns, got %s", ip)
	}
	// Whitelist protects domain so it falls through to Split-DNS
	if ip := extractIP(srv.HandlePacket(buildDNSQuery(3, "ok.ads.openai.com", dnsTypeA), "192.168.5.2")); ip != "198.51.100.2" {
		t.Fatalf("whitelisted domain should route to split-dns, got %s", ip)
	}
	// Cache isolation: default answer cached for other.example, split answer cached separately for api.openai.com.
	if ip := extractIP(srv.HandlePacket(buildDNSQuery(4, "other.example", dnsTypeA), "192.168.5.2")); ip != "198.51.100.1" {
		t.Fatalf("default domain got %s", ip)
	}
	// Seed default cache entry for api.openai.com and ensure split-DNS does NOT reuse default cache.
	srv.cache.put("api.openai.com|"+string([]byte{0, byte(dnsTypeA), 0, byte(dnsClassIN)}),
		buildIPResponse(buildDNSQuery(99, "api.openai.com", dnsTypeA), dnsQuestion{ID: 99, Name: "api.openai.com", QType: dnsTypeA, QClass: dnsClassIN, RawEnd: len(buildDNSQuery(99, "api.openai.com", dnsTypeA))}, netip.MustParseAddr("198.51.100.1"), 60),
		60*time.Second, time.Now())
	if ip := extractIP(srv.HandlePacket(buildDNSQuery(5, "api.openai.com", dnsTypeA), "192.168.5.2")); ip != "198.51.100.2" {
		t.Fatalf("split-dns leaked default cache entry, got %s", ip)
	}
	// Second query hits split-DNS cache.
	if ip := extractIP(srv.HandlePacket(buildDNSQuery(6, "api.openai.com", dnsTypeA), "192.168.5.2")); ip != "198.51.100.2" {
		t.Fatalf("split-dns cached query got %s", ip)
	}
	st := srv.Stats()
	if st.SplitDNSHits != 3 || st.CacheHits != 1 {
		t.Fatalf("unexpected split stats: %+v", st)
	}

	// Split-DNS error returns SERVFAIL without falling back to default upstream.
	deadConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	deadAddr := deadConn.LocalAddr().String()
	_ = deadConn.Close()
	srv.cfgMu.Lock()
	srv.splitDNS["dead.internal"] = UpstreamTarget{Addr: deadAddr}
	srv.cfgMu.Unlock()
	errResp := srv.HandlePacket(buildDNSQuery(7, "a.dead.internal", dnsTypeA), "192.168.5.2")
	if len(errResp) < dnsHeaderLen || errResp[3]&0x0F != dnsRcodeServFail {
		t.Fatalf("expected SERVFAIL on split-dns failure, got rcode=%d", errResp[3]&0x0F)
	}
}

func TestBypassMACsDataplaneAndARPClients(t *testing.T) {
	// 1. Config normalization & validation
	cfg := DefaultConfig()
	cfg.BypassMACs = []string{"bb-cc-dd-ee-ff-02", "aa:bb:cc:dd:ee:01", "AA:BB:CC:DD:EE:01"}
	if err := cfg.Normalize(); err != nil {
		t.Fatalf("Normalize bypass_macs: %v", err)
	}
	if len(cfg.BypassMACs) != 2 || cfg.BypassMACs[0] != "AA:BB:CC:DD:EE:01" || cfg.BypassMACs[1] != "BB:CC:DD:EE:FF:02" {
		t.Fatalf("bypass_macs not normalized/sorted/deduped: %v", cfg.BypassMACs)
	}
	tooManyMACs := make([]string, maxBypassMACs+1)
	for i := range tooManyMACs {
		tooManyMACs[i] = fmt.Sprintf("02:00:00:00:00:%02X", i+1)
	}
	for name, macs := range map[string][]string{
		"invalid":   {"not-a-mac"},
		"zero":      {"00:00:00:00:00:00"},
		"broadcast": {"ff:ff:ff:ff:ff:ff"},
		"too many":  tooManyMACs,
	} {
		bad := DefaultConfig()
		bad.BypassMACs = macs
		if err := bad.Normalize(); err == nil {
			t.Errorf("expected error for bypass_macs case %q", name)
		}
	}

	// 2. Dataplane generates MAC RETURN right after markReturnRule, and v1.4.13 lowercase output -> 0 flushes!
	rm := &richMockRunner{
		outputs: map[string]string{
			"iptables -t filter -S ZTEPLUS_LITE_GUARD": strings.Join([]string{
				"-N ZTEPLUS_LITE_GUARD",
				"-A ZTEPLUS_LITE_GUARD -i lo -j RETURN",
				"-A ZTEPLUS_LITE_GUARD -i br0 -j RETURN",
				"-A ZTEPLUS_LITE_GUARD -p tcp -m tcp --dport 9099 -j DROP",
				"-A ZTEPLUS_LITE_GUARD -p udp -m udp --dport 1055 -j DROP",
				"-A ZTEPLUS_LITE_GUARD -p tcp -m tcp --dport 1055 -j DROP",
			}, "\n"),
			"iptables -t filter -S INPUT": "-P INPUT ACCEPT\n-A INPUT -j ZTEPLUS_LITE_GUARD\n",
			"iptables -t nat -S ZTEPLUS_DNS_REDIR": strings.Join([]string{
				"-N ZTEPLUS_DNS_REDIR",
				"-A ZTEPLUS_DNS_REDIR -m mark ! --mark 0x0/0xffffffff -j RETURN",
				"-A ZTEPLUS_DNS_REDIR -m mac --mac-source aa:bb:cc:dd:ee:01 -j RETURN",
				"-A ZTEPLUS_DNS_REDIR -m mac --mac-source bb:cc:dd:ee:ff:02 -j RETURN",
				"-A ZTEPLUS_DNS_REDIR -i br0 -p udp -m udp --dport 53 -j REDIRECT --to-ports 1055",
				"-A ZTEPLUS_DNS_REDIR -i br0 -p tcp -m tcp --dport 53 -j REDIRECT --to-ports 1055",
			}, "\n"),
			"iptables -t nat -S PREROUTING": "-P PREROUTING ACCEPT\n-A PREROUTING -j ZTEPLUS_DNS_REDIR\n",
			"ip6tables -t filter -S ZTEPLUS_DNS6_GUARD": strings.Join([]string{
				"-N ZTEPLUS_DNS6_GUARD",
				"-A ZTEPLUS_DNS6_GUARD -m mark ! --mark 0x0 -j RETURN",
				"-A ZTEPLUS_DNS6_GUARD -m mac --mac-source aa:bb:cc:dd:ee:01 -j RETURN",
				"-A ZTEPLUS_DNS6_GUARD -m mac --mac-source bb:cc:dd:ee:ff:02 -j RETURN",
				"-A ZTEPLUS_DNS6_GUARD -i br0 -p udp -m udp --dport 53 -j REJECT --reject-with icmp6-port-unreachable",
				"-A ZTEPLUS_DNS6_GUARD -i br0 -p udp -m udp --dport 853 -j REJECT --reject-with icmp6-port-unreachable",
				"-A ZTEPLUS_DNS6_GUARD -i br0 -p tcp -m tcp --dport 53 -j REJECT --reject-with icmp6-port-unreachable",
				"-A ZTEPLUS_DNS6_GUARD -i br0 -p tcp -m tcp --dport 853 -j REJECT --reject-with icmp6-port-unreachable",
			}, "\n"),
			"ip6tables -t filter -S INPUT":   "-P INPUT ACCEPT\n-A INPUT -j ZTEPLUS_DNS6_GUARD\n",
			"ip6tables -t filter -S FORWARD": "-P FORWARD ACCEPT\n-A FORWARD -j ZTEPLUS_DNS6_GUARD\n",
		},
	}
	dp := NewDataplane(rm)
	st := dp.Reconcile(context.Background(), cfg)
	if !st.IPv4HijackActive || !st.IPv6GuardActive {
		t.Fatalf("expected active with bypass MACs, got %+v", st)
	}
	for _, cmd := range rm.cmds {
		if !strings.Contains(cmd, " -S ") {
			t.Fatalf("healthy bypass_macs reconcile issued write command %q", cmd)
		}
	}

	// Verify fresh rule insertion order: markReturnRule -> bypass MACs -> REDIRECT/REJECT
	rm2 := &richMockRunner{
		outputs: map[string]string{},
		errs: map[string]error{
			"iptables -t nat -S ZTEPLUS_DNS_REDIR":      errors.New("No chain"),
			"ip6tables -t filter -S ZTEPLUS_DNS6_GUARD": errors.New("No chain"),
		},
	}
	dp2 := NewDataplane(rm2)
	cfgOne := DefaultConfig()
	cfgOne.BypassMACs = []string{"aa:bb:cc:dd:ee:01"}
	dp2.Reconcile(context.Background(), cfgOne)
	findRuleIdx := func(prefix string) int {
		for i, c := range rm2.cmds {
			if strings.Contains(c, prefix) {
				return i
			}
		}
		return -1
	}
	v4Mark := findRuleIdx("nat -A ZTEPLUS_DNS_REDIR -m mark")
	v4MAC := findRuleIdx("nat -A ZTEPLUS_DNS_REDIR -m mac --mac-source AA:BB:CC:DD:EE:01 -j RETURN")
	v4Redir := findRuleIdx("nat -A ZTEPLUS_DNS_REDIR -i br0 -p udp")
	if v4Mark < 0 || v4MAC <= v4Mark || v4Redir <= v4MAC {
		t.Fatalf("unexpected v4 rule order mark=%d mac=%d redir=%d cmds=%v", v4Mark, v4MAC, v4Redir, rm2.cmds)
	}
	v6Mark := findRuleIdx("filter -A ZTEPLUS_DNS6_GUARD -m mark")
	v6MAC := findRuleIdx("filter -A ZTEPLUS_DNS6_GUARD -m mac --mac-source AA:BB:CC:DD:EE:01 -j RETURN")
	v6Rej := findRuleIdx("filter -A ZTEPLUS_DNS6_GUARD -i br0 -p udp")
	if v6Mark < 0 || v6MAC <= v6Mark || v6Rej <= v6MAC {
		t.Fatalf("unexpected v6 rule order mark=%d mac=%d rej=%d cmds=%v", v6Mark, v6MAC, v6Rej, rm2.cmds)
	}

	// 3. /proc/net/arp + DHCP leases parsing and caching
	procDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(procDir, "net"), 0o755); err != nil {
		t.Fatal(err)
	}
	arp := strings.Join([]string{
		"IP address       HW type     Flags       HW address            Mask     Device",
		"192.168.5.10     0x1         0x2         aa:bb:cc:dd:ee:01     *        br0",
		"192.168.5.2      0x1         0x2         bb:cc:dd:ee:ff:02     *        br0",
		"192.168.5.3      0x1         0x0         00:00:00:00:00:00     *        br0",
		"192.168.5.4      0x1         0x2         00:00:00:00:00:00     *        br0",
		"10.0.0.2         0x1         0x2         cc:dd:ee:ff:00:03     *        wan0",
	}, "\n") + "\n"
	if err := os.WriteFile(filepath.Join(procDir, "net", "arp"), []byte(arp), 0o644); err != nil {
		t.Fatal(err)
	}
	leaseFile := filepath.Join(t.TempDir(), "dhcp.leases")
	binLease := filepath.Join(t.TempDir(), "udhcpd.leases")
	_ = os.WriteFile(leaseFile, []byte("1700000000 bb:cc:dd:ee:ff:02 192.168.5.2 OpenWrt-Side *\n1700000000 aa:bb:cc:dd:ee:01 192.168.5.10 * *\n"), 0o644)
	_ = os.WriteFile(binLease, []byte{0x00, 0x01, 0x02, 'b', 'a', 'd'}, 0o644)
	insp := NewSysInspector(&mockRunner{}, t.TempDir())
	insp.procRoot = procDir
	insp.leasePaths = []string{leaseFile, binLease}

	clients := insp.ListClients("br0", []string{"bb:cc:dd:ee:ff:02"})
	if len(clients) != 2 {
		t.Fatalf("expected 2 LAN clients, got %+v", clients)
	}
	if clients[0].IP != "192.168.5.2" || clients[0].MAC != "BB:CC:DD:EE:FF:02" || clients[0].Hostname != "OpenWrt-Side" || !clients[0].Bypassed {
		t.Fatalf("unexpected client[0]: %+v", clients[0])
	}
	if clients[1].IP != "192.168.5.10" || clients[1].Hostname != "" || clients[1].Bypassed {
		t.Fatalf("unexpected client[1]: %+v", clients[1])
	}
	// Cached list updates bypassed flag immediately without re-reading /proc/net/arp.
	_ = os.Remove(filepath.Join(procDir, "net", "arp"))
	clients2 := insp.ListClients("br0", []string{"AA:BB:CC:DD:EE:01"})
	if len(clients2) != 2 || clients2[0].Bypassed || !clients2[1].Bypassed {
		t.Fatalf("expected cached clients with updated bypass flags, got %+v", clients2)
	}
}

func TestAdblockRefreshHoursNormalizationAndScheduler(t *testing.T) {
	for _, h := range []int{0, 6, 12, 24, 72} {
		c := DefaultConfig()
		c.AdblockRefreshHours = h
		if err := c.Normalize(); err != nil {
			t.Fatalf("expected hours=%d valid, got %v", h, err)
		}
	}
	for _, h := range []int{-6, 1, 5, 48, 168} {
		c := DefaultConfig()
		c.AdblockRefreshHours = h
		if err := c.Normalize(); err == nil {
			t.Errorf("expected hours=%d rejected", h)
		}
	}

	logPath := withTestLogger(t, maxLiteLogBytes)
	dir := t.TempDir()
	cfg := DefaultConfig()
	cfg.AdblockEnabled = true
	cfg.AdblockURL = "https://example.com/ads.txt"
	cfg.AdblockRefreshHours = 0 // off initially

	var calls atomic.Int32
	calledCh := make(chan struct{}, 8)
	app := &App{
		configPath:         filepath.Join(dir, "config.json"),
		dataDir:            dir,
		runDir:             dir,
		cfg:                cfg,
		auth:               NewAuthManager(),
		adblock:            NewAdblock(),
		dataplane:          NewDataplane(&mockRunner{}),
		sys:                NewSysInspector(&mockRunner{}, dir),
		stopCh:             make(chan struct{}),
		refreshWakeCh:      make(chan struct{}, 1),
		adblockRefreshUnit: 5 * time.Millisecond,
		adblockRefreshFn: func(ctx context.Context, url string, c Config) (int, int, error) {
			n := calls.Add(1)
			calledCh <- struct{}{}
			if n == 2 {
				return 0, 0, errors.New("mock upstream timeout")
			}
			return 123, 4567, nil
		},
	}
	app.StartAdblockScheduler()
	defer app.CloseHTTP()

	time.Sleep(50 * time.Millisecond)
	if calls.Load() != 0 {
		t.Fatalf("expected 0 calls when adblock_refresh_hours=0, got %d", calls.Load())
	}

	// Enable 6 * 5ms = 30ms period and wake scheduler.
	cfg.AdblockRefreshHours = 6
	app.setConfig(cfg)
	app.wakeAdblockScheduler()

	for i := 0; i < 2; i++ {
		select {
		case <-calledCh:
		case <-time.After(1 * time.Second):
			t.Fatalf("timed out waiting for scheduled refresh #%d", i+1)
		}
	}
	// Wait for the scheduler goroutine to log the 2nd refresh before CloseHTTP closes stopCh.
	deadline := time.Now().Add(1 * time.Second)
	for time.Now().Before(deadline) {
		if lb, err := os.ReadFile(logPath); err == nil && strings.Contains(string(lb), "keeping previous rules") {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	// Disable again and verify shutdown is clean.
	cfg.AdblockRefreshHours = 0
	app.setConfig(cfg)
	app.wakeAdblockScheduler()
	app.CloseHTTP()

	logBytes, _ := os.ReadFile(logPath)
	if !strings.Contains(string(logBytes), "adblock auto-refresh ok: 123 rules") {
		t.Fatalf("expected ok refresh log, got:\n%s", string(logBytes))
	}
	if !strings.Contains(string(logBytes), "keeping previous rules") {
		t.Fatalf("expected failure keep-previous log, got:\n%s", string(logBytes))
	}
}

func TestStatusEndpointIncludesNewFields(t *testing.T) {
	dir := t.TempDir()
	procDir := t.TempDir()
	sysDir := t.TempDir()
	_ = os.MkdirAll(filepath.Join(procDir, "self"), 0o755)
	_ = os.MkdirAll(filepath.Join(procDir, "net"), 0o755)
	_ = os.MkdirAll(filepath.Join(sysDir, "devices", "system", "cpu"), 0o755)
	_ = os.WriteFile(filepath.Join(procDir, "self", "status"), []byte("VmRSS:\t2048 kB\nCpus_allowed_list:\t0-1\n"), 0o644)
	_ = os.WriteFile(filepath.Join(procDir, "net", "arp"), []byte("IP address HW type Flags HW address Mask Device\n192.168.5.9 0x1 0x2 aa:bb:cc:dd:ee:11 * br0\n"), 0o644)
	_ = os.WriteFile(filepath.Join(sysDir, "devices", "system", "cpu", "online"), []byte("0-1\n"), 0o644)

	cfg := DefaultConfig()
	cfg.SplitDNS = []SplitDNSRule{{Domain: "lan.home", Upstream: "192.168.6.2:53"}}
	cfg.BypassMACs = []string{"AA:BB:CC:DD:EE:11"}
	cfg.AdblockRefreshHours = 12
	_ = cfg.Normalize()

	insp := NewSysInspector(&mockRunner{}, dir)
	insp.procRoot = procDir
	insp.sysRoot = sysDir
	insp.leasePaths = nil

	app := &App{
		configPath: filepath.Join(dir, "config.json"),
		dataDir:    dir,
		runDir:     dir,
		cfg:        cfg,
		auth:       NewAuthManager(),
		adblock:    NewAdblock(),
		dns:        NewDNSServer(cfg, NewAdblock(), nil, false),
		dataplane:  NewDataplane(&mockRunner{}),
		sys:        insp,
		stopCh:     make(chan struct{}),
	}
	var buf bytes.Buffer
	app.handleStatus(&buf)
	raw := buf.String()
	for _, want := range []string{
		`"cpus_allowed":"0-1"`,
		`"cpu_online":2`,
		`"max_rules_cap":`,
		`"cache_size_cap":`,
		`"traffic":{"iface":"",`,
		`"split_dns_hits":0`,
		`"doh_queries":0`,
		`"paused_active":false,"paused_count":0`,
		`"adblock_refresh_hours":12`,
		`"split_dns":[{"domain":"lan.home","upstream":"192.168.6.2:53"}]`,
		`"bypass_macs":["AA:BB:CC:DD:EE:11"]`,
		`"paused_macs":[]`,
		`"id":"alidns-doh"`,
		`"id":"dnspod-doh"`,
		`"clients":[{"ip":"192.168.5.9","mac":"AA:BB:CC:DD:EE:11","hostname":"","bypassed":true,"paused":false}]`,
	} {
		if !strings.Contains(raw, want) {
			t.Fatalf("/api/status missing %s\nfull=%s", want, raw)
		}
	}
}

func buildCNAMEThenAResponse(req []byte, q dnsQuestion, cnameTarget string, ip netip.Addr, ttl uint32) []byte {
	resp := buildBaseResponse(req, q, dnsRcodeOK, 2)
	// Answer 1: CNAME
	var cnameRdata []byte
	for _, lbl := range strings.Split(cnameTarget, ".") {
		cnameRdata = append(cnameRdata, byte(len(lbl)))
		cnameRdata = append(cnameRdata, lbl...)
	}
	cnameRdata = append(cnameRdata, 0)
	ans1 := make([]byte, 12+len(cnameRdata))
	ans1[0], ans1[1] = 0xC0, 0x0C
	binary.BigEndian.PutUint16(ans1[2:4], 5) // CNAME
	binary.BigEndian.PutUint16(ans1[4:6], dnsClassIN)
	binary.BigEndian.PutUint32(ans1[6:10], ttl)
	binary.BigEndian.PutUint16(ans1[10:12], uint16(len(cnameRdata)))
	copy(ans1[12:], cnameRdata)
	cnameOff := len(resp) + 12
	resp = append(resp, ans1...)
	// Answer 2: A record pointing to CNAME target offset
	a4 := ip.As4()
	ans2 := make([]byte, 16)
	ans2[0], ans2[1] = 0xC0|byte(cnameOff>>8), byte(cnameOff)
	binary.BigEndian.PutUint16(ans2[2:4], dnsTypeA)
	binary.BigEndian.PutUint16(ans2[4:6], dnsClassIN)
	binary.BigEndian.PutUint32(ans2[6:10], ttl)
	binary.BigEndian.PutUint16(ans2[10:12], 4)
	copy(ans2[12:], a4[:])
	return append(resp, ans2...)
}

func TestDNSResolveRealIPv4BypassesAdblockAndHosts(t *testing.T) {
	_, caPool, srvCert := makeSelfSignedCAAndServer(t)
	dotLn, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{srvCert}, MinVersion: tls.VersionTLS12})
	if err != nil {
		t.Fatal(err)
	}
	defer dotLn.Close()
	go func() {
		for {
			c, err := dotLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				for {
					var lb [2]byte
					if _, err := io.ReadFull(conn, lb[:]); err != nil {
						return
					}
					req := make([]byte, binary.BigEndian.Uint16(lb[:]))
					if _, err := io.ReadFull(conn, req); err != nil {
						return
					}
					q, err := parseDNSQuery(req)
					if err != nil {
						return
					}
					var resp []byte
					switch q.Name {
					case "fake.example.com":
						resp = buildIPResponse(req, q, netip.MustParseAddr("198.18.0.5"), 60)
					default:
						resp = buildCNAMEThenAResponse(req, q, "edge.cdn.example.net", netip.MustParseAddr("93.184.216.34"), 300)
					}
					binary.BigEndian.PutUint16(lb[:], uint16(len(resp)))
					_, _ = conn.Write(lb[:])
					_, _ = conn.Write(resp)
				}
			}(c)
		}
	}()

	cfg := DefaultConfig()
	cfg.Hosts = map[string]string{"cdn.example.com": "192.168.5.99"}
	ab := NewAdblock()
	ab.SetListsOnly(true, nil, []string{"blocked.example.com"})
	dnsSrv := NewDNSServer(cfg, ab, caPool, true)
	dnsSrv.overrideUpstreams = func() ([]UpstreamTarget, []UpstreamTarget) {
		return []UpstreamTarget{{Addr: dotLn.Addr().String(), TLS: true, SNI: "dot.test"}}, nil
	}
	defer dnsSrv.Close()

	// Normal HandlePacket hits Adblock / Hosts.
	firstIP := func(pkt []byte) string {
		ip, err := parseFirstIPv4Answer(pkt)
		if err != nil {
			return ""
		}
		return ip.String()
	}
	if got := firstIP(dnsSrv.HandlePacket(buildDNSQuery(2, "blocked.example.com", dnsTypeA), "192.168.5.2")); got != "0.0.0.0" {
		t.Fatalf("expected adblock sinkhole, got %q", got)
	}
	if got := firstIP(dnsSrv.HandlePacket(buildDNSQuery(3, "cdn.example.com", dnsTypeA), "192.168.5.2")); got != "192.168.5.99" {
		t.Fatalf("expected hosts override, got %q", got)
	}

	// ResolveRealIPv4 bypasses Adblock, Hosts, and dnsCache, skipping CNAME.
	for _, dom := range []string{"github.com", "blocked.example.com", "cdn.example.com"} {
		ip, err := dnsSrv.ResolveRealIPv4(context.Background(), dom)
		if err != nil || ip != netip.MustParseAddr("93.184.216.34") {
			t.Fatalf("ResolveRealIPv4(%q) = (%v, %v), want 93.184.216.34", dom, ip, err)
		}
	}
	if dnsSrv.cache.size() != 0 {
		t.Fatalf("ResolveRealIPv4 must not pollute dnsCache, got size=%d", dnsSrv.cache.size())
	}

	// resolveSafeIPWithReal enforces SSRF rejection on benchmarking IP returned by upstream.
	if _, err := resolveSafeIPWithReal(context.Background(), "fake.example.com", dnsSrv.ResolveRealIPv4, ""); err == nil {
		t.Fatal("expected SSRF rejection for 198.18.0.5")
	}

	// Adblock refresh succeeds via ResolveRealIPv4 + custom dialer.
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				line, _ := readLimitedLine(bufio.NewReader(conn), 1024)
				if strings.Contains(line, "/slow") {
					_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Length: 10000\r\nConnection: close\r\n\r\nabc")
					time.Sleep(5 * time.Second)
					return
				}
				body := "DOMAIN-SUFFIX,ad.test,REJECT\nDOMAIN-SUFFIX,proxy.test,PROXY\n"
				fmt.Fprintf(conn, "HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(body), body)
			}(c)
		}
	}()
	var dialedIP string
	mockDial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		dialedIP = addr
		return (&net.Dialer{}).DialContext(ctx, network, ln.Addr().String())
	}
	abRun := t.TempDir()
	ab.SetRealResolver(dnsSrv.ResolveRealIPv4)
	nAd, _, err := ab.refreshFromURLWith(context.Background(), "http://github.com/ads.txt", cfg, abRun, nil, func(ctx context.Context, h string) (netip.Addr, error) {
		return resolveSafeIPWithReal(ctx, h, dnsSrv.ResolveRealIPv4, "")
	}, mockDial)
	if err != nil || nAd != 1 || dialedIP != "93.184.216.34:80" {
		t.Fatalf("adblock refresh via ResolveRealIPv4: n=%d dialed=%q err=%v", nAd, dialedIP, err)
	}
	if blocked, _ := ab.Match("ad.test"); !blocked {
		t.Fatal("expected ad.test blocked")
	}
	if blocked, _ := ab.Match("proxy.test"); blocked {
		t.Fatal("PROXY rule must not bleed into adblock")
	}

	// Slow read aborts promptly on ctx cancel (no 5s hang).
	ctxSlow, cancelSlow := context.WithTimeout(context.Background(), 120*time.Millisecond)
	defer cancelSlow()
	start := time.Now()
	var sink bytes.Buffer
	_, _, err = fetchURLToWriter(ctxSlow, "http://github.com/slow", "test", 4096, nil, 0, &sink, func(context.Context, string) (netip.Addr, error) {
		return netip.MustParseAddr("93.184.216.34"), nil
	}, mockDial)
	if err == nil || time.Since(start) > time.Second {
		t.Fatalf("fetchURLToWriter did not abort promptly on ctx cancel: err=%v elapsed=%v", err, time.Since(start))
	}
}

func TestDNSUDPFallbackCapAndBackoffClear(t *testing.T) {
	// UDP fallback cache TTL capped at 30s; AllowUDPFallbk change clears cache & backoff.
	udpPC, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer udpPC.Close()
	go func() {
		buf := make([]byte, 512)
		for {
			n, addr, err := udpPC.ReadFrom(buf)
			if err != nil {
				return
			}
			q, err := parseDNSQuery(buf[:n])
			if err != nil {
				continue
			}
			_, _ = udpPC.WriteTo(buildIPResponse(buf[:n], q, netip.MustParseAddr("8.8.8.8"), 600), addr)
		}
	}()
	cfg2 := DefaultConfig()
	srv2 := NewDNSServer(cfg2, NewAdblock(), nil, false)
	defer srv2.Close()
	srv2.overrideUpstreams = func() ([]UpstreamTarget, []UpstreamTarget) {
		return []UpstreamTarget{{Addr: "127.0.0.1:1", TLS: true, SNI: "dead.test"}},
			[]UpstreamTarget{{Addr: udpPC.LocalAddr().String()}}
	}
	srv2.HandlePacket(buildDNSQuery(1, "cap.example.com", dnsTypeA), "192.168.5.2")
	srv2.cache.mu.Lock()
	var gotDur time.Duration
	for _, ent := range srv2.cache.items {
		gotDur = ent.expires.Sub(ent.storedAt)
	}
	srv2.cache.mu.Unlock()
	if gotDur != 30*time.Second {
		t.Fatalf("UDP fallback cache TTL = %v, want 30s", gotDur)
	}
	if !srv2.Stats().DoTBackoff {
		t.Fatal("expected DoTBackoff=true")
	}
	cfg2.AllowUDPFallbk = false
	srv2.ApplyConfig(cfg2)
	if srv2.Stats().DoTBackoff || srv2.Stats().CacheEntries != 0 {
		t.Fatalf("ApplyConfig AllowUDPFallbk change did not clear cache/backoff: %+v", srv2.Stats())
	}
}

func TestDataplaneEnsureJumpClampAndClosed(t *testing.T) {
	// 1. ensureJumpAtTop clamps insertion position after removing stale duplicate.
	mr3 := &mockRunner{prerout: "-P PREROUTING ACCEPT\n-A PREROUTING -j ZTEPLUS_DNS_REDIR\n"}
	dp3 := NewDataplane(mr3)
	if err := dp3.ensureJumpAtTop(context.Background(), "iptables", "nat", "PREROUTING", chainDNSRedir, 2); err != nil {
		t.Fatal(err)
	}
	mr3.cmds = nil
	mr3.prerout = "-P PREROUTING ACCEPT\n-A PREROUTING -j ZTEPLUS_DNS_REDIR\n-A PREROUTING -j ZTEPLUS_DNS_REDIR\n"
	if err := dp3.ensureJumpAtTop(context.Background(), "iptables", "nat", "PREROUTING", chainDNSRedir, 2); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(mr3.cmds, "\n"), "-I PREROUTING 1 -j ZTEPLUS_DNS_REDIR") {
		t.Fatalf("expected clamped insert at position 1, got %v", mr3.cmds)
	}
	mr3.cmds = nil
	mr3.prerout = "-P PREROUTING ACCEPT\n-A PREROUTING -j OTHER_A\n-A PREROUTING -j OTHER_B\n-A PREROUTING -j ZTEPLUS_DNS_REDIR\n"
	if err := dp3.ensureJumpAtTop(context.Background(), "iptables", "nat", "PREROUTING", chainDNSRedir, 2); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(mr3.cmds, "\n"), "-I PREROUTING 2 -j ZTEPLUS_DNS_REDIR") {
		t.Fatalf("expected insert at position 2, got %v", mr3.cmds)
	}

	// 2. After Remove(), Reconcile() is a no-op.
	cfg := DefaultConfig()
	dp3.Remove(context.Background())
	mr3.cmds = nil
	dp3.Reconcile(context.Background(), cfg)
	if len(mr3.cmds) != 0 {
		t.Fatalf("Reconcile ran after Remove(): %v", mr3.cmds)
	}
}

func TestAdblockCosmeticRulesAndActionIsolation(t *testing.T) {
	// Cosmetic/element-hiding rules must be rejected BEFORE '#' stripping.
	for _, line := range []string{
		"youtube.com##ytd-ad",
		"example.com#@#div.banner",
		"example.com#?#div:has(a)",
		"example.com#$#abort-on-property-read",
		"example.com#%#//scriptlet",
		"0.0.0.0 ads.example.com#nospace",
	} {
		if got, ok := parseAdblockLine(line); ok {
			t.Errorf("parseAdblockLine(%q) = (%q, true), want rejected", line, got)
		}
	}
	// Whitespace-preceded '#' comment works.
	for _, line := range []string{
		"0.0.0.0 ads.example.com # space comment",
		"0.0.0.0 ads.example.com\t#tab comment",
	} {
		if got, ok := parseAdblockLine(line); !ok || got != "ads.example.com" {
			t.Errorf("parseAdblockLine(%q) = (%q, %v), want ads.example.com", line, got, ok)
		}
	}

	mixed := strings.Join([]string{
		"youtube.com##ytd-ad",
		"plain.example.com",
		"0.0.0.0 hosts-ad.example.com",
		"||abp-ad.example.com^",
		"+.plus.example.com",
		"DOMAIN-SUFFIX,reject-rule.example.com,REJECT",
		"DOMAIN-SUFFIX,proxy-rule.example.com,PROXY",
		"DOMAIN-SUFFIX,direct-rule.example.com,DIRECT",
		"DOMAIN,exact-proxy.example.com,PROXY",
		"DOMAIN,exact-reject.example.com,REJECT",
	}, "\n")
	adRules, err := parseAdblockStream(strings.NewReader(mixed), 100)
	if err != nil {
		t.Fatal(err)
	}
	wantAd := "abp-ad.example.com,exact-reject.example.com,hosts-ad.example.com,plain.example.com,plus.example.com,reject-rule.example.com"
	if strings.Join(adRules, ",") != wantAd {
		t.Fatalf("adblock mode rules = %v, want %s", adRules, wantAd)
	}
}

func TestHTTPHealthExportRedactionAndSaveFailure(t *testing.T) {
	dir := t.TempDir()
	runDir := t.TempDir()
	cfg := DefaultConfig()
	cfg.AdblockURL = "https://u:p@cdn.example.com/ads.txt?secret=ADSECRET#frag"
	cfg.CustomUpstream = "192.0.2.1,https://dns.example.com/PRIMARY?key=TOKEN"
	cfg.SplitDNS = []SplitDNSRule{{Domain: "example.org", Upstream: "https://split.example.com/SPLIT#frag"}}
	dnsSrv := NewDNSServer(cfg, NewAdblock(), nil, false)
	app := &App{
		configPath: filepath.Join(dir, "config.json"),
		dataDir:    dir,
		runDir:     runDir,
		cfg:        cfg,
		auth:       NewAuthManager(),
		adblock:    NewAdblock(),
		dns:        dnsSrv,
		dataplane:  NewDataplane(&mockRunner{}),
		sys:        NewSysInspector(&mockRunner{}, dir),
		stopCh:     make(chan struct{}),
	}
	if err := app.StartHTTP("127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	defer app.CloseHTTP()
	addr := app.httpLn.Addr().String()
	tok, _ := app.auth.NewSession()
	hdr := map[string]string{"Cookie": sessionCookieName + "=" + tok}

	// 1. GET /api/health returns valid JSON.
	if st, _, body := doRawHTTP(t, addr, "GET", "/api/health", "", nil); st != 200 || !strings.Contains(body, `"ok":true`) {
		t.Fatalf("/api/health = (%d, %s)", st, body)
	}

	// 2. GET /api/config/export strips query/userinfo/fragment from adblock_url.
	st, _, exp := doRawHTTP(t, addr, "GET", "/api/config/export", "", hdr)
	if st != 200 {
		t.Fatalf("export = %d", st)
	}
	for _, canary := range []string{"ADSECRET", "u:p@", "#frag", "PRIMARY", "TOKEN", "SPLIT"} {
		if strings.Contains(exp, canary) {
			t.Fatalf("export leaked %q:\n%s", canary, exp)
		}
	}
	if !strings.Contains(exp, `"adblock_url":"https://cdn.example.com/ads.txt"`) {
		t.Fatalf("export missing redacted adblock_url:\n%s", exp)
	}

	if !strings.Contains(exp, "192.0.2.1,https://dns.example.com/[redacted]") ||
		!strings.Contains(exp, "https://split.example.com/[redacted]") {
		t.Fatalf("unexpected exported upstreams: %s", exp)
	}
	if app.getConfig().SplitDNS[0].Upstream != "https://split.example.com/SPLIT#frag" {
		t.Fatal("export modified live split DNS rule")
	}

	// 3. Removed proxy API endpoints return 404.
	for _, ep := range []string{"/api/proxy/import", "/api/proxy/select", "/api/proxy/test", "/api/proxy/domains/refresh"} {
		if st, _, _ := doRawHTTP(t, addr, "POST", ep, `{}`, hdr); st != 404 {
			t.Fatalf("%s returned %d, want 404", ep, st)
		}
	}

	// 4. handleSaveConfig returns 500 when SaveConfigAtomic fails.
	cleanCfg := app.getConfig()
	cleanCfg.AdblockURL = "https://cdn.example.com/ads.txt"
	app.setConfig(cleanCfg)
	app.configPath = t.TempDir() // directory path causes rename/write error
	if st, _, _ := doRawHTTP(t, addr, "POST", "/api/config", `{"block_mode":"nxdomain"}`, hdr); st != 500 {
		t.Fatalf("save config write failure = %d, want 500", st)
	}
}

func TestBuildEpochUnixJSONBoundsShutdownOrderAndDHCPSHostInfo(t *testing.T) {
	// 1. BuildEpochUnix parsing & safe fallback.
	origStr := BuildEpochUnix
	defer func() { BuildEpochUnix = origStr }()
	BuildEpochUnix = "1800000000"
	if got := buildEpoch(); got != 1800000000 {
		t.Fatalf("buildEpoch valid = %d", got)
	}
	for _, bad := range []string{"", "notanumber", "-1", "0"} {
		BuildEpochUnix = bad
		if got := buildEpoch(); got != 1767225600 {
			t.Fatalf("buildEpoch(%q) = %d, want fallback 1767225600", bad, got)
		}
	}

	// 2. JSON 32-bit int bounds check.
	obj, err := parseJSONObject([]byte(`{"cache_size":9999999999}`))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := jInt(obj, "cache_size"); err == nil {
		t.Fatal("jInt should reject overflow beyond int32")
	}
	c := DefaultConfig()
	if err := applyConfigObj(&c, obj, false); err == nil {
		t.Fatal("applyConfigObj should reject overflow beyond int32")
	}

	// 3. Shutdown order: CloseHTTP -> dp.Remove -> dnsSrv.Close (dnsSrv still running during dp.Remove).
	var mu sync.Mutex
	var order []string
	var dnsRunningDuringRemove bool
	cfg := DefaultConfig()
	dnsSrv := NewDNSServer(cfg, NewAdblock(), nil, false)
	dnsSrv.running.Store(true)
	mr := &mockRunner{
		onRun: func(name string, args []string) {
			cmd := name + " " + strings.Join(args, " ")
			if strings.Contains(cmd, "iptables -t filter -X ZTEPLUS_LITE_GUARD") {
				mu.Lock()
				order = append(order, "dp_remove")
				dnsRunningDuringRemove = dnsSrv.running.Load()
				mu.Unlock()
			}
		},
	}
	app, _ := newTestApp(t, mr)
	app.dns = dnsSrv
	shutdown(app, dnsSrv, app.dataplane)
	if !dnsRunningDuringRemove {
		t.Fatal("dnsSrv was closed BEFORE dp.Remove completed (DNS blackhole bug)")
	}
	if dnsSrv.running.Load() {
		t.Fatal("dnsSrv should be closed after shutdown")
	}

	// 4. DHCPSHostInfo fallback populates hostnames & oversized lease file skipped.
	procDir := t.TempDir()
	_ = os.MkdirAll(filepath.Join(procDir, "net"), 0o755)
	arp := "IP address HW type Flags HW address Mask Device\n192.168.5.50 0x1 0x2 aa:bb:cc:dd:ee:50 * br0\n"
	_ = os.WriteFile(filepath.Join(procDir, "net", "arp"), []byte(arp), 0o644)
	bigLease := filepath.Join(t.TempDir(), "huge.leases")
	_ = os.WriteFile(bigLease, bytes.Repeat([]byte("x"), (256<<10)+100), 0o644)
	byMAC, byIP := readLeaseHostnames([]string{bigLease})
	if len(byMAC) != 0 || len(byIP) != 0 {
		t.Fatal("oversized lease file should be skipped")
	}
	rm := &richMockRunner{
		outputs: map[string]string{
			"sendcmd 1 DB p DHCPSHostInfo": `<Tbl name="DHCPSHostInfo"><Row No="0"><DM name="HostName" val="ZTE-Phone"/><DM name="MACAddr" val="aa:bb:cc:dd:ee:50"/><DM name="IPAddr" val="192.168.5.50"/></Row></Tbl>`,
		},
	}
	insp := NewSysInspector(rm, t.TempDir())
	insp.procRoot = procDir
	insp.leasePaths = []string{bigLease}
	cls := insp.ListClients("br0", nil)
	if len(cls) != 1 || cls[0].Hostname != "ZTE-Phone" {
		t.Fatalf("expected DHCPSHostInfo hostname ZTE-Phone, got %+v", cls)
	}

	// 5. UI asset sanity: <= 32 KiB, no innerHTML, no inline handlers.
	if total := len(uiHTML) + len(appJS) + len(appCSS); total > 32*1024 {
		t.Fatalf("total UI assets exceed 32 KiB: %d", total)
	}
	if strings.Contains(string(appJS), "innerHTML") {
		t.Fatal("app.js must not use innerHTML")
	}
}

func TestConfigFlashFloorGuard(t *testing.T) {
	origStat := statFreeBytesFn
	defer func() { statFreeBytesFn = origStat }()

	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	cfg := DefaultConfig()
	if err := cfg.Normalize(); err != nil {
		t.Fatal(err)
	}
	need := int64(len(marshalConfigFile(cfg)))
	if need <= 0 {
		t.Fatalf("unexpected encoded config size: %d", need)
	}

	assertNoTempFiles := func() {
		t.Helper()
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		for _, ent := range entries {
			if strings.HasPrefix(ent.Name(), ".config.tmp.") {
				t.Fatalf("leaked temp file: %s", ent.Name())
			}
		}
	}

	// Raw floor exact (without reserving pending write size) must fail.
	statFreeBytesFn = func(string) (int64, error) { return FlashFloorBytes, nil }
	if err := SaveConfigAtomic(cfgPath, cfg); !errors.Is(err, ErrInsufficientFlash) {
		t.Fatalf("raw floor exact: got %v, want ErrInsufficientFlash", err)
	}
	if _, err := os.Stat(cfgPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("config file should not be created below floor: %v", err)
	}
	assertNoTempFiles()

	// Boundary - 1 (free - pending = FlashFloorBytes - 1) must fail.
	statFreeBytesFn = func(string) (int64, error) { return FlashFloorBytes + need - 1, nil }
	if err := SaveConfigAtomic(cfgPath, cfg); !errors.Is(err, ErrInsufficientFlash) {
		t.Fatalf("boundary-1: got %v, want ErrInsufficientFlash", err)
	}
	if _, err := os.Stat(cfgPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("config file should not be created at boundary-1: %v", err)
	}
	assertNoTempFiles()

	// Stat error must fail closed without creating files.
	statErr := errors.New("statfs io error")
	statFreeBytesFn = func(string) (int64, error) { return 0, statErr }
	if err := SaveConfigAtomic(cfgPath, cfg); !errors.Is(err, statErr) {
		t.Fatalf("stat error: got %v, want %v", err, statErr)
	}
	if _, err := os.Stat(cfgPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("config file should not be created on stat error: %v", err)
	}
	assertNoTempFiles()

	// Exact boundary (free - pending == FlashFloorBytes) must succeed.
	statFreeBytesFn = func(string) (int64, error) { return FlashFloorBytes + need, nil }
	if err := SaveConfigAtomic(cfgPath, cfg); err != nil {
		t.Fatalf("exact boundary failed: %v", err)
	}
	assertNoTempFiles()

	// Boundary + 1 must succeed and overwrite cleanly.
	cfg.BlockMode = "nxdomain"
	need2 := int64(len(marshalConfigFile(cfg)))
	statFreeBytesFn = func(string) (int64, error) { return FlashFloorBytes + need2 + 1, nil }
	if err := SaveConfigAtomic(cfgPath, cfg); err != nil {
		t.Fatalf("boundary+1 failed: %v", err)
	}
	origBytes, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	assertNoTempFiles()

	// Concurrent flash drop between temp write and rename must abort and preserve original file.
	var calls int
	statFreeBytesFn = func(string) (int64, error) {
		calls++
		if calls == 1 {
			return FlashFloorBytes + 1024*1024, nil
		}
		return FlashFloorBytes - 1, nil
	}
	cfg.BlockMode = "zero"
	if err := SaveConfigAtomic(cfgPath, cfg); !errors.Is(err, ErrInsufficientFlash) {
		t.Fatalf("pre-rename drop: got %v, want ErrInsufficientFlash", err)
	}
	afterBytes, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(origBytes, afterBytes) {
		t.Fatal("original config changed after aborted pre-rename commit")
	}
	assertNoTempFiles()

	// HTTP POST /api/config must return 500 without mutating memory or invoking dataplane when flash floor fails.
	mr := &mockRunner{}
	app, addr := newTestApp(t, mr)
	defer app.CloseHTTP()
	tok, err := app.auth.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	hdr := map[string]string{"Cookie": sessionCookieName + "=" + tok}
	statFreeBytesFn = func(string) (int64, error) { return FlashFloorBytes - 1, nil }
	st, _, body := doRawHTTP(t, addr, "POST", "/api/config", `{"block_mode":"nxdomain"}`, hdr)
	if st != 500 || !strings.Contains(body, "2.50 MiB") {
		t.Fatalf("POST /api/config low flash = (%d, %s), want 500 mentioning 2.50 MiB", st, body)
	}
	if app.getConfig().BlockMode != "zero" {
		t.Fatalf("in-memory config mutated despite failed flash guard: %s", app.getConfig().BlockMode)
	}
	mr.mu.Lock()
	cmds := len(mr.cmds)
	mr.mu.Unlock()
	if cmds != 0 {
		t.Fatalf("dataplane should not be called when config save fails, got %d cmds", cmds)
	}
}

func TestLegacyProxyConfigLoadsCleanly(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	legacy := `{
  "listen_http": "0.0.0.0:9099",
  "listen_dns": "0.0.0.0:1055",
  "dns_hijack": true,
  "ipv6_dns_guard": false,
  "adblock_enabled": true,
  "adblock_refresh_hours": 12,
  "upstream_preset": "dnspod-dot",
  "block_mode": "nxdomain",
  "whitelist": ["safe.example.com"],
  "proxy": {"enabled": true, "mode": "global", "nodes": [{"name": "legacy", "type": "legacy"}]},
  "proxy_enabled": true,
  "proxy_mode": "global",
  "proxy_auto_failover": true,
  "proxy_listen": "0.0.0.0:7892",
  "proxy_sub_url": "https://example.com/sub",
  "proxy_selected": "legacy",
  "proxy_domains_url": "https://example.com/legacy.list",
  "proxy_domains": ["example.org"],
  "proxy_direct_domains": ["cn.example.com"]
}`
	if err := os.WriteFile(cfgPath, []byte(legacy), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadConfig(cfgPath)
	if err != nil {
		t.Fatalf("LoadConfig legacy config failed: %v", err)
	}
	if cfg.UpstreamPreset != "dnspod-dot" || cfg.BlockMode != "nxdomain" || cfg.IPv6DNSGuard || cfg.AdblockRefreshHours != 12 {
		t.Fatalf("valid DNS/AdBlock fields not preserved: %+v", cfg)
	}
	if len(cfg.Whitelist) != 1 || cfg.Whitelist[0] != "safe.example.com" {
		t.Fatalf("whitelist lost: %v", cfg.Whitelist)
	}
	if err := SaveConfigAtomic(cfgPath, cfg); err != nil {
		t.Fatalf("resave legacy config failed: %v", err)
	}
	saved, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(saved), `"proxy`) {
		t.Fatalf("resaved config retained legacy proxy keys:\n%s", string(saved))
	}

	// POST /api/config ignores unknown legacy "proxy" object without error.
	app, addr := newTestApp(t, &mockRunner{prerout: "-P PREROUTING ACCEPT\n"})
	defer app.CloseHTTP()
	tok, _ := app.auth.NewSession()
	hdr := map[string]string{"Cookie": sessionCookieName + "=" + tok}
	st, _, body := doRawHTTP(t, addr, "POST", "/api/config", `{"block_mode":"nxdomain","proxy":{"enabled":true}}`, hdr)
	if st != 200 || strings.Contains(body, `"proxy`) {
		t.Fatalf("POST /api/config with legacy proxy key = (%d, %s)", st, body)
	}
}

func TestSaveConfigSurfacesAdblockAndDataplaneErrors(t *testing.T) {
	origStat := statFreeBytesFn
	defer func() { statFreeBytesFn = origStat }()

	mr := &mockRunner{prerout: "-P PREROUTING ACCEPT\n"}
	app, addr := newTestApp(t, mr)
	defer app.CloseHTTP()
	tok, _ := app.auth.NewSession()
	hdr := map[string]string{"Cookie": sessionCookieName + "=" + tok}

	// 1. Corrupt ads.txt.gz when enabling adblock must surface HTTP 500 (not 200).
	c := app.getConfig()
	c.AdblockEnabled = false
	app.setConfig(c)
	if err := os.WriteFile(filepath.Join(app.dataDir, "ads.txt.gz"), []byte("not-valid-gzip"), 0o600); err != nil {
		t.Fatal(err)
	}
	st, _, body := doRawHTTP(t, addr, "POST", "/api/config", `{"adblock_enabled":true}`, hdr)
	if st != 500 || !strings.Contains(body, `"ok":false`) || !strings.Contains(body, "adblock reload failed") {
		t.Fatalf("corrupt adblock enable = (%d, %s), want 500 with adblock reload failed", st, body)
	}
	_ = os.Remove(filepath.Join(app.dataDir, "ads.txt.gz"))

	// 2. IPv4 iptables failure must surface HTTP 500 with dataplane error details.
	mr.mu.Lock()
	mr.failV4 = true
	mr.failV6 = false
	mr.mu.Unlock()
	st, _, body = doRawHTTP(t, addr, "POST", "/api/config", `{"dns_hijack":true}`, hdr)
	if st != 500 || !strings.Contains(body, `"ok":false`) || !strings.Contains(body, "lite guard failed") || !strings.Contains(body, "dns hijack apply failed") || !strings.Contains(body, `"ipv4_hijack_active":false`) {
		t.Fatalf("iptables failure = (%d, %s), want 500 with guard+dns hijack errors", st, body)
	}

	// 3. IPv6 ip6tables failure when ipv6_dns_guard=true must surface HTTP 500; turning it off succeeds.
	mr.mu.Lock()
	mr.failV4 = false
	mr.failV6 = true
	mr.mu.Unlock()
	st, _, body = doRawHTTP(t, addr, "POST", "/api/config", `{"dns_hijack":true,"ipv6_dns_guard":true}`, hdr)
	if st != 500 || !strings.Contains(body, `"ok":false`) || !strings.Contains(body, "ipv6 dns guard failed") || !strings.Contains(body, `"ipv6_guard_status":"unavailable"`) {
		t.Fatalf("ip6tables failure = (%d, %s), want 500 with ipv6 error", st, body)
	}
	st, _, body = doRawHTTP(t, addr, "POST", "/api/config", `{"dns_hijack":true,"ipv6_dns_guard":false}`, hdr)
	if st != 200 || !strings.Contains(body, `"ok":true`) {
		t.Fatalf("disabling ipv6_dns_guard should succeed: (%d, %s)", st, body)
	}

	// 4. POST /api/wol with save=true surfaces flash floor failure instead of faking success.
	statFreeBytesFn = func(string) (int64, error) { return FlashFloorBytes - 1, nil }
	st, _, body = doRawHTTP(t, addr, "POST", "/api/wol", `{"mac":"11:22:33:44:55:66","name":"NAS","save":true}`, hdr)
	if st != 500 || !strings.Contains(body, "2.50 MiB") {
		t.Fatalf("WOL save under flash floor = (%d, %s), want 500", st, body)
	}
	if len(app.getConfig().WOLPresets) != 0 {
		t.Fatalf("WOL preset mutated in memory despite save error: %+v", app.getConfig().WOLPresets)
	}
}

func TestStartupGuardConfig(t *testing.T) {
	cfg := DefaultConfig()
	cfg.PausedMACs = []string{"02:00:00:00:00:01"}
	guard := startupGuardConfig(cfg)
	if guard.DNSHijack || len(guard.PausedMACs) != 0 || len(cfg.PausedMACs) != 1 {
		t.Fatal("startup guard must defer DNS hijack and device pauses until confirmation")
	}
}

func TestCleanStartupAndShutdown(t *testing.T) {
	// 1. LoadConfig on a non-existent nested path is strictly read-only.
	missingDir := filepath.Join(t.TempDir(), "does-not-exist")
	missingCfg := filepath.Join(missingDir, "config.json")
	if _, err := LoadConfig(missingCfg); err != nil {
		t.Fatalf("LoadConfig missing: %v", err)
	}
	if _, err := os.Stat(missingDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("LoadConfig created directory/file: %v", err)
	}

	// 2. Startup -> /api/health -> /api/status (no proxy key) -> shutdown drains cleanly.
	dir := t.TempDir()
	runDir := t.TempDir()
	cfg := DefaultConfig()
	cfg.ListenDNS = "127.0.0.1:0"
	mr := &mockRunner{prerout: "-P PREROUTING ACCEPT\n"}
	ab := NewAdblock()
	dnsSrv := NewDNSServer(cfg, ab, nil, false)
	if err := dnsSrv.Start(cfg.ListenDNS); err != nil {
		t.Fatal(err)
	}
	dp := NewDataplane(mr)
	st := dp.Reconcile(context.Background(), cfg)
	if !st.LiteGuardActive || !st.IPv4HijackActive {
		t.Fatalf("unexpected startup dataplane status: %+v", st)
	}
	app := &App{
		configPath: filepath.Join(dir, "config.json"),
		dataDir:    dir,
		runDir:     runDir,
		cfg:        cfg,
		auth:       NewAuthManager(),
		adblock:    ab,
		dns:        dnsSrv,
		dataplane:  dp,
		sys:        NewSysInspector(mr, dir),
		stopCh:     make(chan struct{}),
	}
	if err := app.StartHTTP("127.0.0.1:0"); err != nil {
		dnsSrv.Close()
		t.Fatal(err)
	}
	addr := app.httpLn.Addr().String()
	code, _, body := doRawHTTP(t, addr, "GET", "/api/health", "", nil)
	if code != 200 || !strings.Contains(body, `"dns_running":true`) {
		t.Fatalf("/api/health = (%d, %s)", code, body)
	}
	tok, _ := app.auth.NewSession()
	code, _, statusBody := doRawHTTP(t, addr, "GET", "/api/status", "", map[string]string{"Cookie": sessionCookieName + "=" + tok})
	if code != 200 || strings.Contains(statusBody, `"proxy"`) {
		t.Fatalf("/api/status unexpected proxy field or error: (%d, %s)", code, statusBody)
	}
	for _, needle := range []string{"/api/proxy/"} {
		if strings.Contains(string(uiHTML), needle) || strings.Contains(string(appJS), needle) {
			t.Fatalf("embedded UI still contains legacy route %q", needle)
		}
	}

	shutdown(app, dnsSrv, dp)
	if dnsSrv.running.Load() {
		t.Fatal("dnsSrv still running after shutdown")
	}
	mr.mu.Lock()
	mr.cmds = nil
	mr.mu.Unlock()
	dp.Reconcile(context.Background(), cfg)
	mr.mu.Lock()
	afterCmds := len(mr.cmds)
	mr.mu.Unlock()
	if afterCmds != 0 {
		t.Fatalf("dataplane Reconcile ran after shutdown: %d cmds", afterCmds)
	}
}

func TestSR6110IdentityTempMemUUAndUI(t *testing.T) {
	const sr6110TempSensor = "power:on\n" +
		"voltage:879 (mV)\n" +
		"svt:483\n" +
		"hvt:327\n" +
		"lvt:629\n" +
		"temper value: 46\n" +
		"temper dout: 401 (0x191)\n" +
		"efuse T sensor trim: 8 (0x8)\n"
	const sr6110BoardType = "type: SR6110\n" +
		"vid: 9\n" +
		"cpuname: ZX279133\n" +
		"cpuprocess: 2\n" +
		"totalram: 256M\n" +
		"flashsize: 128M\n"

	if temp, ok := parseTempSensor(sr6110TempSensor); !ok || temp != 46 {
		t.Fatalf("parseTempSensor(SR6110) = (%d, %v), want (46, true)", temp, ok)
	}
	if bt := parseBoardType(sr6110BoardType); bt != "SR6110" {
		t.Fatalf("parseBoardType(SR6110) = %q, want SR6110", bt)
	}

	procDir := t.TempDir()
	sysDir := t.TempDir()
	for _, sub := range []string{"device-tree", "capability", "self", "4321"} {
		if err := os.MkdirAll(filepath.Join(procDir, sub), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.MkdirAll(filepath.Join(sysDir, "devices", "system", "cpu"), 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(procDir, "device-tree", "model"), []byte("ZTE 133\x00"), 0o644)
	_ = os.WriteFile(filepath.Join(procDir, "capability", "boardtype"), []byte(sr6110BoardType), 0o644)
	_ = os.WriteFile(filepath.Join(procDir, "tempsensor"), []byte(sr6110TempSensor), 0o644)
	_ = os.WriteFile(filepath.Join(procDir, "meminfo"), []byte("MemTotal:       195572 kB\nMemFree:         22100 kB\nMemAvailable:    55412 kB\n"), 0o644)
	_ = os.WriteFile(filepath.Join(procDir, "uptime"), []byte("9876.54 1234.56\n"), 0o644)
	_ = os.WriteFile(filepath.Join(procDir, "self", "status"), []byte("VmRSS:\t3072 kB\nVmSize:\t14336 kB\nCpus_allowed_list:\t0-1\n"), 0o644)
	_ = os.WriteFile(filepath.Join(procDir, "4321", "comm"), []byte("uuplugin\n"), 0o644)
	_ = os.WriteFile(filepath.Join(procDir, "4321", "status"), []byte("Name:\tuuplugin\nVmRSS:\t  5120 kB\n"), 0o644)
	_ = os.WriteFile(filepath.Join(sysDir, "devices", "system", "cpu", "online"), []byte("0-1\n"), 0o644)

	// 1. Full SR6110 probe: DevInfo + boardtype + tempsensor + meminfo + UUStatus.
	rm := &richMockRunner{
		outputs: map[string]string{
			"sendcmd 1 DB p DevInfo": `<Tbl name="DevInfo"><Row No="0"><DM name="ModelName" val="ZXSLC SR6110"/><DM name="SoftwareVer" val="V1.0.0.5B7.8000"/></Row></Tbl>`,
			"sendcmd 1 DB p QDCfg":   `<Tbl name="QDCfg"><Row No="0"><DM name="OwdptsplugindEnable" val="1"/><DM name="QdUUplugindEnable" val="1"/></Row></Tbl>`,
		},
	}
	sys := NewSysInspector(rm, t.TempDir())
	sys.procRoot = procDir
	sys.sysRoot = sysDir

	st := sys.Collect(context.Background())
	if st.Model != "AX3000 Pro+ / ZXSLC SR6110" {
		t.Fatalf("SR6110 Model = %q, want %q", st.Model, "AX3000 Pro+ / ZXSLC SR6110")
	}
	if st.Firmware != "V1.0.0.5B7.8000" {
		t.Fatalf("SR6110 Firmware = %q, want V1.0.0.5B7.8000", st.Firmware)
	}
	if !st.TempValid || st.TempC != 46 {
		t.Fatalf("SR6110 Temp = (%d, %v), want (46, true)", st.TempC, st.TempValid)
	}
	if st.MemTotalKB != 195572 || st.MemAvailKB != 55412 || st.MemUsedKB != 140160 {
		t.Fatalf("SR6110 Mem = (total=%d avail=%d used=%d), want (195572, 55412, 140160)", st.MemTotalKB, st.MemAvailKB, st.MemUsedKB)
	}
	if st.CPUOnline != 2 || st.CPUsAllowed != "0-1" {
		t.Fatalf("SR6110 CPU = (online=%d allowed=%q), want (2, 0-1)", st.CPUOnline, st.CPUsAllowed)
	}

	uu := sys.UUStatus(context.Background())
	if !uu.Supported || !uu.Enabled || !uu.Running || uu.PID != 4321 || uu.RSSKB != 5120 {
		t.Fatalf("SR6110 UUStatus = %+v, want supported+enabled+running PID=4321 RSS=5120", uu)
	}
	rm.outputs["sendcmd 1 DB p QDCfg"] = `<Tbl name="QDCfg"><Row No="0"><DM name="QdUUplugindEnable" val="0"/></Row></Tbl>`
	uuOff, err := sys.SetUUEnabled(context.Background(), false)
	if err != nil || !uuOff.Supported || uuOff.Enabled {
		t.Fatalf("SR6110 SetUUEnabled(false) = (%+v, %v)", uuOff, err)
	}

	// 2. Fallback when sendcmd DevInfo fails: boardtype SR6110 overrides generic DT "ZTE 133".
	failDev := &richMockRunner{
		errs: map[string]error{"sendcmd 1 DB p DevInfo": errors.New("db busy")},
	}
	sysFallback := NewSysInspector(failDev, t.TempDir())
	sysFallback.procRoot = procDir
	sysFallback.sysRoot = sysDir
	if got := sysFallback.Collect(context.Background()).Model; got != "AX3000 Pro+ / ZXSLC SR6110" {
		t.Fatalf("SR6110 boardtype fallback Model = %q, want AX3000 Pro+ / ZXSLC SR6110", got)
	}

	// 3. E2631 display consistency (via DevInfo or boardtype E1630).
	for _, tc := range []struct {
		name      string
		devModel  string
		dtModel   string
		boardType string
		want      string
	}{
		{"sr6110_devinfo_only", "ZXSLC SR6110", "", "", "AX3000 Pro+ / ZXSLC SR6110"},
		{"sr6110_boardtype_only", "", "ZTE 133", "SR6110", "AX3000 Pro+ / ZXSLC SR6110"},
		{"sr6211_devinfo_with_shared_board", "ZXSLC SR6211", "", "E3630V10a", "AX5400 Pro+ / ZXSLC SR6211"},
		{"sr6211_boardtype_only", "", "ZTE ZX279132", "SR6211", "AX5400 Pro+ / ZXSLC SR6211"},
		{"shared_e3630_board_not_sr6211", "", "ZTE ZX279132", "E3630V10a", "E3630V10a"},
		{"sr6105_devinfo_with_shared_e1630", "ZXSLC SR6105", "ZTE ZX279128S", "E1630", "晴天 AX3000 / ZXSLC SR6105"},
		{"sr6105_boardtype_only", "", "ZTE ZX279128S", "SR6105", "晴天 AX3000 / ZXSLC SR6105"},
		{"e2633_devinfo_with_shared_e1630", "ZXHN E2633", "ZTE ZX279128S", "E1630", "AX3000 / ZXHN E2633"},
		{"e2633_boardtype_only", "", "ZTE ZX279128S", "E2633", "AX3000 / ZXHN E2633"},
		{"e2631_devinfo_and_board", "ZXHN E2631", "ZTE ZX279128S", "E1630", "AX3000 / ZXHN E2631"},
		{"e2631_boardtype_only", "", "ZTE ZX279128S", "E1630", "AX3000 / ZXHN E2631"},
		{"unknown_devinfo", "ZXHN-TEST", "", "", "ZXHN-TEST"},
		{"unknown_board_overrides_dt", "", "ZTE 133", "SR9999", "SR9999"},
		{"empty_fallback", "", "", "", "ZTE Router"},
	} {
		if got := formatLiteModel(tc.devModel, tc.dtModel, tc.boardType); got != tc.want {
			t.Errorf("formatLiteModel(%s) = %q, want %q", tc.name, got, tc.want)
		}
	}

	// 4. UI copy covers E2631, SR6110, and SR6211 without 32-bit-only or hardcoded armv5 wording.
	htmlStr := string(uiHTML)
	if strings.Contains(htmlStr, "32 位 ARM") {
		t.Fatal("ui.html still contains 32-bit-only wording")
	}
	if !strings.Contains(htmlStr, "ZXHN E2631") || !strings.Contains(htmlStr, "ZXSLC SR6110") || !strings.Contains(htmlStr, "ZXSLC SR6211") {
		t.Fatalf("ui.html subtitle should cover ZXHN E2631, ZXSLC SR6110, and ZXSLC SR6211")
	}
	if strings.Contains(string(appJS), "可上传 armv5 / any") {
		t.Fatal("app.js still hardcodes armv5 in empty slot prompt")
	}
	if !strings.Contains(htmlStr, `id="ax"`) || !strings.Contains(string(appJS), `$("ax").onclick=()=>sv({adblock_url:""},"已清空订阅",0,`) {
		t.Fatal("Lite UI should expose one-click clear subscription button (#ax) without overwriting unsaved drafts")
	}
	if !strings.Contains(string(appJS), `$("sd").onclick=()=>sv(()=>({`) {
		t.Fatal("Lite UI Save button (#sd) must read form values lazily inside serialized save queue")
	}
}

func TestArchAwareHeadroomCapsAndVersion(t *testing.T) {
	rawVer, err := os.ReadFile("VERSION")
	if err != nil {
		t.Fatalf("read VERSION: %v", err)
	}
	if strings.TrimSpace(string(rawVer)) != "0.2.6-beta" || Version != "0.2.6-beta" {
		t.Fatalf("version mismatch: file=%q var=%q", strings.TrimSpace(string(rawVer)), Version)
	}
	// Verify readable Chinese download error classification preserves raw detail.
	for _, tc := range []struct {
		in   error
		want string
	}{
		{errors.New("resolve failed: cdn.jsdelivr.net"), "域名解析失败"},
		{x509.UnknownAuthorityError{}, "HTTPS 证书或握手失败"},
		{context.DeadlineExceeded, "连接或响应超时"},
		{syscall.ECONNRESET, "连接被重置或拒绝"},
		{errors.New("HTTP 502"), "源站返回异常状态"},
		{errors.New("blocked non-public IP 192.168.5.1"), "blocked non-public IP"},
	} {
		got := formatLiteFeedError(tc.in)
		if got == nil || !strings.Contains(got.Error(), tc.want) {
			t.Fatalf("formatLiteFeedError(%v) = %v, want %q", tc.in, got, tc.want)
		}
	}
	if maxRulesCapFor("arm64") != 100000 || cacheSizeCapFor("arm64") != 4096 ||
		maxCacheBytesFor("arm64") != 2_000_000 || maxFeedBytesFor("arm64") != 8<<20 {
		t.Fatalf("unexpected arm64 caps: rules=%d cache=%d cacheBytes=%d feed=%d",
			maxRulesCapFor("arm64"), cacheSizeCapFor("arm64"), maxCacheBytesFor("arm64"), maxFeedBytesFor("arm64"))
	}
	for _, arch := range []string{"arm", "386", "mips", "mipsle"} {
		if maxRulesCapFor(arch) != 35000 || cacheSizeCapFor(arch) != 2048 ||
			maxCacheBytesFor(arch) != 1_500_000 || maxFeedBytesFor(arch) != 4<<20 {
			t.Fatalf("unexpected %s caps: rules=%d cache=%d cacheBytes=%d feed=%d",
				arch, maxRulesCapFor(arch), cacheSizeCapFor(arch), maxCacheBytesFor(arch), maxFeedBytesFor(arch))
		}
	}
	if DefaultMaxRules != maxRulesCapFor(runtime.GOARCH) || HardMaxRulesCap != maxRulesCapFor(runtime.GOARCH) ||
		DefaultCacheSize != cacheSizeCapFor(runtime.GOARCH) || HardCacheSizeCap != cacheSizeCapFor(runtime.GOARCH) ||
		maxCacheBytes != maxCacheBytesFor(runtime.GOARCH) || maxFeedBytes != maxFeedBytesFor(runtime.GOARCH) {
		t.Fatalf("runtime.GOARCH=%s globals out of sync with arch helpers", runtime.GOARCH)
	}
	if strings.Contains(string(uiHTML), "上限 35,000 条") || !strings.Contains(string(uiHTML), `id="mrp"`) {
		t.Fatal("ui.html must render max_rules_cap dynamically via #mrp")
	}
}

func TestDoHPresetsValidationAndMockServer(t *testing.T) {
	// 1. Built-in DoH presets normalize and resolve primary + optional UDP fallback.
	for _, tc := range []struct {
		preset   string
		wantAddr string
		wantSNI  string
		wantFB   string
	}{
		{"alidns-doh", "223.5.5.5:443", "dns.alidns.com", "223.5.5.5:53"},
		{"dnspod-doh", "1.12.12.12:443", "doh.pub", "1.12.12.12:53"},
	} {
		cfg := DefaultConfig()
		cfg.UpstreamPreset = tc.preset
		cfg.AllowUDPFallbk = true
		if err := cfg.Normalize(); err != nil {
			t.Fatalf("Normalize(%s): %v", tc.preset, err)
		}
		prim, fb := resolveUpstreams(cfg)
		if len(prim) != 2 || !prim[0].DoH || !prim[0].TLS || prim[0].Addr != tc.wantAddr ||
			prim[0].SNI != tc.wantSNI || prim[0].DoHHost != tc.wantSNI || prim[0].DoHPath != "/dns-query" {
			t.Fatalf("preset %s primary mismatch: %+v", tc.preset, prim)
		}
		if len(fb) != 2 || fb[0].Addr != tc.wantFB || fb[0].TLS || fb[0].DoH {
			t.Fatalf("preset %s fallback mismatch: %+v", tc.preset, fb)
		}
		cfg.AllowUDPFallbk = false
		_, fbOff := resolveUpstreams(cfg)
		if len(fbOff) != 0 {
			t.Fatalf("preset %s should have no UDP fallback when disabled: %+v", tc.preset, fbOff)
		}
	}

	// 2. Custom & Split-DNS DoH parsing, canonicalization, and SSRF/self-loop rejection.
	parsed, err := parseCustomUpstreams("https://223.5.5.5/dns-query#dns.alidns.com, https://1.1.1.1:8443/dns-query#cloudflare-dns.com, https://[2400:3200::1]/dns-query")
	if err != nil || len(parsed) != 3 {
		t.Fatalf("parseCustomUpstreams valid DoH failed: len=%d err=%v", len(parsed), err)
	}
	if !parsed[0].DoH || parsed[0].Addr != "223.5.5.5:443" || parsed[0].SNI != "dns.alidns.com" || parsed[0].DoHHost != "dns.alidns.com" || parsed[0].DoHPath != "/dns-query" {
		t.Fatalf("parsed[0] = %+v", parsed[0])
	}
	if !parsed[1].DoH || parsed[1].Addr != "1.1.1.1:8443" || parsed[1].DoHHost != "cloudflare-dns.com:8443" {
		t.Fatalf("parsed[1] = %+v", parsed[1])
	}
	if !parsed[2].DoH || parsed[2].Addr != "[2400:3200::1]:443" || parsed[2].DoHHost != "[2400:3200::1]" {
		t.Fatalf("parsed[2] = %+v", parsed[2])
	}
	uSplit, canon, err := parseSplitDNSUpstream("https://192.168.6.2:8443/dns-query#dns.lan")
	if err != nil || !uSplit.DoH || canon != "https://192.168.6.2:8443/dns-query#dns.lan" {
		t.Fatalf("parseSplitDNSUpstream DoH = (%+v, %q, %v)", uSplit, canon, err)
	}
	for _, bad := range []string{
		"http://223.5.5.5/dns-query",
		"https://127.0.0.1/dns-query",
		"https://[::1]/dns-query",
		"https://0.0.0.0/dns-query",
		"https://224.0.0.1/dns-query",
		"https://localhost/dns-query",
		"https://foo.localhost/dns-query",
		"https://223.5.5.5/dns-query#",
		"https://223.5.5.5/dns-query#bad host",
	} {
		if _, err := parseCustomUpstreams(bad); err == nil {
			t.Errorf("parseCustomUpstreams should reject %q", bad)
		}
		if _, _, err := parseSplitDNSUpstream(bad); err == nil {
			t.Errorf("parseSplitDNSUpstream should reject %q", bad)
		}
	}
	if err := rejectSelfUpstreams([]UpstreamTarget{{Addr: "192.0.2.1:1055", TLS: true, DoH: true}}, "192.0.2.1:1055"); err == nil {
		t.Fatal("rejectSelfUpstreams should reject self DoH listen_dns port")
	}

	// 3. Offline mock TLS DoH server (Content-Length + Chunked + Keep-Alive + Stale Retry + Split-DNS + UDP Fallback).
	_, caPool, srvCert := makeSelfSignedCAAndServer(t)

	startMockDoH := func(chunked bool, closeAfterFirst bool, statusCode int, answerIP netip.Addr) (net.Listener, *atomic.Int32, *atomic.Int32, *atomic.Value) {
		ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
			Certificates: []tls.Certificate{srvCert},
			MinVersion:   tls.VersionTLS12,
			NextProtos:   []string{"http/1.1"},
		})
		if err != nil {
			t.Fatal(err)
		}
		accepts := &atomic.Int32{}
		reqs := &atomic.Int32{}
		lastMeta := &atomic.Value{}
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				accepts.Add(1)
				go func(conn net.Conn) {
					defer conn.Close()
					br := bufio.NewReaderSize(conn, 4096)
					for {
						reqLine, err := readLimitedLine(br, 2048)
						if err != nil {
							return
						}
						hdrs := make(map[string]string)
						for {
							l, err := readLimitedLine(br, 2048)
							if err != nil {
								return
							}
							if l == "" {
								break
							}
							if k, v, ok := strings.Cut(l, ":"); ok {
								hdrs[strings.ToLower(strings.TrimSpace(k))] = strings.TrimSpace(v)
							}
						}
						cl, _ := strconv.Atoi(hdrs["content-length"])
						body := make([]byte, cl)
						if _, err := io.ReadFull(br, body); err != nil {
							return
						}
						n := reqs.Add(1)
						lastMeta.Store(reqLine + "|" + hdrs["host"] + "|" + hdrs["content-type"] + "|" + hdrs["accept"])
						if statusCode != 200 {
							_, _ = io.WriteString(conn, fmt.Sprintf("HTTP/1.1 %d Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n", statusCode))
							return
						}
						q, err := parseDNSQuery(body)
						if err != nil {
							return
						}
						resp := buildIPResponse(body, q, answerIP, 120)
						if chunked {
							mid := len(resp) / 2
							wire := fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nTransfer-Encoding: chunked\r\nConnection: keep-alive\r\n\r\n%x\r\n%s\r\n%x\r\n%s\r\n0\r\nX-Trailer: ok\r\n\r\n",
								mid, resp[:mid], len(resp)-mid, resp[mid:])
							_, _ = io.WriteString(conn, wire)
						} else {
							hdr := fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: %d\r\nConnection: keep-alive\r\n\r\n", len(resp))
							_, _ = io.WriteString(conn, hdr)
							_, _ = conn.Write(resp)
						}
						if closeAfterFirst && n == 1 {
							return
						}
					}
				}(c)
			}
		}()
		return ln, accepts, reqs, lastMeta
	}

	// 3a. Content-Length + Keep-Alive connection reuse across 2 queries.
	lnCL, accCL, reqCL, metaCL := startMockDoH(false, false, 200, netip.MustParseAddr("93.184.216.34"))
	defer lnCL.Close()
	cfg := DefaultConfig()
	cfg.AllowUDPFallbk = false
	srv := NewDNSServer(cfg, NewAdblock(), caPool, true)
	defer srv.Close()
	srv.overrideUpstreams = func() ([]UpstreamTarget, []UpstreamTarget) {
		return []UpstreamTarget{{
			Addr:    lnCL.Addr().String(),
			TLS:     true,
			SNI:     "dot.test",
			DoH:     true,
			DoHHost: "dot.test",
			DoHPath: "/dns-query",
		}}, nil
	}
	for i, dom := range []string{"a.example.com", "b.example.com"} {
		pkt, err := buildDNSQueryPacket(uint16(100+i), dom, dnsTypeA)
		if err != nil {
			t.Fatal(err)
		}
		resp := srv.HandlePacket(pkt, "192.168.5.10")
		ip, err := parseFirstIPv4Answer(resp)
		if err != nil || ip != netip.MustParseAddr("93.184.216.34") {
			t.Fatalf("DoH CL query %s failed: ip=%v err=%v", dom, ip, err)
		}
	}
	if accCL.Load() != 1 || reqCL.Load() != 2 {
		t.Fatalf("expected DoH keep-alive reuse (accepts=1 reqs=2), got accepts=%d reqs=%d", accCL.Load(), reqCL.Load())
	}
	if got, _ := metaCL.Load().(string); got != "POST /dns-query HTTP/1.1|dot.test|application/dns-message|application/dns-message" {
		t.Fatalf("unexpected DoH request headers: %q", got)
	}
	if st := srv.Stats(); st.DoHQueries != 2 || st.DoTQueries != 0 || st.UDPQueries != 0 {
		t.Fatalf("unexpected DoH stats: %+v", st)
	}

	// 3b. Transfer-Encoding: chunked + trailer + Keep-Alive reuse across 2 queries.
	lnCh, accCh, reqCh, _ := startMockDoH(true, false, 200, netip.MustParseAddr("93.184.216.35"))
	defer lnCh.Close()
	srvCh := NewDNSServer(cfg, NewAdblock(), caPool, true)
	defer srvCh.Close()
	srvCh.overrideUpstreams = func() ([]UpstreamTarget, []UpstreamTarget) {
		return []UpstreamTarget{{
			Addr:    lnCh.Addr().String(),
			TLS:     true,
			SNI:     "dot.test",
			DoH:     true,
			DoHHost: "dot.test",
			DoHPath: "/dns-query",
		}}, nil
	}
	for i, dom := range []string{"c1.example.com", "c2.example.com"} {
		pkt, _ := buildDNSQueryPacket(uint16(200+i), dom, dnsTypeA)
		resp := srvCh.HandlePacket(pkt, "192.168.5.10")
		ip, err := parseFirstIPv4Answer(resp)
		if err != nil || ip != netip.MustParseAddr("93.184.216.35") {
			t.Fatalf("DoH chunked query %s failed: ip=%v err=%v", dom, ip, err)
		}
	}
	if accCh.Load() != 1 || reqCh.Load() != 2 {
		t.Fatalf("expected DoH chunked keep-alive reuse (accepts=1 reqs=2), got accepts=%d reqs=%d", accCh.Load(), reqCh.Load())
	}

	// 3c. Stale keep-alive retry when server closes socket after first response.
	lnStale, accStale, reqStale, _ := startMockDoH(false, true, 200, netip.MustParseAddr("93.184.216.36"))
	defer lnStale.Close()
	srvStale := NewDNSServer(cfg, NewAdblock(), caPool, true)
	defer srvStale.Close()
	srvStale.overrideUpstreams = func() ([]UpstreamTarget, []UpstreamTarget) {
		return []UpstreamTarget{{
			Addr:    lnStale.Addr().String(),
			TLS:     true,
			SNI:     "dot.test",
			DoH:     true,
			DoHHost: "dot.test",
			DoHPath: "/dns-query",
		}}, nil
	}
	for i, dom := range []string{"s1.example.com", "s2.example.com"} {
		pkt, _ := buildDNSQueryPacket(uint16(300+i), dom, dnsTypeA)
		resp := srvStale.HandlePacket(pkt, "192.168.5.10")
		ip, err := parseFirstIPv4Answer(resp)
		if err != nil || ip != netip.MustParseAddr("93.184.216.36") {
			t.Fatalf("DoH stale retry query %s failed: ip=%v err=%v", dom, ip, err)
		}
	}
	if accStale.Load() != 2 || reqStale.Load() != 2 {
		t.Fatalf("expected 2 connections on stale close retry, got accepts=%d reqs=%d", accStale.Load(), reqStale.Load())
	}

	// 3d. Split-DNS over DoH + DoH failure fallback to UDP.
	lnFail, _, _, _ := startMockDoH(false, false, 502, netip.Addr{})
	defer lnFail.Close()
	udpPC, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer udpPC.Close()
	go func() {
		buf := make([]byte, 1500)
		for {
			n, addr, err := udpPC.ReadFrom(buf)
			if err != nil {
				return
			}
			q, err := parseDNSQuery(buf[:n])
			if err != nil {
				continue
			}
			_, _ = udpPC.WriteTo(buildIPResponse(buf[:n], q, netip.MustParseAddr("198.51.100.77"), 60), addr)
		}
	}()
	srvFB := NewDNSServer(DefaultConfig(), NewAdblock(), caPool, true)
	defer srvFB.Close()
	srvFB.cfgMu.Lock()
	srvFB.splitDNS["split.test"] = UpstreamTarget{
		Addr: lnCL.Addr().String(), TLS: true, SNI: "dot.test", DoH: true, DoHHost: "dot.test", DoHPath: "/dns-query",
	}
	srvFB.cfgMu.Unlock()
	srvFB.overrideUpstreams = func() ([]UpstreamTarget, []UpstreamTarget) {
		return []UpstreamTarget{{
				Addr: lnFail.Addr().String(), TLS: true, SNI: "dot.test", DoH: true, DoHHost: "dot.test", DoHPath: "/dns-query",
			}},
			[]UpstreamTarget{{Addr: udpPC.LocalAddr().String()}}
	}
	pktSplit, _ := buildDNSQueryPacket(401, "app.split.test", dnsTypeA)
	ipSplit, err := parseFirstIPv4Answer(srvFB.HandlePacket(pktSplit, "192.168.5.10"))
	if err != nil || ipSplit != netip.MustParseAddr("93.184.216.34") {
		t.Fatalf("split-DNS DoH failed: ip=%v err=%v", ipSplit, err)
	}
	pktFB, _ := buildDNSQueryPacket(402, "fallback.example.com", dnsTypeA)
	ipFB, err := parseFirstIPv4Answer(srvFB.HandlePacket(pktFB, "192.168.5.10"))
	if err != nil || ipFB != netip.MustParseAddr("198.51.100.77") {
		t.Fatalf("DoH->UDP fallback failed: ip=%v err=%v", ipFB, err)
	}
	if st := srvFB.Stats(); st.SplitDNSHits != 1 || st.DoHQueries != 1 || st.UDPFallbacks != 1 || !st.DoTBackoff {
		t.Fatalf("unexpected fallback/split stats: %+v", st)
	}
}

func TestTrafficMonitorProcRouteWrapAndRollover(t *testing.T) {
	procDir := t.TempDir()
	for _, sub := range []string{"net", filepath.Join("sys", "net", "netfilter"), filepath.Join("zte", "sys", "ffe")} {
		if err := os.MkdirAll(filepath.Join(procDir, sub), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	writeProc := func(rel, content string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(procDir, rel), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	netDev := func(lines ...string) string {
		return "Inter-|   Receive |  Transmit\n" +
			" face |bytes packets errs drop fifo frame compressed multicast|bytes packets errs drop fifo colls carrier compressed\n" +
			strings.Join(lines, "\n") + "\n"
	}
	devRow := func(iface string, rx, tx uint64) string {
		return fmt.Sprintf("  %s: %d 10 0 0 0 0 0 0 %d 10 0 0 0 0 0 0", iface, rx, tx)
	}

	writeProc("net/route", "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\nppp0\t00000000\t0100000A\t0003\t0\t0\t0\t00000000\n")
	writeProc("net/dev", netDev(devRow("lo", 999, 999), devRow("ppp0", 10000, 5000), devRow("eth0", 20000, 10000)))
	writeProc("sys/net/netfilter/nf_conntrack_count", "428\n")
	writeProc("zte/sys/ffe/ffeinfo", "version:3.6.6\nenable:1\nmax flow:40000\ncurr:18\nnpuinfo:\ncurr:999\n")

	loc := time.FixedZone("CST", 8*3600)
	curTime := time.Date(2026, 12, 25, 23, 59, 55, 0, loc)
	mon := NewTrafficMonitor(procDir)
	mon.nowFn = func() time.Time { return curTime }

	// Tick 1: baseline -> 0 bps, conntrack & FFE populated.
	s1 := mon.Sample()
	if s1.Iface != "ppp0" || s1.RxBps != 0 || s1.TxBps != 0 || s1.DailyRxBytes != 0 || s1.DailyTxBytes != 0 ||
		s1.Conntrack != 428 || s1.FFEFlows != 18 || s1.FFEMax != 40000 {
		t.Fatalf("tick1 mismatch: %+v", s1)
	}

	// Tick 2 (+2s -> 23:59:57): +10000 rx, +5000 tx -> 40000 bps rx, 20000 bps tx.
	curTime = curTime.Add(2 * time.Second)
	writeProc("net/dev", netDev(devRow("ppp0", 20000, 10000), devRow("eth0", 20000, 10000)))
	s2 := mon.Sample()
	if s2.RxBps != 40000 || s2.TxBps != 20000 || s2.DailyRxBytes != 10000 || s2.DailyTxBytes != 5000 {
		t.Fatalf("tick2 mismatch: %+v", s2)
	}

	// Tick 3 (+2s -> 23:59:59, counter wrap/reset: 20000 -> 500): no underflow, 0 bps, daily preserved.
	curTime = curTime.Add(2 * time.Second)
	writeProc("net/dev", netDev(devRow("ppp0", 500, 100)))
	s3 := mon.Sample()
	if s3.RxBps != 0 || s3.TxBps != 0 || s3.DailyRxBytes != 10000 || s3.DailyTxBytes != 5000 {
		t.Fatalf("tick3 counter-wrap mismatch: %+v", s3)
	}

	// Tick 4 (+2s -> crosses local midnight to 2026-12-26 00:00:01): daily resets and accumulates new delta only.
	curTime = curTime.Add(2 * time.Second)
	writeProc("net/dev", netDev(devRow("ppp0", 2500, 600)))
	s4 := mon.Sample()
	if s4.RxBps != 8000 || s4.TxBps != 2000 || s4.DailyRxBytes != 2000 || s4.DailyTxBytes != 500 {
		t.Fatalf("tick4 day-rollover mismatch: %+v", s4)
	}

	// Fallback order when /proc/net/route has no default route: ppp0 -> nbif0 -> eth0 -> br0.
	writeProc("net/route", "Iface\tDestination\tGateway\tFlags\n")
	writeProc("net/dev", netDev(devRow("nbif0", 1000, 1000), devRow("eth0", 2000, 2000), devRow("br0", 3000, 3000)))
	curTime = curTime.Add(2 * time.Second)
	if s := mon.Sample(); s.Iface != "nbif0" || s.RxBps != 0 {
		t.Fatalf("expected nbif0 fallback with 0 bps on iface switch, got %+v", s)
	}
	writeProc("net/dev", netDev(devRow("eth0", 2000, 2000), devRow("br0", 3000, 3000)))
	curTime = curTime.Add(2 * time.Second)
	if s := mon.Sample(); s.Iface != "eth0" {
		t.Fatalf("expected eth0 fallback, got %+v", s)
	}
	writeProc("net/dev", netDev(devRow("br0", 3000, 3000)))
	curTime = curTime.Add(2 * time.Second)
	if s := mon.Sample(); s.Iface != "br0" {
		t.Fatalf("expected br0 fallback, got %+v", s)
	}

	// Background goroutine starts and shuts down cleanly on context cancel.
	ctx, cancel := context.WithCancel(context.Background())
	done := mon.Start(ctx, 10*time.Millisecond)
	time.Sleep(25 * time.Millisecond)
	cancel()
	select {
	case <-done:
	case <-time.After(1 * time.Second):
		t.Fatal("TrafficMonitor.Start did not exit after cancel")
	}
}

func TestPerDevicePauseDataplaneAndSelfLockout(t *testing.T) {
	// 1. Config normalization & backward compatibility (old config without paused_macs).
	cfg := DefaultConfig()
	cfg.PausedMACs = []string{"bb-cc-dd-ee-ff-02", "aa:bb:cc:dd:ee:01", "AA:BB:CC:DD:EE:01"}
	if err := cfg.Normalize(); err != nil {
		t.Fatalf("Normalize paused_macs: %v", err)
	}
	if len(cfg.PausedMACs) != 2 || cfg.PausedMACs[0] != "AA:BB:CC:DD:EE:01" || cfg.PausedMACs[1] != "BB:CC:DD:EE:FF:02" {
		t.Fatalf("paused_macs not normalized/sorted/deduped: %v", cfg.PausedMACs)
	}
	tooMany := make([]string, maxBypassMACs+1)
	for i := range tooMany {
		tooMany[i] = fmt.Sprintf("02:00:00:00:01:%02X", i+1)
	}
	for name, macs := range map[string][]string{
		"invalid":   {"bad-mac"},
		"zero":      {"00:00:00:00:00:00"},
		"broadcast": {"ff:ff:ff:ff:ff:ff"},
		"too many":  tooMany,
	} {
		bad := DefaultConfig()
		bad.PausedMACs = macs
		if err := bad.Normalize(); err == nil {
			t.Errorf("expected error for paused_macs case %q", name)
		}
	}
	oldPath := filepath.Join(t.TempDir(), "config.json")
	oldJSON := `{"listen_http":"0.0.0.0:9099","listen_dns":"0.0.0.0:1055","dns_hijack":true,"ipv6_dns_guard":true,"upstream_preset":"alidns-dot"}`
	if err := os.WriteFile(oldPath, []byte(oldJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	if loaded, err := LoadConfig(oldPath); err != nil || len(loaded.PausedMACs) != 0 {
		t.Fatalf("legacy config without paused_macs failed: err=%v paused=%v", err, loaded.PausedMACs)
	}

	// 2. Dataplane ZTEPLUS_PAUSED creation, canonical order, zero-flush reconcile with IPv6 DNS6_GUARD, unpause, and Remove.
	mr := &mockRunner{prerout: "-P PREROUTING ACCEPT\n", input: "-P INPUT ACCEPT\n"}
	dp := NewDataplane(mr)
	st := dp.Reconcile(context.Background(), cfg)
	if !st.PausedActive || st.PausedCount != 2 || st.PausedError != "" {
		t.Fatalf("expected PausedActive=true count=2, got %+v", st)
	}
	joined := strings.Join(mr.cmds, "\n")
	for _, want := range []string{
		"iptables -t filter -A ZTEPLUS_PAUSED -i br0 -m mac --mac-source AA:BB:CC:DD:EE:01 -j DROP",
		"iptables -t filter -A ZTEPLUS_PAUSED -i br0 -m mac --mac-source BB:CC:DD:EE:FF:02 -j DROP",
		"iptables -t filter -I FORWARD 1 -j ZTEPLUS_PAUSED",
		"ip6tables -t filter -A ZTEPLUS_PAUSED -i br0 -m mac --mac-source AA:BB:CC:DD:EE:01 -j DROP",
		"ip6tables -t filter -I FORWARD 1 -j ZTEPLUS_PAUSED",
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("missing expected pause cmd %q in:\n%s", want, joined)
		}
	}

	// Zero-flush healthy reconcile with lowercase iptables v1.4.13 output AND coexisting ip6tables FORWARD jumps.
	rm := &richMockRunner{
		outputs: map[string]string{
			"iptables -t filter -S ZTEPLUS_LITE_GUARD": strings.Join([]string{
				"-N ZTEPLUS_LITE_GUARD",
				"-A ZTEPLUS_LITE_GUARD -i lo -j RETURN",
				"-A ZTEPLUS_LITE_GUARD -i br0 -j RETURN",
				"-A ZTEPLUS_LITE_GUARD -p tcp -m tcp --dport 9099 -j DROP",
				"-A ZTEPLUS_LITE_GUARD -p udp -m udp --dport 1055 -j DROP",
				"-A ZTEPLUS_LITE_GUARD -p tcp -m tcp --dport 1055 -j DROP",
			}, "\n"),
			"iptables -t filter -S INPUT": "-P INPUT ACCEPT\n-A INPUT -j ZTEPLUS_LITE_GUARD\n",
			"iptables -t filter -S ZTEPLUS_PAUSED": strings.Join([]string{
				"-N ZTEPLUS_PAUSED",
				"-A ZTEPLUS_PAUSED -i br0 -m mac --mac-source aa:bb:cc:dd:ee:01 -j DROP",
				"-A ZTEPLUS_PAUSED -i br0 -m mac --mac-source bb:cc:dd:ee:ff:02 -j DROP",
			}, "\n"),
			"iptables -t filter -S FORWARD": "-P FORWARD ACCEPT\n-A FORWARD -j ZTEPLUS_PAUSED\n",
			"iptables -t nat -S ZTEPLUS_DNS_REDIR": strings.Join([]string{
				"-N ZTEPLUS_DNS_REDIR",
				"-A ZTEPLUS_DNS_REDIR -m mark ! --mark 0x0/0xffffffff -j RETURN",
				"-A ZTEPLUS_DNS_REDIR -i br0 -p udp -m udp --dport 53 -j REDIRECT --to-ports 1055",
				"-A ZTEPLUS_DNS_REDIR -i br0 -p tcp -m tcp --dport 53 -j REDIRECT --to-ports 1055",
			}, "\n"),
			"iptables -t nat -S PREROUTING": "-P PREROUTING ACCEPT\n-A PREROUTING -j ZTEPLUS_DNS_REDIR\n",
			"ip6tables -t filter -S ZTEPLUS_PAUSED": strings.Join([]string{
				"-N ZTEPLUS_PAUSED",
				"-A ZTEPLUS_PAUSED -i br0 -m mac --mac-source aa:bb:cc:dd:ee:01 -j DROP",
				"-A ZTEPLUS_PAUSED -i br0 -m mac --mac-source bb:cc:dd:ee:ff:02 -j DROP",
			}, "\n"),
			"ip6tables -t filter -S ZTEPLUS_DNS6_GUARD": strings.Join([]string{
				"-N ZTEPLUS_DNS6_GUARD",
				"-A ZTEPLUS_DNS6_GUARD -m mark ! --mark 0x0 -j RETURN",
				"-A ZTEPLUS_DNS6_GUARD -i br0 -p udp -m udp --dport 53 -j REJECT --reject-with icmp6-port-unreachable",
				"-A ZTEPLUS_DNS6_GUARD -i br0 -p udp -m udp --dport 853 -j REJECT --reject-with icmp6-port-unreachable",
				"-A ZTEPLUS_DNS6_GUARD -i br0 -p tcp -m tcp --dport 53 -j REJECT --reject-with icmp6-port-unreachable",
				"-A ZTEPLUS_DNS6_GUARD -i br0 -p tcp -m tcp --dport 853 -j REJECT --reject-with icmp6-port-unreachable",
			}, "\n"),
			"ip6tables -t filter -S INPUT":   "-P INPUT ACCEPT\n-A INPUT -j ZTEPLUS_DNS6_GUARD\n",
			"ip6tables -t filter -S FORWARD": "-P FORWARD ACCEPT\n-A FORWARD -j ZTEPLUS_PAUSED\n-A FORWARD -j ZTEPLUS_DNS6_GUARD\n",
		},
	}
	dpHealthy := NewDataplane(rm)
	stH := dpHealthy.Reconcile(context.Background(), cfg)
	if !stH.PausedActive || stH.PausedCount != 2 || !stH.IPv6GuardActive {
		t.Fatalf("expected healthy pause + v6 guard, got %+v", stH)
	}
	for _, cmd := range rm.cmds {
		if !strings.Contains(cmd, " -S ") {
			t.Fatalf("healthy paused reconcile issued write cmd %q (all=%v)", cmd, rm.cmds)
		}
	}

	// Clearing paused_macs removes both IPv4 & IPv6 ZTEPLUS_PAUSED chains.
	mr.cmds = nil
	cfgClear := cfg.Clone()
	cfgClear.PausedMACs = nil
	stClear := dp.Reconcile(context.Background(), cfgClear)
	if stClear.PausedActive || stClear.PausedCount != 0 {
		t.Fatalf("expected pause cleared, got %+v", stClear)
	}
	clearCmds := strings.Join(mr.cmds, "\n")
	for _, want := range []string{
		"iptables -t filter -D FORWARD -j ZTEPLUS_PAUSED",
		"iptables -t filter -F ZTEPLUS_PAUSED",
		"iptables -t filter -X ZTEPLUS_PAUSED",
		"ip6tables -t filter -D FORWARD -j ZTEPLUS_PAUSED",
		"ip6tables -t filter -F ZTEPLUS_PAUSED",
		"ip6tables -t filter -X ZTEPLUS_PAUSED",
	} {
		if !strings.Contains(clearCmds, want) {
			t.Fatalf("missing unpause cleanup cmd %q in:\n%s", want, clearCmds)
		}
	}

	// Pause still works when DNSHijack is false and when ip6tables fails.
	mr.cmds = nil
	mr.failV6 = true
	cfgNoHijack := cfg.Clone()
	cfgNoHijack.DNSHijack = false
	stNH := dp.Reconcile(context.Background(), cfgNoHijack)
	if !stNH.PausedActive || stNH.PausedCount != 2 || stNH.IPv4HijackActive {
		t.Fatalf("pause should remain active without DNS hijack or ip6tables: %+v", stNH)
	}

	// Remove unconditionally cleans both IPv4 and IPv6 ZTEPLUS_PAUSED.
	mr.cmds = nil
	mr.failV6 = false
	dp.Remove(context.Background())
	remCmds := strings.Join(mr.cmds, "\n")
	for _, want := range []string{
		"iptables -t filter -D FORWARD -j ZTEPLUS_PAUSED",
		"iptables -t filter -X ZTEPLUS_PAUSED",
		"ip6tables -t filter -D FORWARD -j ZTEPLUS_PAUSED",
		"ip6tables -t filter -X ZTEPLUS_PAUSED",
	} {
		if !strings.Contains(remCmds, want) {
			t.Fatalf("Remove missing %q in:\n%s", want, remCmds)
		}
	}

	// 3. Self-lockout guard in handleSaveConfig + ListClients paused flag.
	procDir := t.TempDir()
	_ = os.MkdirAll(filepath.Join(procDir, "net"), 0o755)
	arp := strings.Join([]string{
		"IP address HW type Flags HW address Mask Device",
		"192.168.5.10 0x1 0x2 aa:bb:cc:dd:ee:01 * br0",
		"192.168.5.20 0x1 0x2 bb:cc:dd:ee:ff:02 * br0",
	}, "\n") + "\n"
	_ = os.WriteFile(filepath.Join(procDir, "net", "arp"), []byte(arp), 0o644)

	dir := t.TempDir()
	mrHTTP := &mockRunner{prerout: "-P PREROUTING ACCEPT\n", input: "-P INPUT ACCEPT\n"}
	insp := NewSysInspector(mrHTTP, dir)
	insp.procRoot = procDir
	insp.leasePaths = nil
	if got := insp.LookupMACByIP("br0", "192.168.5.10"); got != "AA:BB:CC:DD:EE:01" {
		t.Fatalf("LookupMACByIP = %q, want AA:BB:CC:DD:EE:01", got)
	}
	cls := insp.ListClients("br0", nil, []string{"bb:cc:dd:ee:ff:02"})
	if len(cls) != 2 || cls[0].Paused || !cls[1].Paused {
		t.Fatalf("ListClients paused flag mismatch: %+v", cls)
	}
	mrHTTP.cmds = nil

	app := &App{
		configPath: filepath.Join(dir, "config.json"),
		dataDir:    dir,
		runDir:     dir,
		cfg:        DefaultConfig(),
		auth:       NewAuthManager(),
		adblock:    NewAdblock(),
		dns:        NewDNSServer(DefaultConfig(), NewAdblock(), nil, false),
		dataplane:  NewDataplane(mrHTTP),
		sys:        insp,
		stopCh:     make(chan struct{}),
	}
	var wSelf bytes.Buffer
	app.handleSaveConfig(&wSelf, httpReq{
		method:     "POST",
		path:       "/api/config",
		remoteHost: "192.168.5.10",
		body:       []byte(`{"paused_macs":["aa:bb:cc:dd:ee:01"]}`),
	})
	if !strings.Contains(wSelf.String(), "HTTP/1.1 400 Bad Request") || !strings.Contains(wSelf.String(), "cannot pause your own device") {
		t.Fatalf("self-lockout guard did not reject caller MAC: %s", wSelf.String())
	}
	if len(app.getConfig().PausedMACs) != 0 || len(mrHTTP.cmds) != 0 {
		t.Fatalf("self-lockout should not mutate config or run dataplane: paused=%v cmds=%d", app.getConfig().PausedMACs, len(mrHTTP.cmds))
	}

	// Pausing a DIFFERENT device succeeds.
	var wOther bytes.Buffer
	app.handleSaveConfig(&wOther, httpReq{
		method:     "POST",
		path:       "/api/config",
		remoteHost: "192.168.5.10",
		body:       []byte(`{"paused_macs":["bb:cc:dd:ee:ff:02"]}`),
	})
	if !strings.Contains(wOther.String(), "HTTP/1.1 200 OK") || !strings.Contains(wOther.String(), `"paused_active":true`) {
		t.Fatalf("pausing other device failed: %s", wOther.String())
	}
	if got := app.getConfig().PausedMACs; len(got) != 1 || got[0] != "BB:CC:DD:EE:FF:02" {
		t.Fatalf("unexpected paused_macs after save: %v", got)
	}
}

func TestLiteTLSPoolsEvictIdleAndCapConcurrentDials(t *testing.T) {
	now := int64(100 * time.Second)
	clock := func() int64 { return now }

	// 1. dotPool evicts expired idle connections on take() using monotonic time.
	dp := newDotPool()
	dp.nowNano = clock
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	tc := tls.Client(c1, &tls.Config{ServerName: "dns.alidns.com"})
	dp.put("k", tc)
	now += int64(idleTLSConnTTL) + int64(time.Second)
	if got := dp.take("k"); got != nil {
		t.Fatalf("dotPool returned expired idle conn: %v", got)
	}

	// 2. dohPool evicts expired idle connections on take() and put().
	hp := newDohPool()
	hp.nowNano = clock
	d1, d2 := net.Pipe()
	defer d1.Close()
	defer d2.Close()
	dc1 := &dohConn{conn: tls.Client(d1, &tls.Config{ServerName: "dns.alidns.com"}), br: bufio.NewReaderSize(d1, 256)}
	hp.put("k", dc1)
	now += int64(idleTLSConnTTL) + int64(time.Second)
	d3, d4 := net.Pipe()
	defer d3.Close()
	defer d4.Close()
	dc2 := &dohConn{conn: tls.Client(d3, &tls.Config{ServerName: "dns.alidns.com"}), br: bufio.NewReaderSize(d3, 256)}
	hp.put("k", dc2)
	if got := hp.take("k"); got != dc2 {
		t.Fatalf("dohPool expected fresh conn dc2, got %v", got)
	}
	if got := hp.take("k"); got != nil {
		t.Fatalf("dohPool should have evicted expired dc1, got %v", got)
	}

	// 3. acquireTLSDial respects maxConcurrentTLSDials and context cancellation.
	srv := NewDNSServer(DefaultConfig(), NewAdblock(), nil, false)
	var releases []func()
	for i := 0; i < maxConcurrentTLSDials; i++ {
		rel, err := srv.acquireTLSDial(context.Background())
		if err != nil {
			t.Fatalf("slot %d failed: %v", i, err)
		}
		releases = append(releases, rel)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if _, err := srv.acquireTLSDial(ctx); err == nil {
		t.Fatal("expected acquireTLSDial to block/cancel when all dial slots are held")
	}
	for _, rel := range releases {
		rel()
	}
	rel, err := srv.acquireTLSDial(context.Background())
	if err != nil {
		t.Fatalf("expected acquireTLSDial to succeed after release: %v", err)
	}
	rel()

	// 4. Local dial semaphore exhaustion (errTLSDialBusy) must NOT set dotBackoffUntil.
	udpConn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer udpConn.Close()
	go func() {
		buf := make([]byte, 512)
		for {
			n, addr, rerr := udpConn.ReadFrom(buf)
			if rerr != nil {
				return
			}
			if n >= dnsHeaderLen {
				resp := append([]byte(nil), buf[:n]...)
				resp[2] |= 0x80
				_, _ = udpConn.WriteTo(resp, addr)
			}
		}
	}()
	cfg := DefaultConfig()
	cfg.AllowUDPFallbk = true
	busySrv := NewDNSServer(cfg, NewAdblock(), nil, false)
	busySrv.overrideUpstreams = func() ([]UpstreamTarget, []UpstreamTarget) {
		return []UpstreamTarget{{Addr: "127.0.0.1:1", SNI: "dns.alidns.com", DoH: true, DoHPath: "/dns-query", DoHHost: "dns.alidns.com"}},
			[]UpstreamTarget{{Addr: udpConn.LocalAddr().String()}}
	}
	var held []func()
	for i := 0; i < maxConcurrentTLSDials; i++ {
		r, aerr := busySrv.acquireTLSDial(context.Background())
		if aerr != nil {
			t.Fatal(aerr)
		}
		held = append(held, r)
	}
	query := buildDNSQuery(0x1234, "busy.example.com", 1)
	if _, _, usedFB, ferr := busySrv.forwardUpstreamCtx(context.Background(), query); ferr != nil || !usedFB {
		for _, r := range held {
			r()
		}
		t.Fatalf("expected UDP fallback during dial throttle, usedFB=%v err=%v", usedFB, ferr)
	}
	for _, r := range held {
		r()
	}
	if got := busySrv.dotBackoffUntil.Load(); got != 0 {
		t.Fatalf("local dial throttle must NOT trigger global dotBackoffUntil, got %d", got)
	}

	// 5. Retrying DoH after a broken pooled conn forces a fresh dial instead of picking another dead pooled conn.
	_, caPool, srvCert := makeSelfSignedCAAndServer(t)
	dohLn, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{srvCert},
		MinVersion:   tls.VersionTLS12,
		NextProtos:   []string{"http/1.1"},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer dohLn.Close()
	go func() {
		for {
			c, aerr := dohLn.Accept()
			if aerr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				br := bufio.NewReaderSize(conn, 4096)
				if _, rerr := readLimitedLine(br, 2048); rerr != nil {
					return
				}
				cl := 0
				for {
					l, rerr := readLimitedLine(br, 2048)
					if rerr != nil || l == "" {
						break
					}
					if k, v, ok := strings.Cut(l, ":"); ok && strings.EqualFold(strings.TrimSpace(k), "content-length") {
						cl, _ = strconv.Atoi(strings.TrimSpace(v))
					}
				}
				reqBody := make([]byte, cl)
				if _, rerr := io.ReadFull(br, reqBody); rerr != nil {
					return
				}
				resp := append([]byte(nil), reqBody...)
				resp[2] |= 0x80
				_, _ = io.WriteString(conn, fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: %d\r\nConnection: close\r\n\r\n", len(resp)))
				_, _ = conn.Write(resp)
			}(c)
		}
	}()
	retrySrv := NewDNSServer(DefaultConfig(), NewAdblock(), caPool, false)
	target := UpstreamTarget{Addr: dohLn.Addr().String(), SNI: "dot.test", DoH: true, DoHPath: "/dns-query", DoHHost: "dot.test"}
	poolKey := target.Addr + "|" + target.SNI
	for i := 0; i < 2; i++ {
		p1, p2 := net.Pipe()
		_ = p2.Close()
		tc := tls.Client(p1, &tls.Config{ServerName: "dot.test"})
		retrySrv.dohPool.put(poolKey, &dohConn{conn: tc, br: bufio.NewReaderSize(tc, 256)})
	}
	if resp, err := retrySrv.queryDoHCtx(context.Background(), target, caPool, buildDNSQuery(0x5678, "retry.example.com", 1)); err != nil || len(resp) < dnsHeaderLen {
		t.Fatalf("DoH retry should bypass remaining dead pooled conn and dial fresh: err=%v len=%d", err, len(resp))
	}
}

// Test-only wrappers moved out of production files to keep the ARMv5 binary minimal.
func TestBlockedTimestampRFC3339(t *testing.T) {
	ab := NewAdblock()
	ab.RecordBlocked("ads.example.com", "A", "192.168.5.10", "adblock")
	recent := ab.RecentBlocked()
	if len(recent) != 1 {
		t.Fatalf("recent len = %d, want 1", len(recent))
	}
	if _, err := time.Parse(time.RFC3339, recent[0].Time); err != nil {
		t.Fatalf("BlockedEntry.Time %q is not valid RFC3339: %v", recent[0].Time, err)
	}

	// Ensure app.js timestamp formatter `ft` is not shadowed by `tf=d.traffic||{}`.
	jsSrc := string(appJS)
	if !strings.Contains(jsSrc, "const ft=") || !strings.Contains(jsSrc, "ft(x.time)") || strings.Contains(jsSrc, "tf(x.time)") {
		t.Fatal("app.js must use unshadowed ft(x.time) formatter for recent_blocked entries")
	}
}

func TestLiteUIPasswordGuidanceAndConfirmGuards(t *testing.T) {
	htmlStr := string(uiHTML)
	jsStr := string(appJS)

	for _, want := range []string{
		`<label for="ap">ZTEPlus 面板密码</label>`,
		`id="at"`,
		`<div id="acw" class="hd">`,
		`id="ac"`,
		`autocomplete="new-password"`,
		`忘记密码？在 ZTEPlus 工具箱勾选「重置为默认配置」修复重装`,
		`当前面板密码`,
		`新面板密码（至少 8 位）`,
		`确认新面板密码`,
		`id="np2"`,
	} {
		if !strings.Contains(htmlStr, want) {
			t.Errorf("ui.html missing expected password guidance fragment %q", want)
		}
	}

	for _, want := range []string{
		"current-password",
		"new-password",
		"两次输入的面板密码不一致，请核对",
		"两次输入的新面板密码不一致，请核对",
		"invalid password",
		"current password incorrect",
		"too many failed attempts, retry in 60s",
		"password must be at least 8 characters",
		"password already configured",
		`"np2"`,
		`c.required=!S.ps`,
		`$("at").onclick`,
	} {
		if !strings.Contains(jsStr, want) {
			t.Errorf("app.js missing expected password guidance fragment %q", want)
		}
	}
}

func LoadConfig(path string) (Config, error)      { return readConfig(path, false) }
func parseAdblockLine(line string) (string, bool) { return parseDomainLine(line, "") }
func crc32IEEE(data []byte) uint32                { return ^crc32Update(0xffffffff, data) }
func queryTCP(addr string, req []byte) ([]byte, error) {
	return queryTCPCtx(context.Background(), addr, req)
}
func readChunkedBody(br *bufio.Reader, maxBytes int64) ([]byte, error) {
	var buf bytes.Buffer
	if _, err := readChunkedToWriter(br, &buf, maxBytes); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func TestDecodeDNSNameBounds(t *testing.T) {
	label := strings.Repeat("AbC", 21)
	wire := bytes.Repeat([]byte("\x3f"+label), 4)
	want := strings.Join([]string{label, label, label, label}, ".")
	pkt := append(wire, 0)
	offset := len(pkt)
	for i := 1; i <= 17; i++ {
		ptr := 0
		if i > 1 {
			ptr = offset - 2
		}
		pkt = append(pkt, 0xc0|byte(ptr>>8), byte(ptr))
		got, next, err := decodeDNSName(pkt, offset)
		if i <= 16 {
			if err != nil || got != want || next != offset+2 {
				t.Fatalf("%d jumps: got %q, next %d, err %v", i, got, next, err)
			}
		} else if err == nil {
			t.Fatal("accepted 17 jumps")
		}
		offset += 2
	}
	for _, bad := range [][]byte{
		{0xc0}, {0xc0, 2}, {0xc0, 0},
		append(bytes.Clone(wire), 1, 'x', 0),
		append([]byte{1, 'x'}, pkt...),
	} {
		if _, _, err := decodeDNSName(bad, 0); err == nil {
			t.Fatalf("accepted malformed name of %d bytes", len(bad))
		}
	}
}

func TestClearingAdblockURLRemovesRAMLiveFeedImmediately(t *testing.T) {
	mr := &mockRunner{prerout: "-P PREROUTING ACCEPT\n"}
	app, addr := newTestApp(t, mr)
	defer app.CloseHTTP()
	tok, _ := app.auth.NewSession()
	hdr := map[string]string{"Cookie": sessionCookieName + "=" + tok}

	// Seed an active RAM subscription feed and matching config URL.
	livePath := filepath.Join(app.runDir, "ads-live.txt")
	if err := os.WriteFile(livePath, []byte("ads1.example.com\nads2.example.com\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := app.getConfig()
	cfg.AdblockEnabled = true
	cfg.AdblockURL = "https://lists.example.com/ads.txt"
	app.setConfig(cfg)
	if n, src, err := app.adblock.Reload(cfg, app.dataDir, app.runDir); err != nil || n != 2 || src != "ram:ads-live.txt" {
		t.Fatalf("initial Reload = (%d, %s, %v), want (2, ram:ads-live.txt, nil)", n, src, err)
	}

	// Clearing adblock_url via POST /api/config must delete ads-live.txt and reload immediately.
	st, _, body := doRawHTTP(t, addr, "POST", "/api/config", `{"adblock_url":""}`, hdr)
	if st != 200 || !strings.Contains(body, `"ok":true`) {
		t.Fatalf("clear adblock_url = (%d, %s), want 200 ok", st, body)
	}
	if _, err := os.Stat(livePath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("ads-live.txt still exists after clearing adblock_url: %v", err)
	}
	rules, src, _ := app.adblock.Stats()
	if rules != 0 || src != "none" {
		t.Fatalf("after clearing adblock_url: rules=%d src=%q, want 0 none", rules, src)
	}
	if blocked, _ := app.adblock.Match("ads1.example.com"); blocked {
		t.Fatal("stale subscription rule still blocked after unsubscribe")
	}

	// Even if adblock_url in config was already empty (e.g. one-off refresh), saving adblock_url="" also clears ads-live.txt.
	if err := os.WriteFile(livePath, []byte("oneoff.example.com\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if n, src, err := app.adblock.Reload(app.getConfig(), app.dataDir, app.runDir); err != nil || n != 1 || src != "ram:ads-live.txt" {
		t.Fatalf("one-off Reload = (%d, %s, %v)", n, src, err)
	}
	st, _, body = doRawHTTP(t, addr, "POST", "/api/config", `{"adblock_url":""}`, hdr)
	if st != 200 || !strings.Contains(body, `"ok":true`) {
		t.Fatalf("second clear adblock_url = (%d, %s)", st, body)
	}
	if rules, src, _ := app.adblock.Stats(); rules != 0 || src != "none" {
		t.Fatalf("after second clear: rules=%d src=%q, want 0 none", rules, src)
	}

	// In-flight refresh started before URL clear must discard its downloaded list.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	inFlight := make(chan struct{})
	release := make(chan struct{})
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		buf := make([]byte, 1024)
		_, _ = conn.Read(buf)
		close(inFlight)
		<-release
		_, _ = conn.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 27\r\nConnection: close\r\n\r\n0.0.0.0 late-ad.example.com"))
	}()
	cfg2 := app.getConfig()
	cfg2.AdblockEnabled = true
	cfg2.AdblockURL = "http://lists.example.com/ads.txt"
	app.setConfig(cfg2)

	hostPort := ln.Addr().String()
	done := make(chan error, 1)
	go func() {
		_, _, err := app.adblock.refreshFromURLWith(
			context.Background(),
			"http://lists.example.com/ads.txt",
			cfg2,
			app.runDir,
			nil,
			func(context.Context, string) (netip.Addr, error) { return netip.MustParseAddr("93.184.216.34"), nil },
			func(ctx context.Context, network, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, network, hostPort)
			},
		)
		done <- err
	}()
	<-inFlight
	st, _, body = doRawHTTP(t, addr, "POST", "/api/config", `{"adblock_url":""}`, hdr)
	if st != 200 || !strings.Contains(body, `"ok":true`) {
		close(release)
		t.Fatalf("clear during in-flight fetch = (%d, %s)", st, body)
	}
	close(release)
	if err := <-done; err != nil {
		t.Fatalf("in-flight refresh returned err=%v", err)
	}
	if _, err := os.Stat(livePath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("in-flight fetch resurrected ads-live.txt after clear: %v", err)
	}
	if rules, src, _ := app.adblock.Stats(); rules != 0 || src != "none" {
		t.Fatalf("in-flight fetch resurrected rules=%d src=%q, want 0 none", rules, src)
	}
}

func TestAdblockSchedulerColdBootAndRetryBackoff(t *testing.T) {
	dir := t.TempDir()
	cfg := DefaultConfig()
	cfg.AdblockEnabled = true
	cfg.AdblockURL = "https://lists.example.com/ads.txt"
	cfg.AdblockRefreshHours = 24 // 24 * 10ms = 240ms full cycle

	var calls atomic.Int32
	callTimes := make(chan time.Time, 8)
	app := &App{
		configPath:         filepath.Join(dir, "config.json"),
		dataDir:            dir,
		runDir:             dir,
		cfg:                cfg,
		auth:               NewAuthManager(),
		adblock:            NewAdblock(),
		dataplane:          NewDataplane(&mockRunner{}),
		sys:                NewSysInspector(&mockRunner{}, dir),
		stopCh:             make(chan struct{}),
		refreshWakeCh:      make(chan struct{}, 1),
		adblockRefreshUnit: 10 * time.Millisecond,
		adblockRefreshFn: func(ctx context.Context, url string, c Config) (int, int, error) {
			n := calls.Add(1)
			callTimes <- time.Now()
			if n <= 2 {
				return 0, 0, errors.New("wan not ready yet")
			}
			return 42, 1024, nil
		},
	}

	started := time.Now()
	app.StartAdblockScheduler()
	defer app.CloseHTTP()

	// Cold boot without RAM feed must fire promptly (well before 240ms full cycle),
	// and two transient failures must retry via short backoff instead of waiting 240ms.
	var ts [3]time.Time
	for i := 0; i < 3; i++ {
		select {
		case ts[i] = <-callTimes:
		case <-time.After(1 * time.Second):
			t.Fatalf("timed out waiting for cold-boot refresh attempt #%d", i+1)
		}
	}
	if elapsed := ts[2].Sub(started); elapsed >= 200*time.Millisecond {
		t.Fatalf("3 cold-boot attempts took %v, expected short backoff well under full 240ms interval", elapsed)
	}
	// After succeeding on attempt #3, it must settle into the normal 240ms interval (no immediate 4th call).
	select {
	case extra := <-callTimes:
		if dt := extra.Sub(ts[2]); dt < 150*time.Millisecond {
			t.Fatalf("unexpected early 4th refresh %v after success (want ~240ms interval)", dt)
		}
	case <-time.After(100 * time.Millisecond):
	}
	app.CloseHTTP()

	// Warm restart with existing ram:ads-live.txt must NOT trigger an immediate cold-boot fetch.
	warmDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(warmDir, "ads-live.txt"), []byte("ads.example.com\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	warmAdblock := NewAdblock()
	if n, src, err := warmAdblock.Reload(cfg, warmDir, warmDir); err != nil || n != 1 || src != "ram:ads-live.txt" {
		t.Fatalf("warm Reload = (%d, %s, %v)", n, src, err)
	}
	var warmCalls atomic.Int32
	warmApp := &App{
		configPath:         filepath.Join(warmDir, "config.json"),
		dataDir:            warmDir,
		runDir:             warmDir,
		cfg:                cfg,
		auth:               NewAuthManager(),
		adblock:            warmAdblock,
		dataplane:          NewDataplane(&mockRunner{}),
		sys:                NewSysInspector(&mockRunner{}, warmDir),
		stopCh:             make(chan struct{}),
		refreshWakeCh:      make(chan struct{}, 1),
		adblockRefreshUnit: 20 * time.Millisecond, // 24 * 20ms = 480ms
		adblockRefreshFn: func(ctx context.Context, url string, c Config) (int, int, error) {
			warmCalls.Add(1)
			return 1, 16, nil
		},
	}
	warmApp.StartAdblockScheduler()
	time.Sleep(100 * time.Millisecond)
	warmApp.CloseHTTP()
	if got := warmCalls.Load(); got != 0 {
		t.Fatalf("warm restart with ram:ads-live.txt triggered %d early refreshes, want 0", got)
	}
}
