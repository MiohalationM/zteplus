package dnsguard

import (
	"encoding/binary"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

func TestUpstreamLoopbackListenerLoopFreeAndCached(t *testing.T) {
	// Fake stock/upstream DNS returning 203.0.113.42 for any A query.
	var upCalls atomic.Int32
	upPC, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer upPC.Close()
	go func() {
		buf := make([]byte, 512)
		for {
			n, addr, err := upPC.ReadFrom(buf)
			if err != nil {
				return
			}
			upCalls.Add(1)
			if _, err := parseQueryView(buf[:n]); err != nil {
				continue
			}
			resp := buildStaticAResponse(buf[:n], [4]byte{203, 0, 113, 42})
			_, _ = upPC.WriteTo(resp, addr)
		}
	}()

	// Fake plugin DNS returning 198.18.0.99 to prove :1054 still routes to the
	// plugin while UpstreamAddr() bypasses it completely (loop-free).
	var pluginCalls atomic.Int32
	plugPC, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer plugPC.Close()
	go func() {
		buf := make([]byte, 512)
		for {
			n, addr, err := plugPC.ReadFrom(buf)
			if err != nil {
				return
			}
			pluginCalls.Add(1)
			if _, err := parseQueryView(buf[:n]); err != nil {
				continue
			}
			resp := buildStaticAResponse(buf[:n], [4]byte{198, 18, 0, 99})
			_, _ = plugPC.WriteTo(resp, addr)
		}
	}()

	srv := New(Config{
		Listen:         "127.0.0.1:0",
		UpstreamListen: "127.0.0.1:0",
		Upstream:       upPC.LocalAddr().String(),
		Blacklist:      []string{"ads.example.com"},
		Resolver: &ResolverConfig{
			Strategy:      "fastest",
			Upstreams:     []ResolverUpstream{{ID: "test-udp", Address: upPC.LocalAddr().String(), Role: "domestic"}},
			StockAddress:  upPC.LocalAddr().String(),
			StockFallback: true,
			CacheEnabled:  true,
			CacheSize:     64,
			MinTTL:        30,
			MaxTTL:        300,
		},
	})
	if err := srv.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer srv.Close()

	upAddr := srv.UpstreamAddr()
	if upAddr == "" {
		t.Fatal("expected non-empty UpstreamAddr")
	}
	host, _, err := net.SplitHostPort(upAddr)
	if err != nil || host != "127.0.0.1" {
		t.Fatalf("UpstreamAddr = %q, want 127.0.0.1:<port>", upAddr)
	}

	// Attach plugin DNS on main :1054 listener.
	if err := srv.AttachPluginDNS("demo-dns", plugPC.LocalAddr().String(), PluginDNSScope{Mode: "lan"}); err != nil {
		t.Fatalf("AttachPluginDNS: %v", err)
	}

	// 1. A LAN client querying the main :1054 pipeline hits the plugin (198.18.0.99).
	qMain := buildBridgeTestQuery(0x1111, "video.example.com", 1)
	respMain := srv.Process(qMain, "192.168.5.10", "udp")
	if ips := AnswerIPs(respMain); len(ips) != 1 || ips[0] != "198.18.0.99" {
		t.Fatalf("main listener LAN client ips = %v, want [198.18.0.99]", ips)
	}
	if pluginCalls.Load() != 1 {
		t.Fatalf("pluginCalls = %d, want 1", pluginCalls.Load())
	}

	// 2. Querying UpstreamAddr via UDP bypasses plugin and uses host upstream + cache.
	qUp1 := buildBridgeTestQuery(0x2222, "video.example.com", 1)
	respUp1 := exchangeBridgeUDP(t, upAddr, qUp1)
	if ips := AnswerIPs(respUp1); len(ips) != 1 || ips[0] != "203.0.113.42" {
		t.Fatalf("upstream UDP ips = %v, want [203.0.113.42]", ips)
	}
	if pluginCalls.Load() != 1 {
		t.Fatalf("UpstreamAddr unexpectedly called plugin (calls=%d)", pluginCalls.Load())
	}
	if upCalls.Load() != 1 {
		t.Fatalf("upCalls = %d, want 1", upCalls.Load())
	}

	// 3. Second query over TCP hits the shared LRU cache (no extra upstream roundtrip).
	qUp2 := buildBridgeTestQuery(0x3333, "video.example.com", 1)
	respUp2 := exchangeBridgeTCP(t, upAddr, qUp2)
	if ips := AnswerIPs(respUp2); len(ips) != 1 || ips[0] != "203.0.113.42" {
		t.Fatalf("upstream TCP ips = %v, want [203.0.113.42]", ips)
	}
	if upCalls.Load() != 1 {
		t.Fatalf("expected cache hit on TCP upstream query, upCalls = %d", upCalls.Load())
	}

	// 4. UpstreamAddr does not double-block or pollute LAN adblock/allowed stats.
	qAd := buildBridgeTestQuery(0x4444, "ads.example.com", 1)
	respAd := exchangeBridgeUDP(t, upAddr, qAd)
	if ips := AnswerIPs(respAd); len(ips) != 1 || ips[0] != "203.0.113.42" {
		t.Fatalf("upstream listener should not adblock plugin upstream queries: ips=%v", ips)
	}
	if st := srv.Stats(); st.BlockedToday != 0 || st.AllowedToday != 1 {
		t.Fatalf("upstream queries polluted LAN counters: %+v", st)
	}
}

func TestUpstreamListenRejectsNonLoopback(t *testing.T) {
	srv := New(Config{
		Listen:         "127.0.0.1:0",
		UpstreamListen: "0.0.0.0:0",
		Upstream:       "127.0.0.1:53",
	})
	if err := srv.Start(); err == nil {
		_ = srv.Close()
		t.Fatal("expected non-loopback UpstreamListen to be rejected")
	}
}

func buildBridgeTestQuery(id uint16, name string, qtype uint16) []byte {
	var out []byte
	out = append(out, byte(id>>8), byte(id), 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0)
	start := 0
	for i := 0; i <= len(name); i++ {
		if i == len(name) || name[i] == '.' {
			seg := name[start:i]
			if len(seg) > 0 {
				out = append(out, byte(len(seg)))
				out = append(out, seg...)
			}
			start = i + 1
		}
	}
	out = append(out, 0, byte(qtype>>8), byte(qtype), 0, 1)
	return out
}

func buildStaticAResponse(req []byte, ip [4]byte) []byte {
	resp := make([]byte, 0, len(req)+16)
	resp = append(resp, req[0], req[1], 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0)
	resp = append(resp, req[12:]...)
	resp = append(resp, 0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, ip[0], ip[1], ip[2], ip[3])
	return resp
}

func exchangeBridgeUDP(t *testing.T, addr string, req []byte) []byte {
	t.Helper()
	c, err := net.DialTimeout("udp", addr, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := c.Write(req); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 512)
	n, err := c.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	return buf[:n]
}

func exchangeBridgeTCP(t *testing.T, addr string, req []byte) []byte {
	t.Helper()
	c, err := net.DialTimeout("tcp", addr, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(2 * time.Second))
	var lb [2]byte
	binary.BigEndian.PutUint16(lb[:], uint16(len(req)))
	if _, err := c.Write(append(lb[:], req...)); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(c, lb[:]); err != nil {
		t.Fatal(err)
	}
	resp := make([]byte, binary.BigEndian.Uint16(lb[:]))
	if _, err := io.ReadFull(c, resp); err != nil {
		t.Fatal(err)
	}
	return resp
}
