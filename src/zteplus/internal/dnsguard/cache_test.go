package dnsguard

import (
	"encoding/binary"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

// answerWithTTL builds a single-answer response with an explicit TTL.
func answerWithTTL(query []byte, ip net.IP, ttl uint32) []byte {
	resp := answerFor(query, ip)
	// answerFor appends: name(2) type(2) class(2) ttl(4) rdlen(2) rdata
	// Locate the TTL by walking from the end for an A record.
	n := len(resp)
	if ip.To4() != nil {
		// last 4 bytes are the address; TTL is 10 bytes before rdata start.
		ttlOff := n - 4 - 2 - 4
		binary.BigEndian.PutUint32(resp[ttlOff:ttlOff+4], ttl)
	}
	return resp
}

func cacheServer(t *testing.T, up string, minTTL, maxTTL int) *Server {
	t.Helper()
	return New(Config{
		Upstream: up,
		Resolver: &ResolverConfig{
			CacheEnabled: true, CacheSize: 8, MinTTL: minTTL, MaxTTL: maxTTL,
			Upstreams: []ResolverUpstream{{ID: "a", Name: "a", Address: up, Role: "domestic"}},
		},
	})
}

func TestCacheHitRewritesIDAndDecrementsTTL(t *testing.T) {
	var now = time.Unix(1_700_000_000, 0)
	clock := func() time.Time { return now }
	var queries atomic.Int32
	up, stop := startTTLUpstream(t, 120, &queries)
	defer stop()
	s := New(Config{
		Now:      clock,
		Upstream: up,
		Resolver: &ResolverConfig{
			CacheEnabled: true, CacheSize: 8, MinTTL: 30, MaxTTL: 600,
			Upstreams: []ResolverUpstream{{ID: "a", Name: "a", Address: up, Role: "domestic"}},
		},
	})
	s.now = clock
	s.getResolver().now = clock

	first := s.Process(makeQuery("ttl.example", typeA, 0x1000), "127.0.0.1", "udp")
	if rc := ResponseRCode(first); rc != 0 {
		t.Fatalf("rcode=%d", rc)
	}
	if got := queryTTL(t, first); got != 120 {
		t.Fatalf("upstream TTL=%d", got)
	}
	now = now.Add(20 * time.Second)
	second := s.Process(makeQuery("ttl.example", typeA, 0x2000), "127.0.0.1", "udp")
	if id := binary.BigEndian.Uint16(second[0:2]); id != 0x2000 {
		t.Fatalf("transaction id not rewritten: %#x", id)
	}
	if got := queryTTL(t, second); got != 100 {
		t.Fatalf("cached TTL=%d want 100", got)
	}
	if queries.Load() != 1 {
		t.Fatalf("upstream queried %d times, want 1", queries.Load())
	}
	stats := s.CacheStats()
	if stats.Hits != 1 || stats.Misses != 1 || stats.Entries != 1 {
		t.Fatalf("stats=%+v", stats)
	}
	if stats.HitRate <= 0 || stats.HitRate >= 1 {
		t.Fatalf("hit rate=%v", stats.HitRate)
	}
}

func TestCacheExpiryRequeries(t *testing.T) {
	var now = time.Unix(1_700_000_000, 0)
	clock := func() time.Time { return now }
	var queries atomic.Int32
	up, stop := startTTLUpstream(t, 40, &queries)
	defer stop()
	s := New(Config{
		Now:      clock,
		Upstream: up,
		Resolver: &ResolverConfig{
			CacheEnabled: true, CacheSize: 8, MinTTL: 30, MaxTTL: 600,
			Upstreams: []ResolverUpstream{{ID: "a", Name: "a", Address: up, Role: "domestic"}},
		},
	})
	s.now = clock
	s.getResolver().now = clock
	s.Process(makeQuery("expire.example", typeA, 1), "127.0.0.1", "udp")
	now = now.Add(41 * time.Second)
	s.Process(makeQuery("expire.example", typeA, 2), "127.0.0.1", "udp")
	if queries.Load() != 2 {
		t.Fatalf("expired entry not re-queried: %d", queries.Load())
	}
}

func TestCacheClampsTTL(t *testing.T) {
	var now = time.Unix(1_700_000_000, 0)
	clock := func() time.Time { return now }
	var queries atomic.Int32
	up, stop := startTTLUpstream(t, 5, &queries)
	defer stop()
	s := New(Config{
		Now:      clock,
		Upstream: up,
		Resolver: &ResolverConfig{
			CacheEnabled: true, CacheSize: 8, MinTTL: 60, MaxTTL: 600,
			Upstreams: []ResolverUpstream{{ID: "a", Name: "a", Address: up, Role: "domestic"}},
		},
	})
	s.now = clock
	s.getResolver().now = clock
	s.Process(makeQuery("clamp.example", typeA, 1), "127.0.0.1", "udp")
	// A 5 s upstream TTL is clamped up to MinTTL=60, so 30 s later it is alive.
	now = now.Add(30 * time.Second)
	s.Process(makeQuery("clamp.example", typeA, 2), "127.0.0.1", "udp")
	if queries.Load() != 1 {
		t.Fatalf("clamped entry re-queried early: %d", queries.Load())
	}
}

func TestCacheSkipsServfailAndTruncated(t *testing.T) {
	c := NewCache(4, 0, 600)
	now := time.Unix(1_700_000_000, 0)
	q := makeQuery("skip.example", typeA, 1)
	parsed, err := ParseQuery(q)
	if err != nil {
		t.Fatal(err)
	}
	servfail := BuildResponse(parsed, rcodeServFail)
	c.Put(cacheKey(parsed), servfail, now)
	trunc := answerFor(q, net.ParseIP(realIP))
	trunc[2] |= 0x02
	c.Put(cacheKey(parsed), trunc, now)
	if got := c.Len(); got != 0 {
		t.Fatalf("uncacheable responses stored: %d", got)
	}
	// A NOERROR answer is stored.
	c.Put(cacheKey(parsed), answerFor(q, net.ParseIP(realIP)), now)
	if got := c.Len(); got != 1 {
		t.Fatalf("cacheable answer dropped: %d", got)
	}
}

func TestCacheNXDOMAINClampedTo60s(t *testing.T) {
	c := NewCache(4, 30, 3600)
	now := time.Unix(1_700_000_000, 0)
	q := makeQuery("nx.example", typeA, 1)
	parsed, _ := ParseQuery(q)
	// Build an NXDOMAIN with an authority SOA-ish TTL of 900 s.
	nx := BuildResponse(parsed, rcodeNXDomain)
	// Add one authority record with a 900 s TTL: name pointer, type SOA,
	// class IN, TTL 900, rdlen 0.
	nx[8], nx[9] = 0, 1
	nx = append(nx, 0xc0, 0x0c, 0, 6, 0, 1, 0, 0, 3, 0x84, 0, 0)
	c.Put(cacheKey(parsed), nx, now)
	if c.Len() != 1 {
		t.Fatal("NXDOMAIN not cached")
	}
	// At 61 s the entry must be gone because the negative TTL is capped at 60.
	if _, ok := c.Get(cacheKey(parsed), 1, now.Add(61*time.Second)); ok {
		t.Fatal("NXDOMAIN cached longer than 60s")
	}
}

func TestCacheLRUEviction(t *testing.T) {
	c := NewCache(2, 0, 600)
	now := time.Unix(1_700_000_000, 0)
	for i, name := range []string{"a.example", "b.example", "c.example"} {
		q := makeQuery(name, typeA, uint16(i))
		parsed, _ := ParseQuery(q)
		c.Put(cacheKey(parsed), answerFor(q, net.ParseIP(realIP)), now)
	}
	if c.Len() != 2 {
		t.Fatalf("capacity not enforced: %d", c.Len())
	}
	// a.example was the oldest and must have been evicted.
	q := makeQuery("a.example", typeA, 9)
	parsed, _ := ParseQuery(q)
	if _, ok := c.Get(cacheKey(parsed), 9, now); ok {
		t.Fatal("oldest entry survived eviction")
	}
}

func TestListMutationClearsCache(t *testing.T) {
	up, stop := startUpstream(t, "udp")
	defer stop()
	s := cacheServer(t, up, 30, 600)
	query := func(id uint16) { s.Process(makeQuery("mutate.example", typeA, id), "127.0.0.1", "udp") }
	query(1)
	if s.CacheStats().Entries != 1 {
		t.Fatal("cache not populated")
	}
	for _, mutate := range []func() error{
		func() error { return s.AddWhitelist("other.example") },
		func() error { return s.RemoveWhitelist("other.example") },
		func() error { return s.AddBlacklist("blocked.example") },
		func() error { return s.RemoveBlacklist("blocked.example") },
	} {
		query(2)
		if s.CacheStats().Entries == 0 {
			t.Fatal("cache empty before mutation")
		}
		if err := mutate(); err != nil {
			t.Fatal(err)
		}
		if got := s.CacheStats().Entries; got != 0 {
			t.Fatalf("list mutation did not clear cache: %d", got)
		}
	}
	query(3)
	s.SetImport(mustImport(t))
	if s.CacheStats().Entries != 0 {
		t.Fatal("SetImport did not clear cache")
	}
	query(4)
	s.Pause(time.Minute)
	if s.CacheStats().Entries != 0 {
		t.Fatal("Pause did not clear cache")
	}
	query(5)
	s.Resume()
	if s.CacheStats().Entries != 0 {
		t.Fatal("Resume did not clear cache")
	}
	query(6)
	if n := s.ClearCache(); n != 1 {
		t.Fatalf("ClearCache cleared %d", n)
	}
}

func mustImport(t *testing.T) *Import {
	t.Helper()
	rules, err := ParseImport("||ads.example^\n")
	if err != nil {
		t.Fatal(err)
	}
	return rules
}

// TestSmartPathIsolatedFromRealIPCache is the hard isolation requirement:
// :1055 must never read or write the :1054 cache.
func TestSmartPathIsolatedFromRealIPCache(t *testing.T) {
	up, stop := startUpstream(t, "udp")
	defer stop()
	real := cacheServer(t, up, 30, 600)
	smart := real.Smart("127.0.0.1:0", up)
	if smart.ResolverEnabled() {
		t.Fatal("Smart path received the optimiser")
	}
	// A query through :1055 must not populate the :1054 cache.
	smart.Process(makeQuery("smart.example", typeA, 1), "127.0.0.1", "udp")
	if got := real.CacheStats().Entries; got != 0 {
		t.Fatalf("Smart wrote into the real-IP cache: %d", got)
	}
	// Populate the real cache, then confirm Smart still bypasses it.
	real.Process(makeQuery("real.example", typeA, 2), "127.0.0.1", "udp")
	if got := real.CacheStats().Entries; got != 1 {
		t.Fatalf("real cache=%d", got)
	}
	before := real.CacheStats().Hits
	smart.Process(makeQuery("real.example", typeA, 3), "127.0.0.1", "udp")
	if got := real.CacheStats().Hits; got != before {
		t.Fatalf("Smart read the real-IP cache: hits %d -> %d", before, got)
	}
	// And clearing via the Smart handle must not touch the real cache.
	if n := smart.ClearCache(); n != 0 {
		t.Fatalf("Smart cleared %d real entries", n)
	}
	if got := real.CacheStats().Entries; got != 1 {
		t.Fatalf("Smart.ClearCache affected the real cache: %d", got)
	}
}

// startTTLUpstream answers every query with the given TTL and counts them.
func startTTLUpstream(t *testing.T, ttl uint32, count *atomic.Int32) (string, func()) {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		buf := make([]byte, 1500)
		for {
			select {
			case <-done:
				return
			default:
			}
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			count.Add(1)
			resp := answerWithTTL(append([]byte(nil), buf[:n]...), net.ParseIP(realIP), ttl)
			_, _ = pc.WriteTo(resp, addr)
		}
	}()
	return pc.LocalAddr().String(), func() { close(done); _ = pc.Close() }
}

func queryTTL(t *testing.T, msg []byte) uint32 {
	t.Helper()
	offsets, _, err := ttlFields(msg)
	if err != nil || len(offsets) == 0 {
		t.Fatalf("no TTL field: %v", err)
	}
	return binary.BigEndian.Uint32(msg[offsets[0] : offsets[0]+4])
}

func makeQueryWithFlags(name string, qtype, id, flags uint16, edns bool, udpSize uint16, doBit bool) []byte {
	q := makeQuery(name, qtype, id)
	binary.BigEndian.PutUint16(q[2:4], flags)
	if !edns {
		return q
	}
	binary.BigEndian.PutUint16(q[10:12], 1) // ARCOUNT = 1
	var opt [11]byte
	opt[0] = 0 // root owner name
	binary.BigEndian.PutUint16(opt[1:3], typeOPT)
	binary.BigEndian.PutUint16(opt[3:5], udpSize)
	if doBit {
		binary.BigEndian.PutUint32(opt[5:9], ednsFlagDO)
	}
	// opt[9:11] = 0 (RDLEN = 0)
	return append(q, opt[:]...)
}

func largeAnswer(t *testing.T, query []byte, txtCount int) []byte {
	t.Helper()
	q, err := ParseQuery(query)
	if err != nil {
		t.Fatal(err)
	}
	out := make([]byte, 12)
	binary.BigEndian.PutUint16(out[0:2], q.ID)
	binary.BigEndian.PutUint16(out[2:4], 0x8180)
	binary.BigEndian.PutUint16(out[4:6], 1)
	binary.BigEndian.PutUint16(out[6:8], uint16(1+txtCount))
	out = append(out, q.Question...)
	// A record.
	out = append(out, 0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 120, 0, 4)
	out = append(out, net.ParseIP(realIP).To4()...)
	// Multiple valid 120-byte TXT records to exceed 512 bytes cleanly.
	payload := make([]byte, 120)
	for i := range payload {
		payload[i] = 'a'
	}
	for range txtCount {
		out = append(out, 0xc0, 0x0c, 0, 16, 0, 1, 0, 0, 0, 120)
		var rdlen [2]byte
		binary.BigEndian.PutUint16(rdlen[:], uint16(len(payload)+1))
		out = append(out, rdlen[:]...)
		out = append(out, byte(len(payload)))
		out = append(out, payload...)
	}
	return out
}

func TestCacheKeyQuerySemanticsAndOpcode(t *testing.T) {
	// Verify ParseQuery extracts header flags + EDNS0 DO & clamped UDP payload size.
	qPlain, err := ParseQuery(makeQueryWithFlags("sec.example", typeA, 1, flagRD, false, 0, false))
	if err != nil {
		t.Fatal(err)
	}
	if !qPlain.RD || qPlain.CD || qPlain.AD || qPlain.DO || qPlain.EDNS0 || qPlain.UDPSize != 512 || qPlain.Opcode != 0 {
		t.Fatalf("unexpected plain parse: %+v", qPlain)
	}
	qEDNSSmall, err := ParseQuery(makeQueryWithFlags("sec.example", typeA, 2, flagRD|flagAD|flagCD, true, 256, true))
	if err != nil {
		t.Fatal(err)
	}
	if !qEDNSSmall.RD || !qEDNSSmall.AD || !qEDNSSmall.CD || !qEDNSSmall.DO || !qEDNSSmall.EDNS0 || qEDNSSmall.UDPSize != 512 {
		t.Fatalf("unexpected small-EDNS parse: %+v", qEDNSSmall)
	}
	qEDNSBig, err := ParseQuery(makeQueryWithFlags("sec.example", typeA, 3, flagRD, true, 8192, false))
	if err != nil {
		t.Fatal(err)
	}
	if qEDNSBig.UDPSize != 4096 || qEDNSBig.DO || !qEDNSBig.EDNS0 {
		t.Fatalf("unexpected big-EDNS parse: %+v", qEDNSBig)
	}

	// Upstream returns a distinct IP per flag combination so cache cross-pollution
	// is immediately caught in addition to upstream hit counting.
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	var queries atomic.Int32
	go func() {
		buf := make([]byte, 2048)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			queries.Add(1)
			pkt := append([]byte(nil), buf[:n]...)
			parsed, perr := ParseQuery(pkt)
			if perr != nil {
				continue
			}
			lastOctet := byte(10)
			if parsed.DO {
				lastOctet += 1
			}
			if parsed.CD {
				lastOctet += 2
			}
			if parsed.AD {
				lastOctet += 4
			}
			if !parsed.RD {
				lastOctet += 8
			}
			if parsed.Opcode != 0 {
				lastOctet += 16
			}
			ip := net.IPv4(203, 0, 113, lastOctet)
			_, _ = pc.WriteTo(answerWithTTL(pkt, ip, 120), addr)
		}
	}()

	s := cacheServer(t, pc.LocalAddr().String(), 30, 600)

	check := func(desc string, q []byte, wantIP string, wantUpstream int32) {
		t.Helper()
		resp := s.Process(q, "127.0.0.1", "udp")
		ip, ok := AnswerA(resp)
		if !ok || ip != wantIP {
			t.Fatalf("%s: got ip=%q ok=%v want %s (rcode=%d)", desc, ip, ok, wantIP, ResponseRCode(resp))
		}
		if got := queries.Load(); got != wantUpstream {
			t.Fatalf("%s: upstream queries=%d want %d", desc, got, wantUpstream)
		}
	}

	// Plain RD=1, DO=0, CD=0, AD=0 -> miss then hit.
	check("DO=0 first", makeQueryWithFlags("sec.example", typeA, 10, flagRD, false, 0, false), "203.0.113.10", 1)
	check("DO=0 cached", makeQueryWithFlags("sec.example", typeA, 11, flagRD, false, 0, false), "203.0.113.10", 1)

	// DO=1 -> distinct cache key -> miss then hit.
	check("DO=1 first", makeQueryWithFlags("sec.example", typeA, 12, flagRD, true, 1232, true), "203.0.113.11", 2)
	check("DO=1 cached", makeQueryWithFlags("sec.example", typeA, 13, flagRD, true, 1232, true), "203.0.113.11", 2)

	// CD=1 -> distinct cache key -> miss then hit.
	check("CD=1 first", makeQueryWithFlags("sec.example", typeA, 14, flagRD|flagCD, false, 0, false), "203.0.113.12", 3)
	check("CD=1 cached", makeQueryWithFlags("sec.example", typeA, 15, flagRD|flagCD, false, 0, false), "203.0.113.12", 3)

	// AD=1 -> distinct cache key -> miss then hit.
	check("AD=1 first", makeQueryWithFlags("sec.example", typeA, 16, flagRD|flagAD, false, 0, false), "203.0.113.14", 4)
	check("AD=1 cached", makeQueryWithFlags("sec.example", typeA, 17, flagRD|flagAD, false, 0, false), "203.0.113.14", 4)

	// RD=0 -> distinct cache key -> miss.
	check("RD=0 first", makeQueryWithFlags("sec.example", typeA, 18, 0, false, 0, false), "203.0.113.18", 5)

	// Confirm original DO=0 entry was never polluted.
	check("DO=0 still clean", makeQueryWithFlags("sec.example", typeA, 19, flagRD, false, 0, false), "203.0.113.10", 5)

	// Non-standard opcode (opcode=2 STATUS) must never be cached.
	nonStd := makeQueryWithFlags("sec.example", typeA, 20, flagRD|(2<<11), false, 0, false)
	check("opcode=2 first", nonStd, "203.0.113.26", 6)
	nonStd2 := makeQueryWithFlags("sec.example", typeA, 21, flagRD|(2<<11), false, 0, false)
	check("opcode=2 second not cached", nonStd2, "203.0.113.26", 7)
}

func TestUDPTruncatesLargeCachedResponseAndTCPOrEDNSGetsFull(t *testing.T) {
	// TCP upstream returning a valid ~750-byte response (exceeds 512-byte classic UDP).
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	var upstreamHits atomic.Int32
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				var lb [2]byte
				if _, err := io.ReadFull(c, lb[:]); err != nil {
					return
				}
				n := int(binary.BigEndian.Uint16(lb[:]))
				req := make([]byte, n)
				if _, err := io.ReadFull(c, req); err != nil {
					return
				}
				upstreamHits.Add(1)
				resp := largeAnswer(t, req, 5)
				binary.BigEndian.PutUint16(lb[:], uint16(len(resp)))
				_, _ = c.Write(lb[:])
				_, _ = c.Write(resp)
			}(c)
		}
	}()

	s := New(Config{
		Listen:   "127.0.0.1:0",
		Upstream: ln.Addr().String(),
		Resolver: &ResolverConfig{
			CacheEnabled: true, CacheSize: 16, MinTTL: 30, MaxTTL: 600,
			Upstreams: []ResolverUpstream{{ID: "big", Name: "big", Address: ln.Addr().String(), Role: "domestic"}},
		},
	})
	if err := s.Start(); err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	// 1. Seed cache via TCP client -> full >512B response, TC=0.
	tcpResp1 := exchangeTCP(t, s.TCPAddr(), makeQueryWithFlags("large.example", typeA, 0x1111, flagRD, false, 0, false))
	if len(tcpResp1) <= 512 {
		t.Fatalf("expected large TCP answer > 512 B, got %d", len(tcpResp1))
	}
	if ResponseTruncated(tcpResp1) {
		t.Fatal("TCP response unexpectedly truncated")
	}
	if got := upstreamHits.Load(); got != 1 {
		t.Fatalf("upstreamHits=%d want 1", got)
	}

	// 2. Plain 512-byte UDP client (no EDNS0) hits cache -> MUST receive RFC-compliant
	// TC=1 truncated reply <= 512 B with header+question and zero answer/authority/additional counts.
	plainUDPResp := exchangeUDP(t, s.UDPAddr(), makeQueryWithFlags("large.example", typeA, 0x2222, flagRD, false, 0, false))
	if len(plainUDPResp) > 512 {
		t.Fatalf("plain UDP response exceeded 512 B: %d", len(plainUDPResp))
	}
	if !ResponseTruncated(plainUDPResp) {
		t.Fatalf("plain UDP response missing TC=1 bit (len=%d)", len(plainUDPResp))
	}
	if id := binary.BigEndian.Uint16(plainUDPResp[0:2]); id != 0x2222 {
		t.Fatalf("truncated ID=%#x want 0x2222", id)
	}
	if rc := ResponseRCode(plainUDPResp); rc != rcodeNoError {
		t.Fatalf("truncated rcode=%d want NOERROR", rc)
	}
	qd := binary.BigEndian.Uint16(plainUDPResp[4:6])
	an := binary.BigEndian.Uint16(plainUDPResp[6:8])
	ns := binary.BigEndian.Uint16(plainUDPResp[8:10])
	ar := binary.BigEndian.Uint16(plainUDPResp[10:12])
	if qd != 1 || an != 0 || ns != 0 || ar != 0 {
		t.Fatalf("truncated counts qd=%d an=%d ns=%d ar=%d want 1/0/0/0", qd, an, ns, ar)
	}
	if got := upstreamHits.Load(); got != 1 {
		t.Fatalf("plain UDP did not hit cache: upstreamHits=%d", got)
	}

	// 3. Large-EDNS UDP client (UDP payload size 1232, DO=0) hits the same cache
	// entry and receives the FULL untruncated response.
	ednsUDPResp := exchangeUDP(t, s.UDPAddr(), makeQueryWithFlags("large.example", typeA, 0x3333, flagRD, true, 1232, false))
	if len(ednsUDPResp) != len(tcpResp1) || ResponseTruncated(ednsUDPResp) {
		t.Fatalf("EDNS(1232) UDP got len=%d tc=%v want full len=%d tc=false", len(ednsUDPResp), ResponseTruncated(ednsUDPResp), len(tcpResp1))
	}
	if id := binary.BigEndian.Uint16(ednsUDPResp[0:2]); id != 0x3333 {
		t.Fatalf("EDNS UDP ID=%#x want 0x3333", id)
	}
	if got := upstreamHits.Load(); got != 1 {
		t.Fatalf("EDNS UDP did not hit cache: upstreamHits=%d", got)
	}

	// 4. Small-EDNS UDP client (<512 clamped to 512) also gets TC=1 truncated reply.
	smallEDNSResp := exchangeUDP(t, s.UDPAddr(), makeQueryWithFlags("large.example", typeA, 0x4444, flagRD, true, 400, false))
	if len(smallEDNSResp) > 512 || !ResponseTruncated(smallEDNSResp) {
		t.Fatalf("EDNS(400) UDP got len=%d tc=%v want <=512 tc=true", len(smallEDNSResp), ResponseTruncated(smallEDNSResp))
	}

	// 5. TCP client hitting cache receives the full response.
	tcpResp2 := exchangeTCP(t, s.TCPAddr(), makeQueryWithFlags("large.example", typeA, 0x5555, flagRD, false, 0, false))
	if len(tcpResp2) != len(tcpResp1) || ResponseTruncated(tcpResp2) {
		t.Fatalf("cached TCP got len=%d tc=%v want full len=%d tc=false", len(tcpResp2), ResponseTruncated(tcpResp2), len(tcpResp1))
	}
	if got := upstreamHits.Load(); got != 1 {
		t.Fatalf("cached TCP did not hit cache: upstreamHits=%d", got)
	}
}
