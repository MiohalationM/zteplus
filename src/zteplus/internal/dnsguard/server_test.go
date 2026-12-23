package dnsguard

import (
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const realIP = "203.0.113.9"

func TestQueryOwnershipAndDailyCounters(t *testing.T) {
	now := time.Date(2026, 1, 1, 23, 59, 59, 0, time.UTC)
	s := New(Config{Now: func() time.Time { return now }, Blacklist: []string{"ads.example"}})
	packet := makeQuery("ads.example", typeA, 123)
	q, err := ParseQuery(packet)
	if err != nil {
		t.Fatal(err)
	}
	reply := s.Process(packet, "192.0.2.1", "udp")
	clear(packet)
	if q.Question[0] != 3 || reply[12] != 3 || ResponseRCode(reply) != rcodeNXDomain {
		t.Fatal("question or response retained the caller's packet")
	}
	now = now.Add(time.Second)
	s.Process(makeQuery("ads.example", typeA, 124), "192.0.2.1", "tcp")
	if st := s.Stats(); st.BlockedToday != 1 || st.BlockedTotal != 2 {
		t.Fatal(st)
	}
}

func TestFieldImport(t *testing.T) {
	rules, err := ParseImport("||ads.example^\n@@||ok.ads.example^\n0.0.0.0 exact.example\n||other.example/path^\nsite.example##.ad\n||other.example^$third-party\n")
	if err != nil || rules.Skipped != 3 || rules.Block.Len() != 2 || rules.Allow.Len() != 1 {
		t.Fatal(rules, err)
	}
	for _, network := range []string{"udp", "tcp"} {
		upstream, stop := startUpstream(t, network)
		defer stop()
		s := New(Config{Upstream: upstream})
		s.SetImport(rules)
		for _, listener := range []*Server{s, s.Smart("127.0.0.1:0", upstream)} {
			for domain, want := range map[string]int{"ads.example": 3, "sub.ads.example": 3, "ok.ads.example": 0, "exact.example": 3, "sub.exact.example": 0, "other.example": 0, "site.example": 0} {
				msg := listener.Process(makeQuery(domain, 1, 22), "127.0.0.1", network)
				if got := ResponseRCode(msg); got != want {
					t.Fatalf("%s %s: %d", network, domain, got)
				}
			}
		}
		if s.Stats().BlockedToday != 6 {
			t.Fatal(s.Stats())
		}
	}
}

func makeQuery(name string, qtype uint16, id uint16) []byte {
	b := make([]byte, 12)
	binary.BigEndian.PutUint16(b[0:2], id)
	b[2] = 0x01 // RD
	binary.BigEndian.PutUint16(b[4:6], 1)
	for _, label := range strings.Split(name, ".") {
		b = append(b, byte(len(label)))
		b = append(b, label...)
	}
	b = append(b, 0)
	var tail [4]byte
	binary.BigEndian.PutUint16(tail[0:2], qtype)
	binary.BigEndian.PutUint16(tail[2:4], classIN)
	return append(b, tail[:]...)
}

func startUpstream(t *testing.T, network string) (addr string, closeFn func()) {
	t.Helper()
	if network == "tcp" {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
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
					msg := make([]byte, n)
					if _, err := io.ReadFull(c, msg); err != nil {
						return
					}
					resp := answerFor(msg, net.ParseIP(realIP))
					binary.BigEndian.PutUint16(lb[:], uint16(len(resp)))
					_, _ = c.Write(lb[:])
					_, _ = c.Write(resp)
				}(c)
			}
		}()
		return ln.Addr().String(), func() { _ = ln.Close() }
	}
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		buf := make([]byte, 1500)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			resp := answerFor(append([]byte(nil), buf[:n]...), net.ParseIP(realIP))
			_, _ = pc.WriteTo(resp, addr)
		}
	}()
	return pc.LocalAddr().String(), func() { _ = pc.Close() }
}

func answerFor(query []byte, ip net.IP) []byte {
	q, err := ParseQuery(query)
	if err != nil {
		return ErrorResponse(query, rcodeFormErr)
	}
	out := make([]byte, 12)
	copy(out[0:2], query[0:2])
	flags := uint16(0x8180)
	binary.BigEndian.PutUint16(out[2:4], flags)
	binary.BigEndian.PutUint16(out[4:6], 1)
	binary.BigEndian.PutUint16(out[6:8], 1)
	out = append(out, q.Question...)
	out = append(out, 0xc0, 0x0c) // name pointer
	var typ [2]byte
	if q.QType == typeAAAA {
		binary.BigEndian.PutUint16(typ[:], typeAAAA)
	} else {
		binary.BigEndian.PutUint16(typ[:], typeA)
	}
	out = append(out, typ[:]...)
	out = append(out, 0x00, 0x01) // IN
	out = append(out, 0, 0, 0, 30)
	if q.QType == typeAAAA {
		out = append(out, 0, 16)
		out = append(out, ip.To16()...)
	} else {
		out = append(out, 0, 4)
		out = append(out, ip.To4()...)
	}
	return out
}

func exchangeUDP(t *testing.T, addr string, query []byte) []byte {
	t.Helper()
	c, err := net.Dial("udp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := c.Write(query); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4096)
	n, err := c.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	return buf[:n]
}

func exchangeTCP(t *testing.T, addr string, query []byte) []byte {
	t.Helper()
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(2 * time.Second))
	var lb [2]byte
	binary.BigEndian.PutUint16(lb[:], uint16(len(query)))
	if _, err := c.Write(lb[:]); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Write(query); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(c, lb[:]); err != nil {
		t.Fatal(err)
	}
	n := int(binary.BigEndian.Uint16(lb[:]))
	out := make([]byte, n)
	if _, err := io.ReadFull(c, out); err != nil {
		t.Fatal(err)
	}
	return out
}

func newTestServer(t *testing.T, upstream string) (*Server, string) {
	t.Helper()
	s := New(Config{Listen: "127.0.0.1:0", Upstream: upstream, RingSize: 10})
	if err := s.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s, s.UDPAddr()
}

func TestBlockedReturnsNXDOMAINWithoutUpstream(t *testing.T) {
	s, addr := newTestServer(t, "127.0.0.1:53")
	if err := s.AddBlacklist("ads.example"); err != nil {
		t.Fatal(err)
	}
	resp := exchangeUDP(t, addr, makeQuery("x.ads.example", typeA, 0x1234))
	if got := ResponseRCode(resp); got != rcodeNXDomain {
		t.Fatalf("rcode=%d want NXDOMAIN", got)
	}
	if ip, ok := AnswerA(resp); ok {
		t.Fatalf("blocked response leaked A %s", ip)
	}
	if st := s.Stats(); st.BlockedToday != 1 {
		t.Fatalf("blocked counter=%d", st.BlockedToday)
	}
	entries := s.Entries(10)
	if len(entries) != 1 || entries[0].Domain != "x.ads.example" || entries[0].Action != "blacklisted" {
		t.Fatalf("unexpected log %+v", entries)
	}
}

func TestBlockedRefusedMode(t *testing.T) {
	s, addr := newTestServer(t, "127.0.0.1:53")
	if err := s.SetBlockMode("refused"); err != nil {
		t.Fatal(err)
	}
	if err := s.AddWhitelist("ok.example"); err != nil {
		t.Fatal(err)
	}
	_ = s.AddBlacklist("ads.example")
	resp := exchangeUDP(t, addr, makeQuery("ads.example", typeA, 7))
	if got := ResponseRCode(resp); got != rcodeRefused {
		t.Fatalf("rcode=%d want REFUSED", got)
	}
}

func TestAllowedReturnsRealIPNeverFakeIP(t *testing.T) {
	up, stop := startUpstream(t, "udp")
	defer stop()
	s, addr := newTestServer(t, up)
	resp := exchangeUDP(t, addr, makeQuery("video.example", typeA, 99))
	if got := ResponseRCode(resp); got != 0 {
		t.Fatalf("rcode=%d", got)
	}
	ip, ok := AnswerA(resp)
	if !ok || ip != realIP {
		t.Fatalf("answer=%q ok=%v want %s", ip, ok, realIP)
	}
	if strings.HasPrefix(ip, "198.18.") {
		t.Fatal("fake-IP leaked from real-IP resolver")
	}
	if st := s.Stats(); st.AllowedToday != 1 {
		t.Fatalf("allowed counter=%d", st.AllowedToday)
	}
}

func TestSmartRetryAndFailureAccounting(t *testing.T) {
	upstream, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer upstream.Close()
	go func() {
		var buf [512]byte
		for _, code := range []int{rcodeServFail, rcodeNoError, rcodeServFail, rcodeServFail, rcodeNXDomain} {
			n, addr, err := upstream.ReadFrom(buf[:])
			if err != nil {
				return
			}
			q, _ := ParseQuery(buf[:n])
			resp := BuildResponse(q, code)
			if code == rcodeNoError {
				resp = answerFor(buf[:n], net.ParseIP("198.18.0.8"))
			}
			_, _ = upstream.WriteTo(resp, addr)
		}
	}()
	base := New(Config{Blacklist: []string{"ads.example"}})
	smart := base.Smart("", upstream.LocalAddr().String())
	query := func(name string) []byte { return smart.Process(makeQuery(name, typeA, 10), "192.0.2.1", "udp") }
	if ip, _ := AnswerA(query("retry.example")); ip != "198.18.0.8" {
		t.Fatal(ip)
	}
	if ResponseRCode(query("failed.example")) != rcodeServFail || ResponseRCode(query("absent.example")) != rcodeNXDomain || ResponseRCode(query("ads.example")) != rcodeNXDomain {
		t.Fatal("wrong DNS response")
	}
	logs := base.Entries(10)
	if len(logs) != 4 || !logs[0].Retried || logs[1].Action != "error" || logs[2].Retried || logs[3].Action != "blacklisted" {
		t.Fatal(logs)
	}
	if st := base.Status(true); st.RecoveredToday != 1 || st.ErrorsToday != 1 || st.AllowedToday != 2 || st.BlockedToday != 1 {
		t.Fatal(st)
	}
}

func TestGlobalFiveMinutePause(t *testing.T) {
	up, stop := startUpstream(t, "udp")
	defer stop()
	// The DNS server serves queries from its own goroutines, so the fake clock
	// must be synchronised exactly like the production time.Now.
	clock := newTestClock(time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC))
	s := New(Config{Listen: "127.0.0.1:0", Upstream: up, RingSize: 20, Now: clock.Now})
	_ = s.AddBlacklist("ads.example")
	if err := s.Start(); err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	addr := s.UDPAddr()

	if rc := ResponseRCode(exchangeUDP(t, addr, makeQuery("ads.example", typeA, 1))); rc != rcodeNXDomain {
		t.Fatalf("before pause rcode=%d", rc)
	}
	until := s.Pause(5 * time.Minute)
	if !until.Equal(clock.Peek().Add(5 * time.Minute)) {
		t.Fatalf("pause until %v", until)
	}
	if paused, _, left := s.Paused(); !paused || left != 300 {
		t.Fatalf("paused=%v left=%d", paused, left)
	}
	resp := exchangeUDP(t, addr, makeQuery("ads.example", typeA, 2))
	if rc := ResponseRCode(resp); rc != 0 {
		t.Fatalf("during pause rcode=%d want NOERROR", rc)
	}
	if ip, ok := AnswerA(resp); !ok || ip != realIP {
		t.Fatalf("during pause answer=%q ok=%v", ip, ok)
	}
	entries := s.Entries(20)
	if entries[len(entries)-1].Action != "paused" {
		t.Fatalf("pause action not logged: %+v", entries)
	}
	clock.Advance(5*time.Minute + time.Second)
	if rc := ResponseRCode(exchangeUDP(t, addr, makeQuery("ads.example", typeA, 3))); rc != rcodeNXDomain {
		t.Fatalf("after pause rcode=%d", rc)
	}
	s.Resume()
	if paused, _, _ := s.Paused(); paused {
		t.Fatal("resume did not clear pause")
	}
}

// testClock is a race-free fake clock.
type testClock struct {
	mu sync.Mutex
	t  time.Time
}

func newTestClock(t time.Time) *testClock { return &testClock{t: t} }

func (c *testClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *testClock) Peek() time.Time { return c.Now() }

func (c *testClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

func TestTCPClientWithUDPOnlyStockResolver(t *testing.T) {
	// The upstream binds UDP only. Reserve the corresponding TCP port
	// while starting our listener so it cannot pick that same port and
	// forward a query back to itself. Release it to get ECONNREFUSED.
	var up string
	var reserved net.Listener
	for attempt := 0; attempt < 16; attempt++ {
		candidate, stop := startUpstream(t, "udp")
		ln, err := net.Listen("tcp4", candidate)
		if err != nil {
			stop()
			continue
		}
		t.Cleanup(stop)
		reserved, up = ln, candidate
		break
	}
	if reserved == nil {
		t.Fatal("no loopback port available on both protocols")
	}
	t.Cleanup(func() { _ = reserved.Close() })
	s, _ := newTestServer(t, up)
	if err := reserved.Close(); err != nil {
		t.Fatal(err)
	}
	resp := exchangeTCP(t, s.TCPAddr(), makeQuery("stock.example", typeA, 0x43))
	if ip, ok := AnswerA(resp); !ok || ip != realIP {
		t.Fatalf("stock DNS answer=%q rcode=%d", ip, ResponseRCode(resp))
	}
}

func TestTCPForwarding(t *testing.T) {
	up, stop := startUpstream(t, "tcp")
	defer stop()
	s, _ := newTestServer(t, up)
	resp := exchangeTCP(t, s.TCPAddr(), makeQuery("tcp.example", typeA, 0x44))
	if rc := ResponseRCode(resp); rc != 0 {
		t.Fatalf("rcode=%d", rc)
	}
	if ip, ok := AnswerA(resp); !ok || ip != realIP {
		t.Fatalf("answer=%q ok=%v", ip, ok)
	}
}

func TestTCPConnectionsHaveBoundedConcurrency(t *testing.T) {
	up, stop := startUpstream(t, "udp")
	defer stop()
	s, _ := newTestServer(t, up)
	clients := make([]net.Conn, 0, maxConcurrentTCP)
	defer func() {
		for _, conn := range clients {
			_ = conn.Close()
		}
	}()
	for range maxConcurrentTCP {
		conn, err := net.Dial("tcp", s.TCPAddr())
		if err != nil {
			t.Fatal(err)
		}
		clients = append(clients, conn)
	}

	deadline := time.Now().Add(time.Second)
	for len(s.tcpSem) != maxConcurrentTCP && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if got := len(s.tcpSem); got != maxConcurrentTCP {
		t.Fatalf("active TCP connections=%d want %d", got, maxConcurrentTCP)
	}

	extra, err := net.Dial("tcp", s.TCPAddr())
	if err != nil {
		t.Fatal(err)
	}
	defer extra.Close()
	_ = extra.SetReadDeadline(time.Now().Add(time.Second))
	var b [1]byte
	if n, err := extra.Read(b[:]); err == nil || os.IsTimeout(err) || n != 0 {
		t.Fatalf("excess TCP connection stayed open: n=%d err=%v", n, err)
	}
}

func TestServerCannotBeStartedTwiceOrAfterClose(t *testing.T) {
	s := New(Config{Listen: "127.0.0.1:0", Upstream: "127.0.0.1:53"})
	if err := s.Start(); err != nil {
		t.Fatal(err)
	}
	if err := s.Start(); err == nil {
		t.Fatal("second Start succeeded")
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if s.Running() || s.UDPAddr() != "" || s.TCPAddr() != "" {
		t.Fatal("closed listeners still reported as active")
	}
	if err := s.Start(); err == nil {
		t.Fatal("Start succeeded after Close")
	}
}

func TestCloseWaitsForTCPWorkers(t *testing.T) {
	upstream, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer upstream.Close()
	release := make(chan struct{})
	var releaseOnce sync.Once
	releaseUpstream := func() { releaseOnce.Do(func() { close(release) }) }
	upstreamReceived := make(chan struct{})
	go func() {
		conn, err := upstream.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		var length [2]byte
		if _, err = io.ReadFull(conn, length[:]); err != nil {
			return
		}
		query := make([]byte, binary.BigEndian.Uint16(length[:]))
		if _, err = io.ReadFull(conn, query); err != nil {
			return
		}
		close(upstreamReceived)
		<-release
		response := answerFor(query, net.ParseIP(realIP))
		binary.BigEndian.PutUint16(length[:], uint16(len(response)))
		_, _ = conn.Write(length[:])
		_, _ = conn.Write(response)
	}()

	s := New(Config{Listen: "127.0.0.1:0", Upstream: upstream.Addr().String()})
	if err := s.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		releaseUpstream()
		_ = s.Close()
	}()
	client, err := net.Dial("tcp", s.TCPAddr())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	query := makeQuery("shutdown.example", typeA, 0x45)
	var length [2]byte
	binary.BigEndian.PutUint16(length[:], uint16(len(query)))
	if _, err := client.Write(length[:]); err != nil {
		t.Fatal(err)
	}
	if _, err := client.Write(query); err != nil {
		t.Fatal(err)
	}
	select {
	case <-upstreamReceived:
	case <-time.After(time.Second):
		t.Fatal("request did not reach the upstream")
	}

	closed := make(chan struct{})
	go func() {
		_ = s.Close()
		close(closed)
	}()
	select {
	case <-closed:
		t.Fatal("Close returned while a TCP DNS request was still in flight")
	case <-time.After(50 * time.Millisecond):
	}
	releaseUpstream()
	select {
	case <-closed:
	case <-time.After(time.Second):
		t.Fatal("Close did not finish after the in-flight request completed")
	}
}

func TestWhitelistOverridesBlocklist(t *testing.T) {
	up, stop := startUpstream(t, "udp")
	defer stop()
	s, addr := newTestServer(t, up)
	_ = s.AddBlacklist("ads.example")
	_ = s.AddWhitelist("ads.example")
	resp := exchangeUDP(t, addr, makeQuery("ads.example", typeA, 1))
	if rc := ResponseRCode(resp); rc != 0 {
		t.Fatalf("whitelist ignored, rcode=%d", rc)
	}
	if entries := s.Entries(5); entries[0].Action != "whitelisted" {
		t.Fatalf("action=%s", entries[0].Action)
	}
}

func TestRingBufferIsBounded(t *testing.T) {
	s := New(Config{Listen: "127.0.0.1:0", Upstream: "127.0.0.1:53", RingSize: 3})
	_ = s.AddBlacklist("example")
	for i := 0; i < 5; i++ {
		name := "d" + string(rune('a'+i)) + ".example"
		_ = s.Process(makeQuery(name, typeA, uint16(i)), "192.168.5.10", "udp")
	}
	entries := s.Entries(10)
	if len(entries) != 3 {
		t.Fatalf("ring size=%d", len(entries))
	}
	if entries[2].Domain != "de.example" {
		t.Fatalf("newest=%s", entries[2].Domain)
	}
}

func TestFormErrForGarbage(t *testing.T) {
	s := New(Config{Listen: "127.0.0.1:0", Upstream: "127.0.0.1:53"})
	resp := s.Process([]byte{1, 2, 3}, "x", "udp")
	if resp != nil {
		t.Fatal("garbage should be dropped, got response")
	}
	bad := make([]byte, 12)
	binary.BigEndian.PutUint16(bad[4:6], 1)
	resp = s.Process(bad, "x", "udp")
	if rc := ResponseRCode(resp); rc != rcodeFormErr {
		t.Fatalf("rcode=%d", rc)
	}
}

func TestDNSNameLengthAndMixedCase(t *testing.T) {
	name := strings.Repeat(strings.Repeat("A", 63)+".", 3) + strings.Repeat("b", 61)
	q, err := ParseQuery(makeQuery(name, typeA, 1))
	if err != nil || q.Name != strings.ToLower(name) {
		t.Fatalf("maximum-length DNS name: %q, %v", q.Name, err)
	}
	if _, err := ParseQuery(makeQuery(name+"c", typeA, 1)); err == nil {
		t.Fatal("accepted overlong name")
	}
	if _, err := ParseQuery(makeQuery(name+".d", typeA, 1)); err == nil {
		t.Fatal("accepted extra label")
	}
}

func TestDNSResponseAndLogShareBlockMode(t *testing.T) {
	s := New(Config{Blacklist: []string{"ads.example"}})
	query := makeQuery("Imgs.Ads.Example", typeAAAA, 101)
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for range 200 {
			_ = s.SetBlockMode("refused")
			_ = s.SetBlockMode("nxdomain")
		}
	}()
	for range 200 {
		code := ResponseRCode(s.Process(query, "192.0.2.2", "udp"))
		log := s.Entries(1)
		if len(log) != 1 || log[0].RCode != code || (code != rcodeNXDomain && code != rcodeRefused) {
			t.Fatalf("code=%d log=%v", code, log)
		}
	}
	wg.Wait()
}

func TestLoadTextList(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "ads.txt")
	body := "# comment\n||ads.example^\n0.0.0.0 tracker.example\nplain.example\n"
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	set := NewDomainSet()
	if err := set.LoadFile(p); err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{"ads.example", "x.ads.example", "tracker.example", "plain.example"} {
		if !set.Has(d) {
			t.Fatalf("%s not matched", d)
		}
	}
	if set.Has("notads.example") {
		t.Fatal("false positive")
	}
}

func TestMRSRequiresTextCompanion(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "ads.mrs")
	_ = os.WriteFile(p, []byte("MRS2binary"), 0o644)
	set := NewDomainSet()
	if err := set.LoadFile(p); err == nil {
		t.Fatal("mrs without text companion should fail honestly")
	}
	_ = os.WriteFile(filepath.Join(dir, "ads.txt"), []byte("ads.example\n"), 0o644)
	if err := set.LoadFile(p); err != nil {
		t.Fatalf("text companion not used: %v", err)
	}
	if !set.Has("ads.example") {
		t.Fatal("companion list not loaded")
	}
}

func TestReloadListsAndUserDomainLists(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "list.txt")
	_ = os.WriteFile(p, []byte("one.example\ntwo.example\n"), 0o644)
	s := New(Config{Listen: "127.0.0.1:0", Upstream: "127.0.0.1:53"})
	n, errs := s.ReloadLists([]string{p})
	if len(errs) != 0 || n != 2 {
		t.Fatalf("n=%d errs=%v", n, errs)
	}
	_ = s.AddWhitelist("ok.example")
	_ = s.AddBlacklist("bad.example")
	if len(s.WhitelistDomains()) != 1 || len(s.BlacklistDomains()) != 1 {
		t.Fatal("domain list accessors")
	}
	if err := s.RemoveWhitelist("ok.example"); err != nil {
		t.Fatal(err)
	}
	if len(s.WhitelistDomains()) != 0 {
		t.Fatal("whitelist remove failed")
	}
}

func TestNormalizeDomainRejectsGarbage(t *testing.T) {
	for _, bad := range []string{"", " ", "a..b", "bad domain", strings.Repeat("a", 64) + ".com"} {
		if _, err := NormalizeDomain(bad); err == nil {
			t.Fatalf("accepted %q", bad)
		}
	}
	if got, err := NormalizeDomain("||Ads.Example^"); err != nil || got != "ads.example" {
		t.Fatalf("got %q err=%v", got, err)
	}
}

func TestAAAAReturnsRealAddress(t *testing.T) {
	up, stop := startUpstream(t, "udp")
	defer stop()
	_, addr := newTestServer(t, up)
	resp := exchangeUDP(t, addr, makeQuery("v6.example", typeAAAA, 3))
	if rc := ResponseRCode(resp); rc != 0 {
		t.Fatalf("rcode=%d", rc)
	}
	if strings.Contains(string(resp), "198.18") {
		t.Fatal("fake-ip bytes in AAAA response")
	}
}

func startCountingUDPUpstream(t *testing.T, ip string) (string, *atomic.Int32) {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	var hits atomic.Int32
	go func() {
		buf := make([]byte, 1500)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			hits.Add(1)
			resp := answerFor(append([]byte(nil), buf[:n]...), net.ParseIP(ip))
			_, _ = pc.WriteTo(resp, addr)
		}
	}()
	return pc.LocalAddr().String(), &hits
}

func TestFilteringTogglePreservesHostsOptimizerAndClearsCache(t *testing.T) {
	up, hits := startCountingUDPUpstream(t, realIP)

	// 1. Default Config.Filtering == nil enables filtering.
	defSrv := New(Config{Upstream: up})
	if !defSrv.Filtering() {
		t.Fatal("nil Config.Filtering must default to true")
	}

	// 2. Explicit Config.Filtering = false starts with filtering disabled.
	off := false
	offSrv := New(Config{Upstream: up, Blacklist: []string{"ads.example"}, Filtering: &off})
	if offSrv.Filtering() {
		t.Fatal("explicit Filtering=false was ignored")
	}
	if rc := ResponseRCode(offSrv.Process(makeQuery("ads.example", typeA, 1), "192.168.5.10", "udp")); rc != rcodeNoError {
		t.Fatalf("Filtering=false blocked blacklisted domain: rcode=%d", rc)
	}

	// 3. Full server with optimizer + cache + blocklists + LAN hosts + Smart listener.
	s := New(Config{
		Listen:    "127.0.0.1:0",
		Upstream:  up,
		Blacklist: []string{"ads.example"},
		RingSize:  32,
		Resolver: &ResolverConfig{
			Strategy:     "fastest",
			CacheEnabled: true,
			CacheSize:    64,
			MinTTL:       60,
			MaxTTL:       300,
			Upstreams: []ResolverUpstream{
				{ID: "u1", Name: "u1", Address: up, Role: "domestic"},
			},
		},
	})
	imp, err := ParseImport("||imported-ad.example^\n")
	if err != nil {
		t.Fatal(err)
	}
	s.SetImport(imp)
	s.SetHosts([]HostEntry{{Domain: "nas.lan", IP: netip.MustParseAddr("192.168.5.10")}})
	smart := s.Smart("127.0.0.1:0", up)

	// Filtering ON: ads blocked, LAN host answered locally, normal query cached.
	for _, srv := range []*Server{s, smart} {
		if rc := ResponseRCode(srv.Process(makeQuery("ads.example", typeA, 10), "192.168.5.20", "udp")); rc != rcodeNXDomain {
			t.Fatalf("expected NXDOMAIN when filtering=true, got %d", rc)
		}
		if rc := ResponseRCode(srv.Process(makeQuery("imported-ad.example", typeA, 11), "192.168.5.20", "udp")); rc != rcodeNXDomain {
			t.Fatalf("expected imported block NXDOMAIN when filtering=true, got %d", rc)
		}
		if ip, ok := AnswerA(srv.Process(makeQuery("nas.lan", typeA, 12), "192.168.5.20", "udp")); !ok || ip != "192.168.5.10" {
			t.Fatalf("LAN host failed with filtering=true: %q ok=%v", ip, ok)
		}
	}
	if ip, ok := AnswerA(s.Process(makeQuery("good.example", typeA, 13), "192.168.5.20", "udp")); !ok || ip != realIP {
		t.Fatalf("normal query failed: %q ok=%v", ip, ok)
	}
	if st := s.CacheStats(); st.Entries == 0 {
		t.Fatalf("expected cached entry before toggle, got %+v", st)
	}

	// Turn filtering OFF: cache cleared, ads resolve via optimizer/forwarder, LAN hosts still work.
	s.SetFiltering(false)
	if s.Filtering() || smart.Filtering() {
		t.Fatal("SetFiltering(false) did not propagate to policy and smart")
	}
	if st := s.CacheStats(); st.Entries != 0 {
		t.Fatalf("SetFiltering(false) did not clear cache: %+v", st)
	}

	beforeHits := hits.Load()
	for _, domain := range []string{"ads.example", "imported-ad.example"} {
		resp := s.Process(makeQuery(domain, typeA, 20), "192.168.5.20", "udp")
		if rc := ResponseRCode(resp); rc != rcodeNoError {
			t.Fatalf("real listener blocked %s when filtering=false: rcode=%d", domain, rc)
		}
		if ip, ok := AnswerA(resp); !ok || ip != realIP {
			t.Fatalf("real listener %s answer=%q ok=%v", domain, ip, ok)
		}
		smartResp := smart.Process(makeQuery(domain, typeA, 21), "192.168.5.20", "udp")
		if rc := ResponseRCode(smartResp); rc != rcodeNoError {
			t.Fatalf("smart listener blocked %s when filtering=false: rcode=%d", domain, rc)
		}
		if ip, ok := AnswerA(smartResp); !ok || ip != realIP {
			t.Fatalf("smart listener %s answer=%q ok=%v", domain, ip, ok)
		}
	}
	if hits.Load() <= beforeHits {
		t.Fatal("upstream optimizer was not exercised when filtering=false")
	}

	// Optimizer cache still serves repeat queries when filtering=false.
	hitsAfterFirst := hits.Load()
	if ip, ok := AnswerA(s.Process(makeQuery("ads.example", typeA, 22), "192.168.5.20", "udp")); !ok || ip != realIP {
		t.Fatalf("cached repeat query failed: %q ok=%v", ip, ok)
	}
	if hits.Load() != hitsAfterFirst {
		t.Fatalf("repeat query missed cache while filtering=false (hits %d -> %d)", hitsAfterFirst, hits.Load())
	}
	if st := s.CacheStats(); st.Hits == 0 || st.Entries == 0 {
		t.Fatalf("expected cache hit while filtering=false: %+v", st)
	}

	// No-op SetFiltering(false) must NOT wipe cache.
	entriesBeforeNoop := s.CacheStats().Entries
	s.SetFiltering(false)
	if got := s.CacheStats().Entries; got != entriesBeforeNoop {
		t.Fatalf("no-op SetFiltering(false) wiped cache (%d -> %d)", entriesBeforeNoop, got)
	}

	// LAN Hosts continue working on both listeners when filtering=false (including NODATA on AAAA).
	for _, srv := range []*Server{s, smart} {
		if ip, ok := AnswerA(srv.Process(makeQuery("nas.lan", typeA, 23), "192.168.5.20", "udp")); !ok || ip != "192.168.5.10" {
			t.Fatalf("LAN host A failed with filtering=false: %q ok=%v", ip, ok)
		}
		aaaa := srv.Process(makeQuery("nas.lan", typeAAAA, 24), "192.168.5.20", "udp")
		if rc := ResponseRCode(aaaa); rc != rcodeNoError || binary.BigEndian.Uint16(aaaa[6:8]) != 0 {
			t.Fatalf("LAN host AAAA did not return NODATA: rcode=%d ancount=%d", ResponseRCode(aaaa), binary.BigEndian.Uint16(aaaa[6:8]))
		}
	}

	// Re-enable filtering through Smart listener: delegates to parent, clears cache, blocks ads again.
	smart.SetFiltering(true)
	if !s.Filtering() || !smart.Filtering() {
		t.Fatal("smart.SetFiltering(true) did not re-enable filtering")
	}
	if st := s.CacheStats(); st.Entries != 0 {
		t.Fatalf("SetFiltering(true) did not clear cache: %+v", st)
	}
	if rc := ResponseRCode(s.Process(makeQuery("ads.example", typeA, 25), "192.168.5.20", "udp")); rc != rcodeNXDomain {
		t.Fatalf("ads.example not blocked after SetFiltering(true): rcode=%d", rc)
	}
	if rc := ResponseRCode(smart.Process(makeQuery("ads.example", typeA, 26), "192.168.5.20", "udp")); rc != rcodeNXDomain {
		t.Fatalf("smart did not block ads.example after SetFiltering(true): rcode=%d", rc)
	}
}

func TestServerStopAndRestartPreservesStateUnderRace(t *testing.T) {
	upUDP, stopUDP := startUpstream(t, "udp")
	defer stopUDP()

	s := New(Config{
		Listen:    "127.0.0.1:0",
		Upstream:  upUDP,
		Blacklist: []string{"ads.example"},
		RingSize:  32,
		Resolver: &ResolverConfig{
			Strategy:     "fastest",
			CacheEnabled: true,
			CacheSize:    32,
			Upstreams: []ResolverUpstream{
				{ID: "u1", Name: "u1", Address: upUDP, Role: "domestic"},
			},
		},
	})
	s.SetHosts([]HostEntry{{Domain: "router.lan", IP: netip.MustParseAddr("192.168.5.1")}})
	t.Cleanup(func() { _ = s.Close() })

	// Stop before Start is a safe no-op.
	if err := s.Stop(); err != nil {
		t.Fatalf("Stop before Start: %v", err)
	}
	if err := s.Start(); err != nil {
		t.Fatalf("first Start: %v", err)
	}
	if !s.Running() {
		t.Fatal("expected Running() == true after Start")
	}

	// Exercise UDP + TCP + idle TCP connection during first run.
	if rc := ResponseRCode(exchangeUDP(t, s.UDPAddr(), makeQuery("ads.example", typeA, 1))); rc != rcodeNXDomain {
		t.Fatalf("first run blocked rcode=%d", rc)
	}
	if ip, ok := AnswerA(exchangeTCP(t, s.TCPAddr(), makeQuery("router.lan", typeA, 2))); !ok || ip != "192.168.5.1" {
		t.Fatalf("first run host TCP answer=%q ok=%v", ip, ok)
	}
	if ip, ok := AnswerA(exchangeUDP(t, s.UDPAddr(), makeQuery("ok.example", typeA, 3))); !ok || ip != realIP {
		t.Fatalf("first run upstream answer=%q ok=%v", ip, ok)
	}
	idleTCP, err := net.Dial("tcp", s.TCPAddr())
	if err != nil {
		t.Fatalf("dial idle tcp: %v", err)
	}
	defer idleTCP.Close()

	// Stop closes idle TCP connection and stops listeners cleanly (and is idempotent).
	if err := s.Stop(); err != nil {
		t.Fatalf("Stop: %v", err)
	}
	if s.Running() || s.UDPAddr() != "" || s.TCPAddr() != "" {
		t.Fatalf("stopped server still reports active listeners: running=%v udp=%q tcp=%q", s.Running(), s.UDPAddr(), s.TCPAddr())
	}
	if err := s.Stop(); err != nil {
		t.Fatalf("second Stop: %v", err)
	}

	// Restart preserves blocklists, LAN hosts, resolver, and stats.
	if err := s.Start(); err != nil {
		t.Fatalf("restart Start: %v", err)
	}
	if !s.Running() || !s.ResolverEnabled() || s.HostCount() != 1 {
		t.Fatalf("state lost across Stop->Start: running=%v resolver=%v hosts=%d", s.Running(), s.ResolverEnabled(), s.HostCount())
	}
	if rc := ResponseRCode(exchangeUDP(t, s.UDPAddr(), makeQuery("ads.example", typeA, 4))); rc != rcodeNXDomain {
		t.Fatalf("restarted server lost blacklist: rcode=%d", rc)
	}
	if ip, ok := AnswerA(exchangeTCP(t, s.TCPAddr(), makeQuery("router.lan", typeA, 5))); !ok || ip != "192.168.5.1" {
		t.Fatalf("restarted server lost LAN hosts: %q ok=%v", ip, ok)
	}
	if ip, ok := AnswerA(exchangeUDP(t, s.UDPAddr(), makeQuery("after-restart.example", typeA, 6))); !ok || ip != realIP {
		t.Fatalf("restarted server upstream failed: %q ok=%v", ip, ok)
	}
	if st := s.Stats(); st.BlockedToday != 2 || st.AllowedToday < 4 {
		t.Fatalf("stats not preserved across restart: %+v", st)
	}

	// Rapid Stop -> Start cycles under concurrent UDP/TCP load (exercises -race).
	for cycle := 0; cycle < 5; cycle++ {
		udpAddr := s.UDPAddr()
		tcpAddr := s.TCPAddr()
		var wg sync.WaitGroup
		for i := 0; i < 4; i++ {
			wg.Add(1)
			go func(id int) {
				defer wg.Done()
				c, err := net.Dial("udp", udpAddr)
				if err != nil {
					return
				}
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(200 * time.Millisecond))
				_, _ = c.Write(makeQuery("race.example", typeA, uint16(100+id)))
				var buf [512]byte
				_, _ = c.Read(buf[:])
			}(i)
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			c, err := net.Dial("tcp", tcpAddr)
			if err != nil {
				return
			}
			defer c.Close()
			_ = c.SetDeadline(time.Now().Add(200 * time.Millisecond))
			q := makeQuery("race-tcp.example", typeA, 200)
			var lb [2]byte
			binary.BigEndian.PutUint16(lb[:], uint16(len(q)))
			_, _ = c.Write(lb[:])
			_, _ = c.Write(q)
			_, _ = io.ReadFull(c, lb[:])
		}()

		if err := s.Stop(); err != nil {
			t.Fatalf("cycle %d Stop: %v", cycle, err)
		}
		wg.Wait()
		if err := s.Start(); err != nil {
			t.Fatalf("cycle %d Start: %v", cycle, err)
		}
	}

	// Close is permanent: subsequent Start must fail.
	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
	if err := s.Start(); err == nil {
		t.Fatal("Start succeeded after permanent Close")
	}
}

func TestStopWaitsForInFlightTCPWorkerAndAllowsRestart(t *testing.T) {
	upstream, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer upstream.Close()
	release := make(chan struct{})
	var releaseOnce sync.Once
	releaseUpstream := func() { releaseOnce.Do(func() { close(release) }) }
	upstreamReceived := make(chan struct{})
	go func() {
		conn, err := upstream.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		var length [2]byte
		if _, err = io.ReadFull(conn, length[:]); err != nil {
			return
		}
		query := make([]byte, binary.BigEndian.Uint16(length[:]))
		if _, err = io.ReadFull(conn, query); err != nil {
			return
		}
		close(upstreamReceived)
		<-release
		response := answerFor(query, net.ParseIP(realIP))
		binary.BigEndian.PutUint16(length[:], uint16(len(response)))
		_, _ = conn.Write(length[:])
		_, _ = conn.Write(response)
	}()

	s := New(Config{Listen: "127.0.0.1:0", Upstream: upstream.Addr().String()})
	if err := s.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		releaseUpstream()
		_ = s.Close()
	}()

	client, err := net.Dial("tcp", s.TCPAddr())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	query := makeQuery("stop-wait.example", typeA, 0x55)
	var length [2]byte
	binary.BigEndian.PutUint16(length[:], uint16(len(query)))
	if _, err := client.Write(length[:]); err != nil {
		t.Fatal(err)
	}
	if _, err := client.Write(query); err != nil {
		t.Fatal(err)
	}
	select {
	case <-upstreamReceived:
	case <-time.After(time.Second):
		t.Fatal("request did not reach upstream")
	}

	stopped := make(chan struct{})
	go func() {
		_ = s.Stop()
		close(stopped)
	}()
	select {
	case <-stopped:
		t.Fatal("Stop returned while a TCP DNS request was still in flight")
	case <-time.After(50 * time.Millisecond):
	}
	releaseUpstream()
	select {
	case <-stopped:
	case <-time.After(time.Second):
		t.Fatal("Stop did not finish after in-flight request completed")
	}

	// Unlike Close, Stop allows restarting cleanly.
	if err := s.Start(); err != nil {
		t.Fatalf("Start after Stop failed: %v", err)
	}
	if !s.Running() {
		t.Fatal("server not running after Start")
	}
}

func startMultiIPUDPUpstream(t *testing.T, ips []string) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	go func() {
		buf := make([]byte, 1500)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			q, err := ParseQuery(buf[:n])
			if err != nil {
				continue
			}
			out := make([]byte, 12)
			copy(out[0:2], buf[0:2])
			binary.BigEndian.PutUint16(out[2:4], 0x8180)
			binary.BigEndian.PutUint16(out[4:6], 1)
			binary.BigEndian.PutUint16(out[6:8], uint16(len(ips)))
			out = append(out, q.Question...)
			for _, raw := range ips {
				ip := net.ParseIP(raw)
				out = append(out, 0xc0, 0x0c)
				if v4 := ip.To4(); v4 != nil {
					out = append(out, 0, typeA, 0, 1, 0, 0, 0, 60, 0, 4)
					out = append(out, v4...)
				} else {
					out = append(out, 0, typeAAAA, 0, 1, 0, 0, 0, 60, 0, 16)
					out = append(out, ip.To16()...)
				}
			}
			_, _ = pc.WriteTo(out, addr)
		}
	}()
	return pc.LocalAddr().String()
}

func TestLogEntryEnrichmentAndFilterEntries(t *testing.T) {
	multiUp := startMultiIPUDPUpstream(t, []string{
		"203.0.113.1", "203.0.113.2", "203.0.113.3", "203.0.113.4", "203.0.113.5",
	})
	stockUp := startMultiIPUDPUpstream(t, []string{"198.51.100.7"})
	fakeUp := startMultiIPUDPUpstream(t, []string{"198.18.0.42"})

	// Broken upstream that immediately returns SERVFAIL so failover hits stock.
	badPC, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = badPC.Close() })
	go func() {
		var buf [512]byte
		for {
			n, addr, err := badPC.ReadFrom(buf[:])
			if err != nil {
				return
			}
			q, err := ParseQuery(buf[:n])
			if err != nil {
				continue
			}
			_, _ = badPC.WriteTo(BuildResponse(q, rcodeServFail), addr)
		}
	}()

	s := New(Config{
		Listen:    "127.0.0.1:0",
		Upstream:  stockUp,
		Blacklist: []string{"ads.example"},
		RingSize:  32,
		Resolver: &ResolverConfig{
			Strategy:      "failover",
			CacheEnabled:  true,
			CacheSize:     64,
			MinTTL:        60,
			MaxTTL:        300,
			StockFallback: true,
			StockAddress:  stockUp,
			Upstreams: []ResolverUpstream{
				{ID: "ali-primary", Name: "Ali", Address: multiUp, Role: "domestic"},
			},
		},
	})
	s.SetHosts([]HostEntry{{Domain: "nas.lan", IP: netip.MustParseAddr("192.168.5.10")}})
	smart := s.Smart("127.0.0.1:0", fakeUp)

	// 1. Real listener upstream hit (answers capped to 4).
	_ = s.Process(makeQuery("multi.example", typeA, 1), "192.168.5.20", "udp")
	// 2. Real listener cache hit.
	_ = s.Process(makeQuery("multi.example", typeA, 2), "192.168.5.20", "udp")
	// 3. Smart listener Fake-IP upstream hit.
	_ = smart.Process(makeQuery("proxy.example", typeA, 3), "192.168.5.21", "udp")
	// 4. Smart listener LAN host override (A) and NODATA (AAAA).
	_ = smart.Process(makeQuery("nas.lan", typeA, 4), "192.168.5.21", "udp")
	_ = smart.Process(makeQuery("nas.lan", typeAAAA, 5), "192.168.5.21", "udp")
	// 5. Real listener blocked entry.
	_ = s.Process(makeQuery("ads.example", typeA, 6), "192.168.5.20", "udp")

	// 6. Stock fallback path when primary upstream fails.
	if err := s.ApplyResolverConfig(ResolverConfig{
		Strategy:      "failover",
		CacheEnabled:  false,
		StockFallback: true,
		StockAddress:  stockUp,
		Upstreams: []ResolverUpstream{
			{ID: "broken", Name: "Broken", Address: badPC.LocalAddr().String(), Role: "domestic"},
		},
	}); err != nil {
		t.Fatal(err)
	}
	_ = s.Process(makeQuery("fallback.example", typeA, 7), "192.168.5.22", "udp")

	entries := s.Entries(10)
	if len(entries) != 7 {
		t.Fatalf("got %d entries, want 7: %+v", len(entries), entries)
	}

	// Verify entry 0: upstream winner + 4-IP cap.
	if e := entries[0]; e.Listener != "real" || e.Upstream != "ali-primary" || e.Cached ||
		len(e.Answers) != 4 || e.Answers[0] != "203.0.113.1" || e.Answers[3] != "203.0.113.4" {
		t.Fatalf("entry 0 unexpected: %+v", e)
	}
	// Verify entry 1: cache hit.
	if e := entries[1]; e.Listener != "real" || e.Upstream != "cache" || !e.Cached || len(e.Answers) != 4 {
		t.Fatalf("entry 1 unexpected: %+v", e)
	}
	// Verify entry 2: smart listener + fake-IP answer.
	if e := entries[2]; e.Listener != "smart" || e.Upstream != fakeUp || e.Cached ||
		len(e.Answers) != 1 || e.Answers[0] != "198.18.0.42" {
		t.Fatalf("entry 2 unexpected: %+v", e)
	}
	// Verify entry 3: smart LAN host A.
	if e := entries[3]; e.Listener != "smart" || e.Upstream != "lan-host" || e.Cached ||
		len(e.Answers) != 1 || e.Answers[0] != "192.168.5.10" {
		t.Fatalf("entry 3 unexpected: %+v", e)
	}
	// Verify entry 4: smart LAN host NODATA.
	if e := entries[4]; e.Listener != "smart" || e.Upstream != "lan-host" || len(e.Answers) != 0 {
		t.Fatalf("entry 4 unexpected: %+v", e)
	}
	// Verify entry 5: blocked.
	if e := entries[5]; e.Listener != "real" || e.Action != "blacklisted" || e.Upstream != "" || len(e.Answers) != 0 {
		t.Fatalf("entry 5 unexpected: %+v", e)
	}
	// Verify entry 6: stock fallback.
	if e := entries[6]; e.Listener != "real" || e.Upstream != "stock" || !e.Retried ||
		len(e.Answers) != 1 || e.Answers[0] != "198.51.100.7" {
		t.Fatalf("entry 6 unexpected: %+v", e)
	}

	// Verify FilterEntries across all dimensions + delegation from Smart handle.
	if got := s.FilterEntries(LogFilter{Listener: "smart"}); len(got) != 3 {
		t.Fatalf("listener=smart got %d want 3: %+v", len(got), got)
	}
	if got := smart.FilterEntries(LogFilter{DomainContains: "NAS.LAN", ClientIP: "192.168.5.21"}); len(got) != 2 {
		t.Fatalf("smart FilterEntries domain+client got %d want 2: %+v", len(got), got)
	}
	if got := s.FilterEntries(LogFilter{Action: "BLACKLISTED"}); len(got) != 1 || got[0].Domain != "ads.example" {
		t.Fatalf("action filter unexpected: %+v", got)
	}
	if got := s.FilterEntries(LogFilter{Listener: "real", Limit: 2}); len(got) != 2 ||
		got[0].Domain != "ads.example" || got[1].Domain != "fallback.example" {
		t.Fatalf("limit filter did not return newest 2 oldest-first: %+v", got)
	}
	if got := s.FilterEntries(LogFilter{DomainContains: "no-match-xyz"}); got == nil || len(got) != 0 {
		t.Fatalf("empty filter must return non-nil empty slice: %#v", got)
	}
}

func TestRecentOutcomesEvidenceWindow(t *testing.T) {
	now := time.Unix(500, 0)
	s := New(Config{Now: func() time.Time { return now }})
	for range 24 {
		s.noteOutcome(true, true)
	}
	s.noteOutcome(false, true)
	s.noteOutcome(false, false)
	if n, bad, recovered := s.RecentOutcomes(); n != 16 || bad != 14 || recovered != 1 {
		t.Fatalf("samples %d failures %d retries %d", n, bad, recovered)
	}
	now = now.Add(121 * time.Second)
	if n, _, _ := s.RecentOutcomes(); n != 0 {
		t.Fatal("stale samples")
	}
	s.noteOutcome(true, false)
	now = now.Add(-time.Hour)
	if n, _, _ := s.RecentOutcomes(); n != 0 {
		t.Fatal("future samples")
	}
}
