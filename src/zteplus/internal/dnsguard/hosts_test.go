package dnsguard

import (
	"encoding/binary"
	"net/netip"
	"testing"
)

// queryFor builds a single-question query for name/qtype.
func queryFor(t *testing.T, name string, qtype uint16) []byte {
	t.Helper()
	q, err := buildQuery(name, qtype, 0x1234)
	if err != nil {
		t.Fatal(err)
	}
	return q
}

func buildQuery(name string, qtype, id uint16) ([]byte, error) {
	out := make([]byte, 12, 12+len(name)+6)
	binary.BigEndian.PutUint16(out[0:2], id)
	binary.BigEndian.PutUint16(out[2:4], 0x0100)
	binary.BigEndian.PutUint16(out[4:6], 1)
	label := 0
	for i := 0; i <= len(name); i++ {
		if i == len(name) || name[i] == '.' {
			out = append(out, byte(i-label))
			out = append(out, name[label:i]...)
			label = i + 1
		}
	}
	out = append(out, 0)
	var tail [4]byte
	binary.BigEndian.PutUint16(tail[0:2], qtype)
	binary.BigEndian.PutUint16(tail[2:4], classIN)
	out = append(out, tail[:]...)
	return out, nil
}

func TestHostOverrideAnswersAForIPv4(t *testing.T) {
	s := New(Config{Listen: "127.0.0.1:0", Upstream: "127.0.0.1:1"})
	s.SetHosts([]HostEntry{{Domain: "nas.lan", IP: netip.MustParseAddr("192.168.5.10")}})
	resp := s.Process(queryFor(t, "nas.lan", typeA), "192.168.5.20", "udp")
	if got, ok := AnswerA(resp); !ok || got != "192.168.5.10" {
		t.Fatalf("A answer=%q ok=%v", got, ok)
	}
	if rc := ResponseRCode(resp); rc != rcodeNoError {
		t.Fatalf("rcode=%d", rc)
	}
	if an := binary.BigEndian.Uint16(resp[6:8]); an != 1 {
		t.Fatalf("ancount=%d", an)
	}
	// The log must stay compatible with the adblock filters and stats.
	entries := s.Entries(5)
	if len(entries) != 1 {
		t.Fatalf("entries=%+v", entries)
	}
	e := entries[0]
	if e.Action != "allowed" || e.RCode != 0 || e.Reason != "lan host" || e.Domain != "nas.lan" {
		t.Fatalf("log entry=%+v", e)
	}
	if st := s.Stats(); st.AllowedToday != 1 || st.BlockedToday != 0 {
		t.Fatalf("stats=%+v", st)
	}
}

func TestHostOverrideAnswersAAAAForIPv6(t *testing.T) {
	s := New(Config{Listen: "127.0.0.1:0", Upstream: "127.0.0.1:1"})
	s.SetHosts([]HostEntry{{Domain: "v6.lan", IP: netip.MustParseAddr("fd00::10")}})
	resp := s.Process(queryFor(t, "v6.lan", typeAAAA), "192.168.5.20", "udp")
	if rc := ResponseRCode(resp); rc != rcodeNoError {
		t.Fatalf("rcode=%d", rc)
	}
	if an := binary.BigEndian.Uint16(resp[6:8]); an != 1 {
		t.Fatalf("ancount=%d", an)
	}
	// Verify the record type and rdata length are a real AAAA record.
	off := 12
	_, next, err := decodeName(resp, off)
	if err != nil {
		t.Fatal(err)
	}
	off = next + 4 // skip QTYPE/QCLASS
	_, next, err = decodeName(resp, off)
	if err != nil {
		t.Fatal(err)
	}
	if typ := binary.BigEndian.Uint16(resp[next : next+2]); typ != typeAAAA {
		t.Fatalf("type=%d", typ)
	}
	if rdlen := binary.BigEndian.Uint16(resp[next+8 : next+10]); rdlen != 16 {
		t.Fatalf("rdlen=%d", rdlen)
	}
}

// A hairpin domain must never leak a public AAAA/HTTPS record: every other
// QType gets an immediate NOERROR/NODATA reply.
func TestHostOverrideReturnsNODATAForOtherTypes(t *testing.T) {
	s := New(Config{Listen: "127.0.0.1:0", Upstream: "127.0.0.1:1"})
	s.SetHosts([]HostEntry{{Domain: "nas.lan", IP: netip.MustParseAddr("192.168.5.10")}})
	for _, qtype := range []uint16{typeAAAA, 65, 16, 5} {
		resp := s.Process(queryFor(t, "nas.lan", qtype), "192.168.5.20", "udp")
		if rc := ResponseRCode(resp); rc != rcodeNoError {
			t.Fatalf("qtype %d rcode=%d", qtype, rc)
		}
		if an := binary.BigEndian.Uint16(resp[6:8]); an != 0 {
			t.Fatalf("qtype %d leaked ancount=%d", qtype, an)
		}
		if ns := binary.BigEndian.Uint16(resp[8:10]); ns != 0 {
			t.Fatalf("qtype %d authority=%d", qtype, ns)
		}
	}
	// An IPv6 host must NODATA on A queries too.
	v6 := New(Config{Listen: "127.0.0.1:0", Upstream: "127.0.0.1:1"})
	v6.SetHosts([]HostEntry{{Domain: "v6.lan", IP: netip.MustParseAddr("fd00::10")}})
	resp := v6.Process(queryFor(t, "v6.lan", typeA), "192.168.5.20", "udp")
	if an := binary.BigEndian.Uint16(resp[6:8]); an != 0 {
		t.Fatalf("IPv6 host answered A with %d records", an)
	}
}

// A non-matching query must not be answered locally; the host table only
// covers exact names.
func TestHostOverrideIgnoresOtherNames(t *testing.T) {
	s := New(Config{Listen: "127.0.0.1:0", Upstream: "127.0.0.1:1"})
	s.SetHosts([]HostEntry{{Domain: "nas.lan", IP: netip.MustParseAddr("192.168.5.10")}})
	if s.HostCount() != 1 {
		t.Fatalf("host count=%d", s.HostCount())
	}
	// "sub.nas.lan" is not an exact override and there is no upstream here,
	// so the answer must be SERVFAIL rather than the LAN address.
	resp := s.Process(queryFor(t, "sub.nas.lan", typeA), "192.168.5.20", "udp")
	if got, ok := AnswerA(resp); ok && got == "192.168.5.10" {
		t.Fatal("suffix of a host override was answered locally")
	}
	s.SetHosts(nil)
	if s.HostCount() != 0 {
		t.Fatalf("hosts not cleared: %d", s.HostCount())
	}
}

// The Smart listener shares the policy host table and answers locally instead
// of forwarding to the plugin upstream.
func TestSmartListenerAnswersHostsLocally(t *testing.T) {
	real := New(Config{Listen: "127.0.0.1:0", Upstream: "127.0.0.1:1"})
	real.SetHosts([]HostEntry{{Domain: "nas.lan", IP: netip.MustParseAddr("192.168.5.10")}})
	smart := real.Smart("127.0.0.1:0", "127.0.0.1:1")
	resp := smart.Process(queryFor(t, "nas.lan", typeA), "192.168.5.20", "udp")
	if got, ok := AnswerA(resp); !ok || got != "192.168.5.10" {
		t.Fatalf("smart listener did not answer locally: %q ok=%v", got, ok)
	}
	// The shared policy log records the query exactly once.
	entries := real.Entries(5)
	if len(entries) != 1 || entries[0].Reason != "lan host" {
		t.Fatalf("shared log=%+v", entries)
	}
	// Non-matching names still follow the Smart path (SERVFAIL without an
	// external upstream) and never touch the real-IP cache.
	if got, ok := AnswerA(smart.Process(queryFor(t, "example.org", typeA), "192.168.5.20", "udp")); ok && got == "192.168.5.10" {
		t.Fatal("unrelated name answered from the host table")
	}
	if st := real.CacheStats(); st.Entries != 0 {
		t.Fatalf("smart path wrote the real-IP cache: %+v", st)
	}
	// SetHosts through the Smart handle must reach the shared policy table.
	smart.SetHosts([]HostEntry{{Domain: "ha.lan", IP: netip.MustParseAddr("192.168.5.20")}})
	if n := real.HostCount(); n != 1 {
		t.Fatalf("policy host count after smart SetHosts=%d", n)
	}
	if got, ok := AnswerA(real.Process(queryFor(t, "ha.lan", typeA), "192.168.5.20", "udp")); !ok || got != "192.168.5.20" {
		t.Fatalf("policy did not see smart host update: %q ok=%v", got, ok)
	}
}
