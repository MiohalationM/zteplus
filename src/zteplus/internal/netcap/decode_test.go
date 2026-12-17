package netcap

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"slices"
	"strings"
	"testing"
	"time"
)

func buildEthFrame(srcMAC [6]byte, vlan uint16, etherType uint16, payload []byte) []byte {
	hdr := make([]byte, 0, 18+len(payload))
	hdr = append(hdr, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55) // dst MAC
	hdr = append(hdr, srcMAC[:]...)
	if vlan != 0 {
		hdr = append(hdr, 0x81, 0x00, byte(vlan>>8)&0x0f, byte(vlan))
	}
	hdr = append(hdr, byte(etherType>>8), byte(etherType))
	return append(hdr, payload...)
}

func buildIPv4Packet(src, dst string, proto uint8, payload []byte) []byte {
	total := 20 + len(payload)
	p := make([]byte, 20, total)
	p[0] = 0x45
	binary.BigEndian.PutUint16(p[2:4], uint16(total))
	p[8] = 64
	p[9] = proto
	copy(p[12:16], net.ParseIP(src).To4())
	copy(p[16:20], net.ParseIP(dst).To4())
	return append(p, payload...)
}

func buildIPv6Packet(src, dst string, nextHdr uint8, payload []byte) []byte {
	p := make([]byte, 40, 40+len(payload))
	p[0] = 0x60
	binary.BigEndian.PutUint16(p[4:6], uint16(len(payload)))
	p[6] = nextHdr
	p[7] = 64
	copy(p[8:24], net.ParseIP(src).To16())
	copy(p[24:40], net.ParseIP(dst).To16())
	return append(p, payload...)
}

func buildTCPSegment(sport, dport uint16, seq uint32, flags uint8, payload []byte) []byte {
	b := make([]byte, 20, 20+len(payload))
	binary.BigEndian.PutUint16(b[0:2], sport)
	binary.BigEndian.PutUint16(b[2:4], dport)
	binary.BigEndian.PutUint32(b[4:8], seq)
	b[12] = 5 << 4 // 20B header
	b[13] = flags
	return append(b, payload...)
}

func buildUDPSegment(sport, dport uint16, payload []byte) []byte {
	b := make([]byte, 8, 8+len(payload))
	binary.BigEndian.PutUint16(b[0:2], sport)
	binary.BigEndian.PutUint16(b[2:4], dport)
	binary.BigEndian.PutUint16(b[4:6], uint16(8+len(payload)))
	return append(b, payload...)
}

func buildTLSClientHello(sni string, alpns []string, versions []uint16) []byte {
	var exts []byte
	if sni != "" {
		var list []byte
		list = append(list, 0x00) // host_name
		list = append(list, byte(len(sni)>>8), byte(len(sni)))
		list = append(list, sni...)
		var ext []byte
		ext = append(ext, byte(len(list)>>8), byte(len(list)))
		ext = append(ext, list...)
		exts = append(exts, 0x00, 0x00, byte(len(ext)>>8), byte(len(ext)))
		exts = append(exts, ext...)
	}
	if len(alpns) > 0 {
		var list []byte
		for _, a := range alpns {
			list = append(list, byte(len(a)))
			list = append(list, a...)
		}
		var ext []byte
		ext = append(ext, byte(len(list)>>8), byte(len(list)))
		ext = append(ext, list...)
		exts = append(exts, 0x00, 0x10, byte(len(ext)>>8), byte(len(ext)))
		exts = append(exts, ext...)
	}
	if len(versions) > 0 {
		var ext []byte
		ext = append(ext, byte(len(versions)*2))
		for _, v := range versions {
			ext = append(ext, byte(v>>8), byte(v))
		}
		exts = append(exts, 0x00, 0x2b, byte(len(ext)>>8), byte(len(ext)))
		exts = append(exts, ext...)
	}

	body := make([]byte, 0, 64+len(exts))
	body = append(body, 0x03, 0x03)             // legacy TLS 1.2
	body = append(body, make([]byte, 32)...)    // random
	body = append(body, 0x00)                   // session id len
	body = append(body, 0x00, 0x02, 0x13, 0x01) // 1 cipher suite
	body = append(body, 0x01, 0x00)             // 1 compression method
	body = append(body, byte(len(exts)>>8), byte(len(exts)))
	body = append(body, exts...)

	hs := make([]byte, 4+len(body))
	hs[0] = 0x01 // ClientHello
	hs[1] = byte(len(body) >> 16)
	hs[2] = byte(len(body) >> 8)
	hs[3] = byte(len(body))
	copy(hs[4:], body)

	rec := make([]byte, 5+len(hs))
	rec[0] = 0x16 // Handshake
	rec[1] = 0x03
	rec[2] = 0x01
	binary.BigEndian.PutUint16(rec[3:5], uint16(len(hs)))
	copy(rec[5:], hs)
	return rec
}

func buildTestDNSPacket(id uint16, isResp bool, rcode int, tc bool, qname string, qtype uint16, answers []string, ttl uint32) []byte {
	b := make([]byte, 12)
	binary.BigEndian.PutUint16(b[0:2], id)
	var flags uint16 = 0x0100
	if isResp {
		flags |= 0x8080 | uint16(rcode&0xf)
	}
	if tc {
		flags |= 0x0200
	}
	binary.BigEndian.PutUint16(b[2:4], flags)
	binary.BigEndian.PutUint16(b[4:6], 1)
	if isResp {
		binary.BigEndian.PutUint16(b[6:8], uint16(len(answers)))
	}
	for _, lbl := range strings.Split(strings.TrimSuffix(qname, "."), ".") {
		b = append(b, byte(len(lbl)))
		b = append(b, lbl...)
	}
	b = append(b, 0)
	b = append(b, byte(qtype>>8), byte(qtype), 0x00, 0x01)
	if isResp {
		for _, ans := range answers {
			b = append(b, 0xc0, 0x0c) // compressed pointer to qname
			if ip := net.ParseIP(ans); ip != nil {
				if v4 := ip.To4(); v4 != nil {
					b = append(b, 0x00, 0x01, 0x00, 0x01)
					b = binary.BigEndian.AppendUint32(b, ttl)
					b = append(b, 0x00, 0x04)
					b = append(b, v4...)
				} else {
					b = append(b, 0x00, 0x1c, 0x00, 0x01)
					b = binary.BigEndian.AppendUint32(b, ttl)
					b = append(b, 0x00, 0x10)
					b = append(b, ip.To16()...)
				}
			} else {
				var rdata []byte
				for _, lbl := range strings.Split(strings.TrimSuffix(ans, "."), ".") {
					rdata = append(rdata, byte(len(lbl)))
					rdata = append(rdata, lbl...)
				}
				rdata = append(rdata, 0)
				b = append(b, 0x00, 0x05, 0x00, 0x01)
				b = binary.BigEndian.AppendUint32(b, ttl)
				b = append(b, byte(len(rdata)>>8), byte(len(rdata)))
				b = append(b, rdata...)
			}
		}
	}
	return b
}

func TestDecodePacketEthernetVLANIPv4TCPTLS(t *testing.T) {
	base := time.Date(2026, 12, 17, 1, 0, 0, 0, time.UTC)
	ch := buildTLSClientHello("Api.OpenAI.com", []string{"h2", "http/1.1"}, []uint16{0x0a0a, 0x0304, 0x0303})
	tcp := buildTCPSegment(51234, 443, 1001, tcpFlagPSH|tcpFlagACK, ch)
	ip4 := buildIPv4Packet("192.168.5.10", "198.18.0.5", 6, tcp)
	// Append 4 bytes of trailing Ethernet padding to ensure IPv4 totalLen trimming works.
	eth := buildEthFrame([6]byte{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff}, 42, 0x0800, append(ip4, 0, 0, 0, 0))

	ev, seq, plen, ok := DecodePacket(RawPacket{
		Timestamp: base.Add(25 * time.Millisecond),
		Iface:     "br0",
		Direction: "in",
		Link:      LinkEthernet,
		Data:      eth,
	}, base)
	if !ok {
		t.Fatal("DecodePacket returned ok=false")
	}
	if ev.OffsetMS != 25 || ev.VLAN != 42 || ev.SrcMAC != "aa:bb:cc:dd:ee:ff" || ev.Proto != "tcp" {
		t.Fatalf("L2/header mismatch: %+v", ev)
	}
	if ev.SrcIP != "192.168.5.10" || ev.DstIP != "198.18.0.5" || ev.SrcPort != 51234 || ev.DstPort != 443 {
		t.Fatalf("L3/L4 mismatch: %+v", ev)
	}
	if ev.TCPFlags != "PSH,ACK" || seq != 1001 || plen != len(ch) {
		t.Fatalf("TCP mismatch: flags=%q seq=%d plen=%d want %d", ev.TCPFlags, seq, plen, len(ch))
	}
	if ev.TLS == nil || ev.TLS.SNI != "api.openai.com" || ev.TLS.Version != "TLS1.3" || !slices.Equal(ev.TLS.ALPN, []string{"h2", "http/1.1"}) {
		t.Fatalf("TLS mismatch: %+v", ev.TLS)
	}
}

func TestDecodePacketRawIPv6ExtAndPPP(t *testing.T) {
	base := time.Now()
	// IPv6 with Hop-by-Hop extension header (next=6 TCP, len=0 => 8 bytes).
	hbh := []byte{6, 0, 0, 0, 0, 0, 0, 0}
	tcp := buildTCPSegment(44444, 853, 99, tcpFlagSYN, nil)
	v6 := buildIPv6Packet("2001:db8::1", "2606:4700:4700::1111", 0, append(hbh, tcp...))

	ev, seq, _, ok := DecodePacket(RawPacket{
		Timestamp: base,
		Iface:     "tun0",
		Link:      LinkRawIP,
		Data:      v6,
	}, base)
	if !ok || ev.Proto != "tcp" || ev.SrcIP != "2001:db8::1" || ev.DstIP != "2606:4700:4700::1111" || ev.DstPort != 853 || ev.TCPFlags != "SYN" || seq != 99 {
		t.Fatalf("IPv6 raw decode mismatch: ok=%v ev=%+v seq=%d", ok, ev, seq)
	}

	// PPP 2-byte prefix (0x00, 0x21) before IPv4 UDP DNS.
	dnsMsg := buildTestDNSPacket(0x1234, true, 0, false, "www.google.com", 1, []string{"cname.google.com", "142.250.1.1"}, 120)
	udp := buildUDPSegment(53, 55000, dnsMsg)
	ip4 := buildIPv4Packet("8.8.8.8", "192.168.5.10", 17, udp)
	ppp := append([]byte{0x00, 0x21}, ip4...)

	ev2, _, _, ok2 := DecodePacket(RawPacket{
		Timestamp: base,
		Iface:     "ppp0",
		Link:      LinkRawIP,
		Data:      ppp,
	}, base)
	if !ok2 || ev2.Proto != "udp" || ev2.DNS == nil || !ev2.DNS.IsResponse || ev2.DNS.QName != "www.google.com" ||
		ev2.DNS.MinTTL != 120 || !slices.Equal(ev2.DNS.Answers, []string{"cname.google.com", "142.250.1.1"}) {
		t.Fatalf("PPP DNS decode mismatch: ok=%v ev=%+v dns=%+v", ok2, ev2, ev2.DNS)
	}
}

func TestDecodePacketICMPv4AndICMPv6EmbeddedDst(t *testing.T) {
	base := time.Now()
	// Embedded offending UDP:443 packet inside ICMPv4 port_unreachable.
	offendingUDP := buildUDPSegment(50000, 443, nil)
	offendingIP4 := buildIPv4Packet("192.168.5.10", "142.250.1.1", 17, offendingUDP)
	icmp4 := make([]byte, 8+len(offendingIP4))
	icmp4[0] = 3 // Dest Unreachable
	icmp4[1] = 3 // Port Unreachable
	copy(icmp4[8:], offendingIP4)
	ip4 := buildIPv4Packet("192.168.5.1", "192.168.5.10", 1, icmp4)

	ev4, _, _, ok := DecodePacket(RawPacket{Timestamp: base, Iface: "br0", Link: LinkRawIP, Data: ip4}, base)
	if !ok || ev4.Proto != "icmp" || ev4.ICMP == nil || ev4.ICMP.Meaning != "port_unreachable" || ev4.ICMP.EmbeddedDst != "udp://142.250.1.1:443" {
		t.Fatalf("ICMPv4 decode mismatch: ok=%v ev=%+v icmp=%+v", ok, ev4, ev4.ICMP)
	}

	// ICMPv6 admin_prohibited with embedded UDP/443.
	offendingIP6 := buildIPv6Packet("2001:db8::10", "2606:4700::1", 17, offendingUDP)
	icmp6 := make([]byte, 8+len(offendingIP6))
	icmp6[0] = 1 // Dest Unreachable
	icmp6[1] = 1 // Admin Prohibited
	copy(icmp6[8:], offendingIP6)
	ip6 := buildIPv6Packet("fe80::1", "2001:db8::10", 58, icmp6)

	ev6, _, _, ok6 := DecodePacket(RawPacket{Timestamp: base, Iface: "br0", Link: LinkRawIP, Data: ip6}, base)
	if !ok6 || ev6.Proto != "icmpv6" || ev6.ICMP == nil || ev6.ICMP.IPVersion != 6 ||
		ev6.ICMP.Meaning != "admin_prohibited" || ev6.ICMP.EmbeddedDst != "udp://[2606:4700::1]:443" {
		t.Fatalf("ICMPv6 decode mismatch: ok=%v ev=%+v icmp=%+v", ok6, ev6, ev6.ICMP)
	}
}

func TestDecodePacketMalformedAndFragments(t *testing.T) {
	base := time.Now()
	// ARP frame (0x0806)
	arp := buildEthFrame([6]byte{1, 2, 3, 4, 5, 6}, 0, 0x0806, make([]byte, 28))
	// Non-initial IPv4 fragment
	frag := buildIPv4Packet("192.168.5.10", "1.1.1.1", 6, buildTCPSegment(1000, 443, 1, tcpFlagSYN, nil))
	binary.BigEndian.PutUint16(frag[6:8], 0x0010)

	for name, raw := range map[string]RawPacket{
		"empty":      {Link: LinkEthernet, Data: nil},
		"short_eth":  {Link: LinkEthernet, Data: []byte{1, 2, 3}},
		"arp":        {Link: LinkEthernet, Data: arp},
		"short_ip4":  {Link: LinkRawIP, Data: []byte{0x45, 0, 0, 10}},
		"ipv4_frag":  {Link: LinkRawIP, Data: frag},
		"bad_ip_ver": {Link: LinkRawIP, Data: []byte{0x70, 0, 0, 0}},
		"short_tcp":  {Link: LinkRawIP, Data: buildIPv4Packet("1.1.1.1", "2.2.2.2", 6, []byte{1, 2, 3})},
		"short_udp":  {Link: LinkRawIP, Data: buildIPv4Packet("1.1.1.1", "2.2.2.2", 17, []byte{1, 2})},
		"short_icmp": {Link: LinkRawIP, Data: buildIPv4Packet("1.1.1.1", "2.2.2.2", 1, []byte{8, 0})},
	} {
		if _, _, _, ok := DecodePacket(raw, base); ok {
			t.Errorf("%s unexpectedly decoded as valid", name)
		}
	}
}

type slicePacketSource struct {
	pkts   []RawPacket
	idx    int
	closed bool
}

func (s *slicePacketSource) Next(ctx context.Context) (RawPacket, error) {
	if err := ctx.Err(); err != nil {
		return RawPacket{}, err
	}
	if s.idx >= len(s.pkts) {
		return RawPacket{}, io.EOF
	}
	p := s.pkts[s.idx]
	s.idx++
	return p, nil
}

func (s *slicePacketSource) Close() error {
	s.closed = true
	return nil
}

func TestCaptureWithSourceAnomaliesFiltersAndNotes(t *testing.T) {
	base := time.Date(2026, 12, 17, 2, 0, 0, 0, time.UTC)
	mac := [6]byte{0xaa, 0xbb, 0xcc, 0x00, 0x00, 0x01}
	ethIP4 := func(ms int64, p []byte) RawPacket {
		return RawPacket{
			Timestamp: base.Add(time.Duration(ms) * time.Millisecond),
			Iface:     "br0",
			Direction: "in",
			Link:      LinkEthernet,
			Data:      buildEthFrame(mac, 0, 0x0800, p),
		}
	}

	pkts := []RawPacket{
		// 1. Healthy TCP handshake + TLS ClientHello to Fake-IP (fake_ip_dst only)
		ethIP4(0, buildIPv4Packet("192.168.5.10", "198.18.0.9", 6, buildTCPSegment(50001, 443, 100, tcpFlagSYN, nil))),
		ethIP4(5, buildIPv4Packet("198.18.0.9", "192.168.5.10", 6, buildTCPSegment(443, 50001, 200, tcpFlagSYN|tcpFlagACK, nil))),
		ethIP4(10, buildIPv4Packet("192.168.5.10", "198.18.0.9", 6, buildTCPSegment(50001, 443, 101, tcpFlagPSH|tcpFlagACK,
			buildTLSClientHello("claude.ai", []string{"h2"}, []uint16{0x0304})))),
		// 2. Unanswered SYN + retransmit (syn_no_reply + tcp_retransmit)
		ethIP4(20, buildIPv4Packet("192.168.5.10", "93.184.216.34", 6, buildTCPSegment(50002, 443, 300, tcpFlagSYN, nil))),
		ethIP4(520, buildIPv4Packet("192.168.5.10", "93.184.216.34", 6, buildTCPSegment(50002, 443, 300, tcpFlagSYN, nil))),
		// 3. DoT 853 with RST (dot_853 + tcp_rst)
		ethIP4(30, buildIPv4Packet("192.168.5.10", "1.1.1.1", 6, buildTCPSegment(50003, 853, 400, tcpFlagSYN, nil))),
		ethIP4(35, buildIPv4Packet("1.1.1.1", "192.168.5.10", 6, buildTCPSegment(853, 50003, 0, tcpFlagRST|tcpFlagACK, nil))),
		// 4. QUIC UDP 443 (quic_443)
		ethIP4(40, buildIPv4Packet("192.168.5.10", "142.250.1.1", 17, buildUDPSegment(50004, 443, []byte("quic")))),
		// 5. Rogue DNS to 8.8.8.8:53 with no reply (rogue_dns_53 + dns_no_reply)
		ethIP4(50, buildIPv4Packet("192.168.5.10", "8.8.8.8", 17, buildUDPSegment(50005, 53,
			buildTestDNSPacket(0x11, false, 0, false, "ads.example", 1, nil, 0)))),
		// 6. Router DNS returning NXDOMAIN (dns_error, NOT rogue_dns_53)
		ethIP4(60, buildIPv4Packet("192.168.5.10", "192.168.5.1", 17, buildUDPSegment(50006, 53,
			buildTestDNSPacket(0x12, false, 0, false, "blocked.example", 1, nil, 0)))),
		ethIP4(62, buildIPv4Packet("192.168.5.1", "192.168.5.10", 17, buildUDPSegment(53, 50006,
			buildTestDNSPacket(0x12, true, 3, false, "blocked.example", 1, nil, 0)))),
		// 7. Excluded console port 9099 traffic
		ethIP4(70, buildIPv4Packet("192.168.5.10", "192.168.5.1", 6, buildTCPSegment(50007, 9099, 1, tcpFlagSYN, nil))),
		// 8. ICMP admin_prohibited
		ethIP4(80, buildIPv4Packet("192.168.5.1", "192.168.5.10", 1, []byte{3, 13, 0, 0, 0, 0, 0, 0})),
	}

	src := &slicePacketSource{pkts: pkts}
	rep, err := CaptureWithSource(context.Background(), CaptureOpts{
		Iface:        "br0",
		ExcludePorts: []int{9099, 9090},
	}, src)
	if err != nil {
		t.Fatal(err)
	}
	if !src.closed {
		t.Fatal("source was not closed")
	}
	if rep.Stats.TotalSeen != len(pkts) || rep.Stats.TotalMatched != len(pkts)-1 || rep.Stats.TimelineCount != len(pkts)-1 {
		t.Fatalf("stats mismatch: %+v", rep.Stats)
	}
	if len(rep.Notes) == 0 || !strings.Contains(rep.Notes[0], "FFE/NPU") {
		t.Fatalf("missing FFE/NPU offload note on br0: %v", rep.Notes)
	}

	findFlow := func(dstIP string, dstPort uint16, proto string) *FlowSummary {
		for i := range rep.Flows {
			f := &rep.Flows[i]
			if f.Proto == proto && f.DstIP == dstIP && f.DstPort == dstPort {
				return f
			}
		}
		return nil
	}

	if f := findFlow("198.18.0.9", 443, "tcp"); f == nil || f.SNI != "claude.ai" || f.SYNs != 1 || f.SYNACKs != 1 ||
		slices.Contains(f.Anomalies, "syn_no_reply") || !slices.Contains(f.Anomalies, "fake_ip_dst") {
		t.Fatalf("fake-ip TLS flow unexpected: %+v", f)
	}
	if f := findFlow("93.184.216.34", 443, "tcp"); f == nil || f.Retransmits != 1 ||
		!slices.Contains(f.Anomalies, "syn_no_reply") || !slices.Contains(f.Anomalies, "tcp_retransmit") {
		t.Fatalf("syn_no_reply flow unexpected: %+v", f)
	}
	if f := findFlow("1.1.1.1", 853, "tcp"); f == nil || f.RSTs != 1 ||
		!slices.Contains(f.Anomalies, "dot_853") || !slices.Contains(f.Anomalies, "tcp_rst") || slices.Contains(f.Anomalies, "syn_no_reply") {
		t.Fatalf("dot_853 flow unexpected: %+v", f)
	}
	if f := findFlow("142.250.1.1", 443, "udp"); f == nil || !slices.Contains(f.Anomalies, "quic_443") {
		t.Fatalf("quic_443 flow unexpected: %+v", f)
	}
	if f := findFlow("8.8.8.8", 53, "udp"); f == nil ||
		!slices.Contains(f.Anomalies, "rogue_dns_53") || !slices.Contains(f.Anomalies, "dns_no_reply") {
		t.Fatalf("rogue_dns_53 flow unexpected: %+v", f)
	}
	if f := findFlow("192.168.5.1", 53, "udp"); f == nil ||
		!slices.Contains(f.Anomalies, "dns_error") || slices.Contains(f.Anomalies, "rogue_dns_53") || slices.Contains(f.Anomalies, "dns_no_reply") {
		t.Fatalf("router dns_error flow unexpected: %+v", f)
	}
	if f := findFlow("192.168.5.10", 0, "icmp"); f == nil || !slices.Contains(f.Anomalies, "icmp_admin_prohibited") {
		t.Fatalf("icmp_admin_prohibited flow unexpected: %+v", f)
	}

	// Explicit Port=9099 overrides ExcludePorts=[9099].
	repPort, err := CaptureWithSource(context.Background(), CaptureOpts{
		Iface:        "tun0",
		Port:         9099,
		ExcludePorts: []int{9099},
	}, &slicePacketSource{pkts: pkts})
	if err != nil {
		t.Fatal(err)
	}
	if repPort.Stats.TotalMatched != 1 || len(repPort.Notes) != 0 {
		t.Fatalf("explicit port override or tun0 notes mismatch: stats=%+v notes=%v", repPort.Stats, repPort.Notes)
	}

	// DomainContains + IncludePackets=false + MaxPackets truncation.
	noPkts := false
	repDom, err := CaptureWithSource(context.Background(), CaptureOpts{
		Iface:          "br0",
		DomainContains: "CLAUDE",
		IncludePackets: &noPkts,
	}, &slicePacketSource{pkts: pkts})
	if err != nil {
		t.Fatal(err)
	}
	if repDom.Stats.TotalMatched != 1 || repDom.Stats.TimelineCount != 0 || len(repDom.Packets) != 0 || repDom.Stats.FlowCount != 1 {
		t.Fatalf("domain filter + no-packets mismatch: %+v", repDom)
	}

	repTrunc, err := CaptureWithSource(context.Background(), CaptureOpts{
		Iface:      "br0",
		MaxPackets: 3,
	}, &slicePacketSource{pkts: pkts})
	if err != nil {
		t.Fatal(err)
	}
	if !repTrunc.Stats.Truncated || repTrunc.Stats.TotalMatched != 3 || len(repTrunc.Packets) != 3 {
		t.Fatalf("MaxPackets truncation mismatch: %+v", repTrunc.Stats)
	}
}
