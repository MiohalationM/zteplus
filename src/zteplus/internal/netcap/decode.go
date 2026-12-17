package netcap

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"time"
)

const ffeOffloadNote = "BE5100 FFE/NPU hardware offload caveat: established direct LAN<->WAN flows offloaded to NPU bypass Linux slowpath after initial packets; DNS :53, TCP SYN/SYN-ACK, TLS ClientHello, ICMP errors, and all proxy-redirected / :1054 / :1055 / tun0 / sidestore traffic always traverse Linux netstack and are captured."

const (
	tcpFlagFIN uint8 = 1 << 0
	tcpFlagSYN uint8 = 1 << 1
	tcpFlagRST uint8 = 1 << 2
	tcpFlagPSH uint8 = 1 << 3
	tcpFlagACK uint8 = 1 << 4
	tcpFlagURG uint8 = 1 << 5
)

// DecodePacket decodes one captured Ethernet or raw-IP frame into a PacketEvent.
// It returns (event, tcpSeq, tcpPayloadLen, ok). Non-IP or malformed/fragmented
// frames return ok=false without allocating.
func DecodePacket(raw RawPacket, baseTime time.Time) (PacketEvent, uint32, int, bool) {
	data := raw.Data
	if len(data) == 0 {
		return PacketEvent{}, 0, 0, false
	}

	var offsetMS int64
	if !baseTime.IsZero() && !raw.Timestamp.IsZero() {
		offsetMS = raw.Timestamp.Sub(baseTime).Milliseconds()
		if offsetMS < 0 {
			offsetMS = 0
		}
	}

	ev := PacketEvent{
		OffsetMS:  offsetMS,
		Iface:     raw.Iface,
		Direction: raw.Direction,
		Length:    len(data),
	}

	var ipData []byte
	var ipVer uint8

	switch raw.Link {
	case LinkEthernet:
		if len(data) < 14 {
			return PacketEvent{}, 0, 0, false
		}
		if !isAllZeroMAC(data[6:12]) {
			ev.SrcMAC = net.HardwareAddr(data[6:12]).String()
		}
		etherType := binary.BigEndian.Uint16(data[12:14])
		off := 14
		for tags := 0; tags < 2 && (etherType == 0x8100 || etherType == 0x88a8); tags++ {
			if off+4 > len(data) {
				return PacketEvent{}, 0, 0, false
			}
			ev.VLAN = binary.BigEndian.Uint16(data[off:off+2]) & 0x0fff
			etherType = binary.BigEndian.Uint16(data[off+2 : off+4])
			off += 4
		}
		switch etherType {
		case 0x0800:
			ipVer = 4
		case 0x86dd:
			ipVer = 6
		default:
			return PacketEvent{}, 0, 0, false
		}
		ipData = data[off:]
	case LinkRawIP:
		ipData = stripOptionalPPPHeader(data)
		if len(ipData) == 0 {
			return PacketEvent{}, 0, 0, false
		}
		v := ipData[0] >> 4
		if v != 4 && v != 6 {
			return PacketEvent{}, 0, 0, false
		}
		ipVer = v
	default:
		return PacketEvent{}, 0, 0, false
	}

	var proto uint8
	var l4 []byte

	if ipVer == 4 {
		if len(ipData) < 20 || ipData[0]>>4 != 4 {
			return PacketEvent{}, 0, 0, false
		}
		ihl := int(ipData[0]&0x0f) * 4
		if ihl < 20 || ihl > len(ipData) {
			return PacketEvent{}, 0, 0, false
		}
		totalLen := int(binary.BigEndian.Uint16(ipData[2:4]))
		if totalLen >= ihl && totalLen < len(ipData) {
			ipData = ipData[:totalLen]
		}
		// Skip non-initial IPv4 fragments (no L4 header).
		if binary.BigEndian.Uint16(ipData[6:8])&0x1fff != 0 {
			return PacketEvent{}, 0, 0, false
		}
		proto = ipData[9]
		srcIP, ok1 := netip.AddrFromSlice(ipData[12:16])
		dstIP, ok2 := netip.AddrFromSlice(ipData[16:20])
		if !ok1 || !ok2 {
			return PacketEvent{}, 0, 0, false
		}
		ev.SrcIP = srcIP.String()
		ev.DstIP = dstIP.String()
		l4 = ipData[ihl:]
	} else {
		if len(ipData) < 40 || ipData[0]>>4 != 6 {
			return PacketEvent{}, 0, 0, false
		}
		payloadLen := int(binary.BigEndian.Uint16(ipData[4:6]))
		nextHdr := ipData[6]
		srcIP, ok1 := netip.AddrFromSlice(ipData[8:24])
		dstIP, ok2 := netip.AddrFromSlice(ipData[24:40])
		if !ok1 || !ok2 {
			return PacketEvent{}, 0, 0, false
		}
		ev.SrcIP = srcIP.String()
		ev.DstIP = dstIP.String()
		l4 = ipData[40:]
		if payloadLen > 0 && payloadLen < len(l4) {
			l4 = l4[:payloadLen]
		}
		var ok bool
		proto, l4, ok = skipIPv6ExtHeaders(nextHdr, l4)
		if !ok {
			return PacketEvent{}, 0, 0, false
		}
	}

	var tcpSeq uint32
	var tcpPayloadLen int

	switch proto {
	case 6: // TCP
		if len(l4) < 20 {
			return PacketEvent{}, 0, 0, false
		}
		ev.Proto = "tcp"
		ev.SrcPort = binary.BigEndian.Uint16(l4[0:2])
		ev.DstPort = binary.BigEndian.Uint16(l4[2:4])
		tcpSeq = binary.BigEndian.Uint32(l4[4:8])
		dataOff := int(l4[12]>>4) * 4
		if dataOff < 20 || dataOff > len(l4) {
			return PacketEvent{}, 0, 0, false
		}
		ev.TCPFlags = formatTCPFlags(l4[13])
		payload := l4[dataOff:]
		tcpPayloadLen = len(payload)
		if len(payload) >= 5 && payload[0] == 0x16 && payload[1] == 0x03 {
			ev.TLS = parseTLSClientHello(payload)
		}
		if ev.TLS == nil && isDNSPort(ev.SrcPort, ev.DstPort) && len(payload) >= 14 {
			dnsLen := int(binary.BigEndian.Uint16(payload[0:2]))
			if dnsLen >= 12 && 2+dnsLen <= len(payload) {
				ev.DNS = parseDNS(payload[2 : 2+dnsLen])
			}
		}
		return ev, tcpSeq, tcpPayloadLen, true

	case 17: // UDP
		if len(l4) < 8 {
			return PacketEvent{}, 0, 0, false
		}
		ev.Proto = "udp"
		ev.SrcPort = binary.BigEndian.Uint16(l4[0:2])
		ev.DstPort = binary.BigEndian.Uint16(l4[2:4])
		udpLen := int(binary.BigEndian.Uint16(l4[4:6]))
		payload := l4[8:]
		if udpLen >= 8 && udpLen-8 < len(payload) {
			payload = payload[:udpLen-8]
		}
		if isDNSPort(ev.SrcPort, ev.DstPort) || ev.SrcPort == 5353 || ev.DstPort == 5353 {
			ev.DNS = parseDNS(payload)
		}
		return ev, 0, 0, true

	case 1: // ICMPv4
		if ipVer != 4 || len(l4) < 8 {
			return PacketEvent{}, 0, 0, false
		}
		ev.Proto = "icmp"
		ev.ICMP = parseICMPv4(l4)
		return ev, 0, 0, true

	case 58: // ICMPv6
		if ipVer != 6 || len(l4) < 8 {
			return PacketEvent{}, 0, 0, false
		}
		ev.Proto = "icmpv6"
		ev.ICMP = parseICMPv6(l4)
		return ev, 0, 0, true

	default:
		return PacketEvent{}, 0, 0, false
	}
}

func isAllZeroMAC(b []byte) bool {
	for _, v := range b {
		if v != 0 {
			return false
		}
	}
	return true
}

func stripOptionalPPPHeader(data []byte) []byte {
	if len(data) == 0 {
		return nil
	}
	if v := data[0] >> 4; v == 4 || v == 6 {
		return data
	}
	if len(data) >= 4 && data[0] == 0xff && data[1] == 0x03 {
		if (data[2] == 0x00 && data[3] == 0x21) || (data[2] == 0x00 && data[3] == 0x57) {
			return data[4:]
		}
	}
	if len(data) >= 2 && ((data[0] == 0x00 && data[1] == 0x21) || (data[0] == 0x00 && data[1] == 0x57)) {
		return data[2:]
	}
	return data
}

func skipIPv6ExtHeaders(next uint8, body []byte) (uint8, []byte, bool) {
	for i := 0; i < 8; i++ {
		switch next {
		case 0, 43, 60: // Hop-by-Hop, Routing, Destination Options
			if len(body) < 2 {
				return 0, nil, false
			}
			hdrLen := (int(body[1]) + 1) * 8
			if hdrLen > len(body) {
				return 0, nil, false
			}
			next = body[0]
			body = body[hdrLen:]
		case 44: // Fragment
			if len(body) < 8 {
				return 0, nil, false
			}
			fragOff := binary.BigEndian.Uint16(body[2:4]) >> 3
			if fragOff != 0 {
				return 0, nil, false
			}
			next = body[0]
			body = body[8:]
		case 51: // Authentication Header
			if len(body) < 2 {
				return 0, nil, false
			}
			hdrLen := (int(body[1]) + 2) * 4
			if hdrLen > len(body) {
				return 0, nil, false
			}
			next = body[0]
			body = body[hdrLen:]
		default:
			return next, body, true
		}
	}
	return next, body, true
}

func isDNSPort(src, dst uint16) bool {
	switch src {
	case 53, 1053, 1054, 1055:
		return true
	}
	switch dst {
	case 53, 1053, 1054, 1055:
		return true
	}
	return false
}

func formatTCPFlags(flags uint8) string {
	var parts [6]string
	n := 0
	if flags&tcpFlagSYN != 0 {
		parts[n] = "SYN"
		n++
	}
	if flags&tcpFlagFIN != 0 {
		parts[n] = "FIN"
		n++
	}
	if flags&tcpFlagRST != 0 {
		parts[n] = "RST"
		n++
	}
	if flags&tcpFlagPSH != 0 {
		parts[n] = "PSH"
		n++
	}
	if flags&tcpFlagACK != 0 {
		parts[n] = "ACK"
		n++
	}
	if flags&tcpFlagURG != 0 {
		parts[n] = "URG"
		n++
	}
	return strings.Join(parts[:n], ",")
}

func parseTCPFlagMask(flags string) uint8 {
	if flags == "" {
		return 0
	}
	var m uint8
	for _, f := range strings.Split(flags, ",") {
		switch f {
		case "SYN":
			m |= tcpFlagSYN
		case "FIN":
			m |= tcpFlagFIN
		case "RST":
			m |= tcpFlagRST
		case "PSH":
			m |= tcpFlagPSH
		case "ACK":
			m |= tcpFlagACK
		case "URG":
			m |= tcpFlagURG
		}
	}
	return m
}

func parseICMPv4(b []byte) *ICMPInfo {
	typ, code := b[0], b[1]
	info := &ICMPInfo{
		IPVersion: 4,
		Type:      typ,
		Code:      code,
	}
	switch typ {
	case 0:
		info.Meaning = "echo_reply"
	case 8:
		info.Meaning = "echo_request"
	case 3:
		switch code {
		case 0:
			info.Meaning = "net_unreachable"
		case 1:
			info.Meaning = "host_unreachable"
		case 2:
			info.Meaning = "proto_unreachable"
		case 3:
			info.Meaning = "port_unreachable"
		case 4:
			info.Meaning = "frag_needed"
		case 9, 10, 13:
			info.Meaning = "admin_prohibited"
		default:
			info.Meaning = "dest_unreachable"
		}
	case 5:
		info.Meaning = "redirect"
	case 11:
		switch code {
		case 0:
			info.Meaning = "ttl_exceeded"
		case 1:
			info.Meaning = "frag_reassembly_exceeded"
		default:
			info.Meaning = "time_exceeded"
		}
	}
	// Error types carry the offending IPv4 header + first 8 bytes of L4 header at offset 8.
	if typ == 3 || typ == 4 || typ == 5 || typ == 11 || typ == 12 {
		info.EmbeddedDst = decodeEmbeddedIPv4Dst(b[8:])
	}
	return info
}

func decodeEmbeddedIPv4Dst(emb []byte) string {
	if len(emb) < 20 || emb[0]>>4 != 4 {
		return ""
	}
	ihl := int(emb[0]&0x0f) * 4
	if ihl < 20 || ihl > len(emb) {
		return ""
	}
	proto := emb[9]
	dst, ok := netip.AddrFromSlice(emb[16:20])
	if !ok {
		return ""
	}
	l4 := emb[ihl:]
	switch proto {
	case 6:
		if len(l4) >= 4 {
			dport := binary.BigEndian.Uint16(l4[2:4])
			return fmt.Sprintf("tcp://%s:%d", dst.String(), dport)
		}
		return "tcp://" + dst.String()
	case 17:
		if len(l4) >= 4 {
			dport := binary.BigEndian.Uint16(l4[2:4])
			return fmt.Sprintf("udp://%s:%d", dst.String(), dport)
		}
		return "udp://" + dst.String()
	case 1:
		return "icmp://" + dst.String()
	default:
		return fmt.Sprintf("ip%d://%s", proto, dst.String())
	}
}

func parseICMPv6(b []byte) *ICMPInfo {
	typ, code := b[0], b[1]
	info := &ICMPInfo{
		IPVersion: 6,
		Type:      typ,
		Code:      code,
	}
	switch typ {
	case 1:
		switch code {
		case 0:
			info.Meaning = "no_route"
		case 1:
			info.Meaning = "admin_prohibited"
		case 3:
			info.Meaning = "addr_unreachable"
		case 4:
			info.Meaning = "port_unreachable"
		default:
			info.Meaning = "dest_unreachable"
		}
	case 2:
		info.Meaning = "packet_too_big"
	case 3:
		info.Meaning = "time_exceeded"
	case 128:
		info.Meaning = "echo_request"
	case 129:
		info.Meaning = "echo_reply"
	case 133:
		info.Meaning = "router_solicitation"
	case 134:
		info.Meaning = "router_advertisement"
	case 135:
		info.Meaning = "neighbor_solicitation"
	case 136:
		info.Meaning = "neighbor_advertisement"
	}
	if typ == 1 || typ == 2 || typ == 3 || typ == 4 {
		info.EmbeddedDst = decodeEmbeddedIPv6Dst(b[8:])
	}
	return info
}

func decodeEmbeddedIPv6Dst(emb []byte) string {
	if len(emb) < 40 || emb[0]>>4 != 6 {
		return ""
	}
	dst, ok := netip.AddrFromSlice(emb[24:40])
	if !ok {
		return ""
	}
	proto, l4, ok := skipIPv6ExtHeaders(emb[6], emb[40:])
	if !ok {
		return ""
	}
	switch proto {
	case 6:
		if len(l4) >= 4 {
			dport := binary.BigEndian.Uint16(l4[2:4])
			return fmt.Sprintf("tcp://[%s]:%d", dst.String(), dport)
		}
		return fmt.Sprintf("tcp://[%s]", dst.String())
	case 17:
		if len(l4) >= 4 {
			dport := binary.BigEndian.Uint16(l4[2:4])
			return fmt.Sprintf("udp://[%s]:%d", dst.String(), dport)
		}
		return fmt.Sprintf("udp://[%s]", dst.String())
	case 58:
		return fmt.Sprintf("icmpv6://[%s]", dst.String())
	default:
		return fmt.Sprintf("ip%d://[%s]", proto, dst.String())
	}
}

// parseTLSClientHello extracts SNI, ALPN, and negotiated/offered TLS version
// from a TLS record carrying a Handshake ClientHello message.
func parseTLSClientHello(b []byte) *TLSInfo {
	if len(b) < 5 || b[0] != 0x16 || b[1] != 0x03 || b[2] > 0x04 {
		return nil
	}
	recLen := int(binary.BigEndian.Uint16(b[3:5]))
	hs := b[5:]
	if recLen > 0 && recLen < len(hs) {
		hs = hs[:recLen]
	}
	if len(hs) < 4 || hs[0] != 0x01 { // HandshakeType ClientHello
		return nil
	}
	hsLen := int(hs[1])<<16 | int(hs[2])<<8 | int(hs[3])
	body := hs[4:]
	if hsLen > 0 && hsLen < len(body) {
		body = body[:hsLen]
	}
	// Minimum ClientHello: 2B legacy_version + 32B random + 1B sid_len
	if len(body) < 35 {
		return nil
	}
	legacyVer := binary.BigEndian.Uint16(body[0:2])
	off := 34
	sidLen := int(body[off])
	off++
	if off+sidLen+2 > len(body) {
		return nil
	}
	off += sidLen

	csLen := int(binary.BigEndian.Uint16(body[off : off+2]))
	off += 2
	if off+csLen+1 > len(body) {
		return nil
	}
	off += csLen

	cmLen := int(body[off])
	off++
	if off+cmLen > len(body) {
		return nil
	}
	off += cmLen

	info := &TLSInfo{Version: tlsVersionName(legacyVer)}
	if off+2 > len(body) {
		return info
	}
	extTotal := int(binary.BigEndian.Uint16(body[off : off+2]))
	off += 2
	extEnd := off + extTotal
	if extEnd > len(body) {
		extEnd = len(body)
	}

	var highestSupported uint16
	for off+4 <= extEnd {
		extType := binary.BigEndian.Uint16(body[off : off+2])
		extLen := int(binary.BigEndian.Uint16(body[off+2 : off+4]))
		off += 4
		if off+extLen > extEnd {
			break
		}
		ext := body[off : off+extLen]
		off += extLen

		switch extType {
		case 0x0000: // server_name (SNI)
			if len(ext) >= 2 {
				listLen := int(binary.BigEndian.Uint16(ext[0:2]))
				p := 2
				end := min(2+listLen, len(ext))
				for p+3 <= end {
					nameType := ext[p]
					nameLen := int(binary.BigEndian.Uint16(ext[p+1 : p+3]))
					p += 3
					if p+nameLen > end {
						break
					}
					if nameType == 0 && nameLen > 0 {
						info.SNI = strings.ToLower(string(ext[p : p+nameLen]))
						break
					}
					p += nameLen
				}
			}
		case 0x0010: // application_layer_protocol_negotiation (ALPN)
			if len(ext) >= 2 {
				listLen := int(binary.BigEndian.Uint16(ext[0:2]))
				p := 2
				end := min(2+listLen, len(ext))
				for p < end && len(info.ALPN) < 6 {
					l := int(ext[p])
					p++
					if l == 0 || p+l > end {
						break
					}
					info.ALPN = append(info.ALPN, string(ext[p:p+l]))
					p += l
				}
			}
		case 0x002b: // supported_versions
			if len(ext) >= 3 {
				listLen := int(ext[0])
				end := min(1+listLen, len(ext))
				for p := 1; p+2 <= end; p += 2 {
					v := binary.BigEndian.Uint16(ext[p : p+2])
					if isTLSGrease(v) {
						continue
					}
					if v >= 0x0301 && v <= 0x0304 && v > highestSupported {
						highestSupported = v
					}
				}
			}
		}
	}
	if highestSupported != 0 {
		info.Version = tlsVersionName(highestSupported)
	}
	return info
}

func isTLSGrease(v uint16) bool {
	return (v&0x0f0f) == 0x0a0a && (v>>8) == (v&0xff)
}

func tlsVersionName(v uint16) string {
	switch v {
	case 0x0304:
		return "TLS1.3"
	case 0x0303:
		return "TLS1.2"
	case 0x0302:
		return "TLS1.1"
	case 0x0301:
		return "TLS1.0"
	case 0x0300:
		return "SSL3.0"
	default:
		return ""
	}
}

// parseDNS decodes one RFC 1035 DNS message (query or response).
func parseDNS(msg []byte) *DNSInfo {
	if len(msg) < 12 {
		return nil
	}
	id := binary.BigEndian.Uint16(msg[0:2])
	flags := binary.BigEndian.Uint16(msg[2:4])
	isResp := flags&0x8000 != 0
	tc := flags&0x0200 != 0
	rcode := int(flags & 0x000f)
	qd := int(binary.BigEndian.Uint16(msg[4:6]))
	an := int(binary.BigEndian.Uint16(msg[6:8]))
	if qd == 0 || qd > 4 || an > 64 {
		return nil
	}

	off := 12
	var qname string
	var qtype uint16
	for i := 0; i < qd; i++ {
		name, next, err := decodeDNSName(msg, off)
		if err != nil || next+4 > len(msg) {
			return nil
		}
		if i == 0 {
			qname = name
			qtype = binary.BigEndian.Uint16(msg[next : next+2])
		}
		off = next + 4
	}

	info := &DNSInfo{
		ID:         id,
		IsResponse: isResp,
		QName:      qname,
		QType:      dnsQTypeName(qtype),
		RCode:      rcode,
		RCodeName:  dnsRCodeName(rcode),
		Truncated:  tc,
	}

	if isResp && an > 0 {
		var minTTL uint32
		hasTTL := false
		for i := 0; i < an; i++ {
			_, next, err := decodeDNSName(msg, off)
			if err != nil || next+10 > len(msg) {
				break
			}
			rrType := binary.BigEndian.Uint16(msg[next : next+2])
			ttl := binary.BigEndian.Uint32(msg[next+4 : next+8])
			rdlen := int(binary.BigEndian.Uint16(msg[next+8 : next+10]))
			rdataStart := next + 10
			if rdataStart+rdlen > len(msg) {
				break
			}
			if !hasTTL || ttl < minTTL {
				minTTL = ttl
				hasTTL = true
			}
			if len(info.Answers) < 6 {
				switch rrType {
				case 1: // A
					if rdlen == 4 {
						if ip, ok := netip.AddrFromSlice(msg[rdataStart : rdataStart+4]); ok {
							info.Answers = append(info.Answers, ip.String())
						}
					}
				case 28: // AAAA
					if rdlen == 16 {
						if ip, ok := netip.AddrFromSlice(msg[rdataStart : rdataStart+16]); ok {
							info.Answers = append(info.Answers, ip.String())
						}
					}
				case 5: // CNAME
					if cname, _, err := decodeDNSName(msg, rdataStart); err == nil && cname != "" {
						info.Answers = append(info.Answers, cname)
					}
				case 16: // TXT
					if txt := decodeTXTRData(msg[rdataStart : rdataStart+rdlen]); txt != "" {
						info.Answers = append(info.Answers, txt)
					}
				case 65: // HTTPS / SVCB
					if target := decodeHTTPSRData(msg, rdataStart, rdlen); target != "" {
						info.Answers = append(info.Answers, target)
					}
				}
			}
			off = rdataStart + rdlen
		}
		if hasTTL {
			info.MinTTL = minTTL
		}
	}

	return info
}

func decodeTXTRData(b []byte) string {
	var out strings.Builder
	for off := 0; off < len(b); {
		n := int(b[off])
		off++
		if off+n > len(b) {
			break
		}
		out.Write(b[off : off+n])
		off += n
		if out.Len() >= 120 {
			break
		}
	}
	return out.String()
}

func decodeHTTPSRData(msg []byte, start, rdlen int) string {
	if rdlen < 3 || start+rdlen > len(msg) {
		return ""
	}
	prio := binary.BigEndian.Uint16(msg[start : start+2])
	target, _, err := decodeDNSName(msg, start+2)
	if err != nil {
		return ""
	}
	if target == "" {
		target = "."
	}
	return fmt.Sprintf("https:%d:%s", prio, target)
}

func decodeDNSName(msg []byte, off int) (string, int, error) {
	var buf [253]byte
	name := buf[:0]
	next := -1
	jumps := 0
	for {
		if off >= len(msg) {
			return "", 0, errors.New("dns: out of range")
		}
		l := int(msg[off])
		if l == 0 {
			off++
			if next < 0 {
				next = off
			}
			break
		}
		if l&0xc0 == 0xc0 {
			if off+1 >= len(msg) {
				return "", 0, errors.New("dns: truncated pointer")
			}
			ptr := int(binary.BigEndian.Uint16(msg[off:off+2]) & 0x3fff)
			if next < 0 {
				next = off + 2
			}
			if ptr >= len(msg) || jumps > 32 {
				return "", 0, errors.New("dns: bad pointer")
			}
			off = ptr
			jumps++
			continue
		}
		if l > 63 || off+1+l > len(msg) {
			return "", 0, errors.New("dns: bad label")
		}
		if len(name) != 0 {
			if len(name) == len(buf) {
				return "", 0, errors.New("dns: name too long")
			}
			name = append(name, '.')
		}
		if len(name)+l > len(buf) {
			return "", 0, errors.New("dns: name too long")
		}
		name = append(name, msg[off+1:off+1+l]...)
		off += 1 + l
	}
	return strings.ToLower(string(name)), next, nil
}

func dnsQTypeName(qtype uint16) string {
	switch qtype {
	case 1:
		return "A"
	case 2:
		return "NS"
	case 5:
		return "CNAME"
	case 6:
		return "SOA"
	case 12:
		return "PTR"
	case 15:
		return "MX"
	case 16:
		return "TXT"
	case 28:
		return "AAAA"
	case 33:
		return "SRV"
	case 64:
		return "SVCB"
	case 65:
		return "HTTPS"
	case 255:
		return "ANY"
	default:
		return fmt.Sprintf("TYPE%d", qtype)
	}
}

func dnsRCodeName(rcode int) string {
	switch rcode {
	case 0:
		return "NOERROR"
	case 1:
		return "FORMERR"
	case 2:
		return "SERVFAIL"
	case 3:
		return "NXDOMAIN"
	case 4:
		return "NOTIMP"
	case 5:
		return "REFUSED"
	default:
		return fmt.Sprintf("RCODE%d", rcode)
	}
}

type flowKey struct {
	proto string
	aIP   string
	aPort uint16
	bIP   string
	bPort uint16
}

func canonicalFlowKey(ev PacketEvent) (flowKey, bool) {
	aIP, aPort := ev.SrcIP, ev.SrcPort
	bIP, bPort := ev.DstIP, ev.DstPort
	if ev.Proto == "icmp" || ev.Proto == "icmpv6" {
		aPort, bPort = 0, 0
	}
	swapped := false
	if aIP > bIP || (aIP == bIP && aPort > bPort) {
		aIP, bIP = bIP, aIP
		aPort, bPort = bPort, aPort
		swapped = true
	}
	return flowKey{
		proto: ev.Proto,
		aIP:   aIP,
		aPort: aPort,
		bIP:   bIP,
		bPort: bPort,
	}, swapped
}

type tcpSeqKey struct {
	reverse bool
	seq     uint32
	plen    int
	syn     bool
	fin     bool
}

type flowAcc struct {
	summary      FlowSummary
	flagMask     uint8
	seenSeq      map[tcpSeqKey]struct{}
	dnsQuerySeen bool
	dnsRespSeen  bool
	dnsRespErr   bool
	icmpUnreach  bool
	icmpAdmin    bool
	rogueDNS53   bool
	fakeIPDst    bool
}

// CaptureWithSource reads frames from src under the bounds/filters in opts and
// builds a structured CaptureReport with timeline, flows, and anomalies.
func CaptureWithSource(ctx context.Context, opts CaptureOpts, src PacketSource) (CaptureReport, error) {
	if src == nil {
		return CaptureReport{}, errors.New("netcap: nil packet source")
	}
	defer src.Close()

	iface := strings.TrimSpace(opts.Iface)
	if iface == "" {
		iface = "br0"
	}
	duration := opts.Duration
	if duration <= 0 {
		duration = DefaultCaptureDuration
	}
	if duration < time.Second {
		duration = time.Second
	}
	if duration > MaxCaptureDuration {
		duration = MaxCaptureDuration
	}
	maxPackets := opts.MaxPackets
	if maxPackets <= 0 {
		maxPackets = DefaultMaxPackets
	}
	if maxPackets > MaxCapturePackets {
		maxPackets = MaxCapturePackets
	}
	includePackets := true
	if opts.IncludePackets != nil {
		includePackets = *opts.IncludePackets
	}
	protoFilter := strings.ToLower(strings.TrimSpace(opts.Proto))
	if protoFilter == "" {
		protoFilter = "all"
	}
	clientRaw := strings.TrimSpace(opts.ClientIP)
	clientAddr, hasClientAddr := parseOptionalAddr(clientRaw)
	domainNeedle := strings.ToLower(strings.TrimSpace(opts.DomainContains))

	excludedPorts := make(map[int]struct{}, len(opts.ExcludePorts))
	for _, p := range opts.ExcludePorts {
		if p > 0 && p != opts.Port {
			excludedPorts[p] = struct{}{}
		}
	}

	capCtx, cancel := context.WithTimeout(ctx, duration)
	defer cancel()

	start := time.Now()
	var baseTime time.Time
	flows := make(map[flowKey]*flowAcc, 32)
	var timeline []PacketEvent
	if includePackets {
		timeline = make([]PacketEvent, 0, min(maxPackets, 64))
	}

	var stats CaptureStats
	stats.Iface = iface

	for {
		raw, err := src.Next(capCtx)
		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			if errors.Is(err, context.DeadlineExceeded) && ctx.Err() == nil {
				break
			}
			if errors.Is(err, context.Canceled) && ctx.Err() != nil {
				// Parent caller canceled the capture.
				return buildCaptureReport(iface, start, stats, flows, timeline), ctx.Err()
			}
			if capCtx.Err() != nil {
				break
			}
			return CaptureReport{}, err
		}
		stats.TotalSeen++
		if baseTime.IsZero() {
			if !raw.Timestamp.IsZero() {
				baseTime = raw.Timestamp
			} else {
				baseTime = start
			}
		}
		ev, tcpSeq, tcpPayloadLen, ok := DecodePacket(raw, baseTime)
		if !ok {
			continue
		}
		if !matchPacketFilter(ev, clientRaw, clientAddr, hasClientAddr, opts.Port, protoFilter, domainNeedle, excludedPorts) {
			continue
		}

		stats.TotalMatched++
		if includePackets && len(timeline) < maxPackets {
			timeline = append(timeline, ev)
		}
		updateFlow(flows, ev, tcpSeq, tcpPayloadLen)

		if stats.TotalMatched >= maxPackets {
			stats.Truncated = true
			break
		}
	}

	return buildCaptureReport(iface, start, stats, flows, timeline), nil
}

func parseOptionalAddr(raw string) (netip.Addr, bool) {
	if raw == "" {
		return netip.Addr{}, false
	}
	a, err := netip.ParseAddr(raw)
	if err != nil {
		return netip.Addr{}, false
	}
	return a.Unmap(), true
}

func matchPacketFilter(
	ev PacketEvent,
	clientRaw string,
	clientAddr netip.Addr,
	hasClientAddr bool,
	port int,
	protoFilter string,
	domainNeedle string,
	excludedPorts map[int]struct{},
) bool {
	if len(excludedPorts) > 0 {
		if _, ex := excludedPorts[int(ev.SrcPort)]; ex {
			return false
		}
		if _, ex := excludedPorts[int(ev.DstPort)]; ex {
			return false
		}
	}
	if clientRaw != "" {
		if !ipMatches(ev.SrcIP, clientRaw, clientAddr, hasClientAddr) &&
			!ipMatches(ev.DstIP, clientRaw, clientAddr, hasClientAddr) {
			return false
		}
	}
	if port > 0 {
		if int(ev.SrcPort) != port && int(ev.DstPort) != port {
			return false
		}
	}
	switch protoFilter {
	case "", "all":
	case "tcp":
		if ev.Proto != "tcp" {
			return false
		}
	case "udp":
		if ev.Proto != "udp" {
			return false
		}
	case "icmp":
		if ev.Proto != "icmp" && ev.Proto != "icmpv6" {
			return false
		}
	case "dns":
		if ev.DNS == nil {
			return false
		}
	case "tls":
		if ev.TLS == nil {
			return false
		}
	default:
		if ev.Proto != protoFilter {
			return false
		}
	}
	if domainNeedle != "" {
		matched := false
		if ev.DNS != nil {
			if strings.Contains(strings.ToLower(ev.DNS.QName), domainNeedle) {
				matched = true
			}
			for _, ans := range ev.DNS.Answers {
				if strings.Contains(strings.ToLower(ans), domainNeedle) {
					matched = true
					break
				}
			}
		}
		if !matched && ev.TLS != nil && strings.Contains(strings.ToLower(ev.TLS.SNI), domainNeedle) {
			matched = true
		}
		if !matched {
			return false
		}
	}
	return true
}

func ipMatches(got, wantRaw string, wantAddr netip.Addr, hasAddr bool) bool {
	if hasAddr {
		if a, err := netip.ParseAddr(got); err == nil {
			return a.Unmap() == wantAddr
		}
	}
	return strings.EqualFold(got, wantRaw)
}

func updateFlow(flows map[flowKey]*flowAcc, ev PacketEvent, tcpSeq uint32, tcpPayloadLen int) {
	key, reverse := canonicalFlowKey(ev)
	acc, exists := flows[key]
	if !exists {
		srcIP, srcPort, dstIP, dstPort := ev.SrcIP, ev.SrcPort, ev.DstIP, ev.DstPort
		// If the first captured packet is clearly a server reply (SYN-ACK or DNS response),
		// orient the FlowSummary so Src is the client and Dst is the server.
		flags := parseTCPFlagMask(ev.TCPFlags)
		if (flags&(tcpFlagSYN|tcpFlagACK)) == (tcpFlagSYN|tcpFlagACK) ||
			(ev.DNS != nil && ev.DNS.IsResponse) {
			srcIP, dstIP = dstIP, srcIP
			srcPort, dstPort = dstPort, srcPort
		}
		acc = &flowAcc{
			summary: FlowSummary{
				Iface:   ev.Iface,
				Proto:   ev.Proto,
				SrcIP:   srcIP,
				SrcPort: srcPort,
				DstIP:   dstIP,
				DstPort: dstPort,
				SrcMAC:  ev.SrcMAC,
				FirstMS: ev.OffsetMS,
				LastMS:  ev.OffsetMS,
			},
		}
		flows[key] = acc
	}
	s := &acc.summary
	s.Packets++
	s.Bytes += ev.Length
	if ev.OffsetMS < s.FirstMS {
		s.FirstMS = ev.OffsetMS
	}
	if ev.OffsetMS > s.LastMS {
		s.LastMS = ev.OffsetMS
	}
	if s.SrcMAC == "" && ev.SrcMAC != "" {
		s.SrcMAC = ev.SrcMAC
	}

	if isFakeIPString(ev.DstIP) || isFakeIPString(ev.SrcIP) {
		acc.fakeIPDst = true
	}

	if ev.Proto == "tcp" {
		fm := parseTCPFlagMask(ev.TCPFlags)
		acc.flagMask |= fm
		if fm&tcpFlagSYN != 0 {
			if fm&tcpFlagACK != 0 {
				s.SYNACKs++
			} else {
				s.SYNs++
			}
		}
		if fm&tcpFlagRST != 0 {
			s.RSTs++
		}
		// Detect TCP retransmissions for segments consuming sequence space (data, SYN, or FIN).
		hasSyn := fm&tcpFlagSYN != 0
		hasFin := fm&tcpFlagFIN != 0
		if tcpPayloadLen > 0 || hasSyn || hasFin {
			if acc.seenSeq == nil {
				acc.seenSeq = make(map[tcpSeqKey]struct{}, 8)
			}
			sk := tcpSeqKey{reverse: reverse, seq: tcpSeq, plen: tcpPayloadLen, syn: hasSyn, fin: hasFin}
			if _, dup := acc.seenSeq[sk]; dup {
				s.Retransmits++
			} else if len(acc.seenSeq) < 64 {
				acc.seenSeq[sk] = struct{}{}
			}
		}
	}

	if ev.TLS != nil {
		if s.SNI == "" && ev.TLS.SNI != "" {
			s.SNI = ev.TLS.SNI
		}
		if len(s.ALPN) == 0 && len(ev.TLS.ALPN) > 0 {
			s.ALPN = append([]string(nil), ev.TLS.ALPN...)
		}
	}

	if ev.DNS != nil {
		if ev.DNS.IsResponse {
			acc.dnsRespSeen = true
			if ev.DNS.RCode != 0 {
				acc.dnsRespErr = true
			}
			// Prefer storing the richer response metadata on the flow.
			cp := *ev.DNS
			if len(ev.DNS.Answers) > 0 {
				cp.Answers = append([]string(nil), ev.DNS.Answers...)
			}
			s.DNS = &cp
		} else {
			acc.dnsQuerySeen = true
			if s.DNS == nil {
				cp := *ev.DNS
				s.DNS = &cp
			}
		}
	}

	if ev.DstPort == 53 && isPublicIP(ev.DstIP) {
		acc.rogueDNS53 = true
	}

	if ev.ICMP != nil {
		if ev.ICMP.Meaning == "admin_prohibited" {
			acc.icmpAdmin = true
		} else if strings.Contains(ev.ICMP.Meaning, "unreachable") || ev.ICMP.Meaning == "no_route" {
			acc.icmpUnreach = true
		}
		// Keep the first error ICMP, or the first ICMP if none yet.
		if s.ICMP == nil || (ev.ICMP.EmbeddedDst != "" && s.ICMP.EmbeddedDst == "") {
			cp := *ev.ICMP
			s.ICMP = &cp
		}
	}
}

func isPublicIP(raw string) bool {
	addr, err := netip.ParseAddr(raw)
	if err != nil {
		return false
	}
	addr = addr.Unmap()
	if addr.IsLoopback() || addr.IsPrivate() || addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() || addr.IsMulticast() || addr.IsUnspecified() ||
		!addr.IsGlobalUnicast() {
		return false
	}
	if fakeIPPrefix.Contains(addr) {
		return false
	}
	return true
}

func finalizeFlowAnomalies(acc *flowAcc) {
	s := &acc.summary
	if acc.flagMask != 0 {
		s.TCPFlags = formatTCPFlags(acc.flagMask)
	}
	add := func(tag string) {
		if !slices.Contains(s.Anomalies, tag) {
			s.Anomalies = append(s.Anomalies, tag)
		}
	}
	if s.Proto == "tcp" {
		if s.SYNs > 0 && s.SYNACKs == 0 && s.RSTs == 0 {
			add("syn_no_reply")
		}
		if s.RSTs > 0 {
			add("tcp_rst")
		}
		if s.Retransmits > 0 {
			add("tcp_retransmit")
		}
		if s.DstPort == 853 || s.SrcPort == 853 {
			add("dot_853")
		}
	}
	if s.Proto == "udp" && (s.DstPort == 443 || s.SrcPort == 443) {
		add("quic_443")
	}
	if acc.icmpAdmin {
		add("icmp_admin_prohibited")
	}
	if acc.icmpUnreach {
		add("icmp_unreachable")
	}
	if acc.dnsRespErr {
		add("dns_error")
	}
	if acc.dnsQuerySeen && !acc.dnsRespSeen {
		add("dns_no_reply")
	}
	if acc.rogueDNS53 {
		add("rogue_dns_53")
	}
	if acc.fakeIPDst {
		add("fake_ip_dst")
	}
}

func shouldIncludeFFENote(iface string) bool {
	low := strings.ToLower(strings.TrimSpace(iface))
	if low == "" || low == "br0" || low == "any" {
		return true
	}
	for _, pfx := range []string{"eth", "ppp", "wan", "nas", "wwan", "rmnet"} {
		if strings.HasPrefix(low, pfx) {
			return true
		}
	}
	return false
}

func buildCaptureReport(
	iface string,
	start time.Time,
	stats CaptureStats,
	flows map[flowKey]*flowAcc,
	timeline []PacketEvent,
) CaptureReport {
	list := make([]FlowSummary, 0, len(flows))
	for _, acc := range flows {
		finalizeFlowAnomalies(acc)
		list = append(list, acc.summary)
	}
	sort.Slice(list, func(i, j int) bool {
		ai, aj := len(list[i].Anomalies) > 0, len(list[j].Anomalies) > 0
		if ai != aj {
			return ai
		}
		if len(list[i].Anomalies) != len(list[j].Anomalies) {
			return len(list[i].Anomalies) > len(list[j].Anomalies)
		}
		if list[i].Packets != list[j].Packets {
			return list[i].Packets > list[j].Packets
		}
		if list[i].Bytes != list[j].Bytes {
			return list[i].Bytes > list[j].Bytes
		}
		return list[i].FirstMS < list[j].FirstMS
	})
	if len(list) > DefaultMaxFlows {
		list = list[:DefaultMaxFlows]
		stats.Truncated = true
	}

	stats.ElapsedMS = time.Since(start).Milliseconds()
	stats.TimelineCount = len(timeline)
	stats.FlowCount = len(list)

	rep := CaptureReport{
		Stats:   stats,
		Flows:   list,
		Packets: timeline,
	}
	if shouldIncludeFFENote(iface) {
		rep.Notes = []string{ffeOffloadNote}
	}
	return rep
}
