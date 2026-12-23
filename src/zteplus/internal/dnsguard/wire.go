// Package dnsguard is the dedicated real-IP adblock resolver for role 2
// (adblock_only) devices on :1054.  It is a deliberately small RFC1035
// forwarder: blocked names are answered locally, everything else is forwarded
// to a compliant upstream and the real A/AAAA answer is returned verbatim.
// It never synthesises a 198.18.0.0/16 Fake-IP address.
package dnsguard

import (
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
)

const (
	typeA    = 1
	typeAAAA = 28
	typeOPT  = 41
	classIN  = 1

	// DNS header flag bits (RFC 1035 / RFC 4035 / RFC 6840).
	flagQR     = 0x8000
	flagOpcode = 0x7800
	flagTC     = 0x0200
	flagRD     = 0x0100
	flagRA     = 0x0080
	flagAD     = 0x0020
	flagCD     = 0x0010

	// EDNS0 OPT TTL flag bit (RFC 3225 / RFC 6891).
	ednsFlagDO = 0x8000

	minUDPPayloadSize = 512
	maxUDPPayloadSize = 4096

	// hostTTL is the fixed TTL for LAN custom-domain answers.
	hostTTL = 60

	rcodeNoError  = 0
	rcodeFormErr  = 1
	rcodeServFail = 2
	rcodeNXDomain = 3
	rcodeRefused  = 5
)

// Query is a parsed DNS question.
type Query struct {
	ID       uint16
	Flags    uint16
	Opcode   uint8
	RD       bool
	AD       bool
	CD       bool
	DO       bool
	EDNS0    bool
	UDPSize  int // client advertised EDNS0 UDP payload size clamped to [512, 4096], default 512
	Name     string
	QType    uint16
	QClass   uint16
	Question []byte // original question bytes, pointers preserved
}

func clampUDPSize(sz int) int {
	if sz < minUDPPayloadSize {
		return minUDPPayloadSize
	}
	if sz > maxUDPPayloadSize {
		return maxUDPPayloadSize
	}
	return sz
}

func (q Query) maxUDPSize() int {
	return clampUDPSize(q.UDPSize)
}

// ParseQuery parses a single-question RFC1035 query.
func ParseQuery(msg []byte) (Query, error) {
	q, err := parseQueryView(msg)
	q.Question = append([]byte(nil), q.Question...)
	return q, err
}

// parseQueryView borrows the packet until Process builds the reply.
func parseQueryView(msg []byte) (Query, error) {
	if len(msg) < 12 {
		return Query{}, errors.New("dns: short header")
	}
	if msg[2]&0x80 != 0 {
		return Query{}, errors.New("dns: not a query")
	}
	qd := binary.BigEndian.Uint16(msg[4:6])
	if qd != 1 {
		return Query{}, fmt.Errorf("dns: qdcount %d not supported", qd)
	}
	name, next, err := decodeName(msg, 12)
	if err != nil {
		return Query{}, err
	}
	if next+4 > len(msg) {
		return Query{}, errors.New("dns: truncated question")
	}
	flags := binary.BigEndian.Uint16(msg[2:4])
	q := Query{
		ID:       binary.BigEndian.Uint16(msg[0:2]),
		Flags:    flags,
		Opcode:   uint8((flags & flagOpcode) >> 11),
		RD:       flags&flagRD != 0,
		AD:       flags&flagAD != 0,
		CD:       flags&flagCD != 0,
		UDPSize:  minUDPPayloadSize,
		Name:     name,
		QType:    binary.BigEndian.Uint16(msg[next : next+2]),
		QClass:   binary.BigEndian.Uint16(msg[next+2 : next+4]),
		Question: msg[12 : next+4 : next+4],
	}
	if ar := int(binary.BigEndian.Uint16(msg[10:12])); ar > 0 {
		an := int(binary.BigEndian.Uint16(msg[6:8]))
		ns := int(binary.BigEndian.Uint16(msg[8:10]))
		off := next + 4
		ok := true
		for i := 0; i < an+ns; i++ {
			off, ok = skipRR(msg, off)
			if !ok {
				break
			}
		}
		for i := 0; ok && i < ar; i++ {
			rrName, rrOff, rerr := decodeName(msg, off)
			if rerr != nil || rrOff+10 > len(msg) {
				break
			}
			rrType := binary.BigEndian.Uint16(msg[rrOff : rrOff+2])
			rrClass := binary.BigEndian.Uint16(msg[rrOff+2 : rrOff+4])
			rrTTL := binary.BigEndian.Uint32(msg[rrOff+4 : rrOff+8])
			rdlen := int(binary.BigEndian.Uint16(msg[rrOff+8 : rrOff+10]))
			end := rrOff + 10 + rdlen
			if end > len(msg) {
				break
			}
			if rrType == typeOPT && rrName == "" {
				q.EDNS0 = true
				q.DO = (rrTTL & ednsFlagDO) != 0
				q.UDPSize = clampUDPSize(int(rrClass))
				break
			}
			off = end
		}
	}
	return q, nil
}

func skipRR(msg []byte, off int) (int, bool) {
	_, next, err := decodeName(msg, off)
	if err != nil || next+10 > len(msg) {
		return 0, false
	}
	rdlen := int(binary.BigEndian.Uint16(msg[next+8 : next+10]))
	end := next + 10 + rdlen
	if end > len(msg) {
		return 0, false
	}
	return end, true
}

// decodeName decodes a possibly compressed domain name.
func decodeName(msg []byte, off int) (string, int, error) {
	// A DNS name has at most 253 presentation bytes. Collect labels in one
	// stack buffer, including dots, and copy only the final name into the log.
	var buf [253]byte
	name := buf[:0]
	next := -1
	seen := 0
	for {
		if off >= len(msg) {
			return "", 0, errors.New("dns: name out of range")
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
			if ptr >= len(msg) || seen > 64 {
				return "", 0, errors.New("dns: bad compression pointer")
			}
			off = ptr
			seen++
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
	lower := strings.ToLower(string(name))
	if len(lower) > 253 {
		return "", 0, errors.New("dns: name too long")
	}
	return lower, next, nil
}

// BuildResponse constructs a question-only response (blocked/failure).
func BuildResponse(q Query, rcode int) []byte {
	out := make([]byte, 12, 12+len(q.Question))
	binary.BigEndian.PutUint16(out[0:2], q.ID)
	flags := uint16(0x8000) | (q.Flags & 0x7800) | 0x0080 | uint16(rcode&0xf)
	// Preserve RD.
	flags |= q.Flags & 0x0100
	binary.BigEndian.PutUint16(out[2:4], flags)
	binary.BigEndian.PutUint16(out[4:6], 1)
	out = append(out, q.Question...)
	return out
}

// BuildAnswer builds a single-record RFC 1035 response.  The owner name is
// reused from the question (classic pointer to offset 12) and the answer uses
// IN class with the supplied TTL.
func BuildAnswer(q Query, qtype uint16, rdata []byte, ttl uint32) []byte {
	out := make([]byte, 12, 12+len(q.Question)+16+len(rdata))
	binary.BigEndian.PutUint16(out[0:2], q.ID)
	flags := uint16(0x8000) | (q.Flags & 0x7800) | 0x0080 | rcodeNoError
	flags |= q.Flags & 0x0100 // preserve RD
	binary.BigEndian.PutUint16(out[2:4], flags)
	binary.BigEndian.PutUint16(out[4:6], 1) // QDCOUNT
	binary.BigEndian.PutUint16(out[6:8], 1) // ANCOUNT
	out = append(out, q.Question...)
	out = append(out, 0xc0, 0x0c) // pointer to the question name
	var fixed [10]byte
	binary.BigEndian.PutUint16(fixed[0:2], qtype)
	binary.BigEndian.PutUint16(fixed[2:4], classIN)
	binary.BigEndian.PutUint32(fixed[4:8], ttl)
	binary.BigEndian.PutUint16(fixed[8:10], uint16(len(rdata)))
	out = append(out, fixed[:]...)
	out = append(out, rdata...)
	return out
}

// truncateUDPResponse builds an RFC-compliant truncated (TC=1) header+question
// response preserving the response flags/RCODE while zeroing Answer, Authority,
// and Additional counts so a UDP client cleanly retries over TCP.
func truncateUDPResponse(q Query, resp []byte) []byte {
	out := make([]byte, 12, 12+len(q.Question))
	binary.BigEndian.PutUint16(out[0:2], q.ID)
	var flags uint16
	if len(resp) >= 4 {
		flags = binary.BigEndian.Uint16(resp[2:4])
	} else {
		flags = flagQR | (q.Flags & flagOpcode) | flagRA | (q.Flags & flagRD)
	}
	flags |= flagQR | flagTC
	binary.BigEndian.PutUint16(out[2:4], flags)
	binary.BigEndian.PutUint16(out[4:6], 1) // QDCOUNT = 1; AN/NS/AR = 0
	out = append(out, q.Question...)
	return out
}

// ErrorResponse builds a response for an unparseable packet (header only when
// the question cannot be salvaged).
func ErrorResponse(msg []byte, rcode int) []byte {
	if len(msg) >= 12 {
		out := make([]byte, 12)
		copy(out, msg[:12])
		flags := binary.BigEndian.Uint16(out[2:4])
		binary.BigEndian.PutUint16(out[2:4], 0x8000|(flags&0x7900)|0x0080|uint16(rcode&0xf))
		binary.BigEndian.PutUint16(out[4:6], 0)
		binary.BigEndian.PutUint16(out[6:8], 0)
		binary.BigEndian.PutUint16(out[8:10], 0)
		binary.BigEndian.PutUint16(out[10:12], 0)
		return out
	}
	return nil
}

// ResponseRCode extracts RCODE from a response.
func ResponseRCode(msg []byte) int {
	if len(msg) < 12 {
		return -1
	}
	return int(binary.BigEndian.Uint16(msg[2:4]) & 0xf)
}

// ResponseTruncated reports the TC bit.
func ResponseTruncated(msg []byte) bool {
	return len(msg) >= 4 && msg[2]&0x02 != 0
}

// AnswerA extracts the first A record from a response (test/diagnostic helper).
func AnswerA(msg []byte) (string, bool) {
	if len(msg) < 12 {
		return "", false
	}
	an := int(binary.BigEndian.Uint16(msg[6:8]))
	off := 12
	// Skip question.
	for i := 0; i < int(binary.BigEndian.Uint16(msg[4:6])); i++ {
		_, next, err := decodeName(msg, off)
		if err != nil || next+4 > len(msg) {
			return "", false
		}
		off = next + 4
	}
	for i := 0; i < an; i++ {
		_, next, err := decodeName(msg, off)
		if err != nil || next+10 > len(msg) {
			return "", false
		}
		typ := binary.BigEndian.Uint16(msg[next : next+2])
		rdlen := int(binary.BigEndian.Uint16(msg[next+8 : next+10]))
		rdata := next + 10
		if rdata+rdlen > len(msg) {
			return "", false
		}
		if typ == typeA && rdlen == 4 {
			return fmt.Sprintf("%d.%d.%d.%d", msg[rdata], msg[rdata+1], msg[rdata+2], msg[rdata+3]), true
		}
		off = rdata + rdlen
	}
	return "", false
}
