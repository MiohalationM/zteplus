package dnsguard

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

func listenDualLocal(t *testing.T) (net.PacketConn, net.Listener) {
	t.Helper()
	var lastErr error
	for i := 0; i < 16; i++ {
		pc, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			lastErr = err
			continue
		}
		ln, err := net.Listen("tcp", pc.LocalAddr().String())
		if err == nil {
			return pc, ln
		}
		_ = pc.Close()
		lastErr = err
	}
	t.Fatalf("failed to bind matching UDP+TCP localhost port: %v", lastErr)
	return nil, nil
}

// startTruncatingUpstream answers every UDP query with the TC bit set and counts
// TCP connections, so a test can prove the TCP retry happened.
func startTruncatingUpstream(t *testing.T) (addr string, tcpConns *atomic.Int32) {
	t.Helper()
	pc, ln := listenDualLocal(t)
	tcpConns = &atomic.Int32{}
	t.Cleanup(func() {
		_ = pc.Close()
		_ = ln.Close()
	})
	go func() {
		buf := make([]byte, 1500)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			resp := answerFor(append([]byte(nil), buf[:n]...), net.ParseIP(realIP))
			resp[2] |= 0x02 // TC
			_, _ = pc.WriteTo(resp, addr)
		}
	}()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			tcpConns.Add(1)
			go func(c net.Conn) {
				defer c.Close()
				var lb [2]byte
				if _, err := io.ReadFull(c, lb[:]); err != nil {
					return
				}
				msg := make([]byte, binary.BigEndian.Uint16(lb[:]))
				if _, err := io.ReadFull(c, msg); err != nil {
					return
				}
				resp := answerFor(msg, net.ParseIP(realIP))
				binary.BigEndian.PutUint16(lb[:], uint16(len(resp)))
				_, _ = c.Write(lb[:])
				_, _ = c.Write(resp)
			}(conn)
		}
	}()
	return pc.LocalAddr().String(), tcpConns
}

// startFakeUpstream binds UDP and TCP on the same port.  udpReply decides what
// the UDP side answers (nil means "swallow the query"); the TCP side always
// answers with a valid A record and counts connections.
func startFakeUpstream(t *testing.T, udpReply func(query []byte) []byte) (addr string, tcpConns *atomic.Int32) {
	t.Helper()
	pc, ln := listenDualLocal(t)
	tcpConns = &atomic.Int32{}
	t.Cleanup(func() {
		_ = pc.Close()
		_ = ln.Close()
	})
	go func() {
		buf := make([]byte, 1500)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			query := append([]byte(nil), buf[:n]...)
			if udpReply == nil {
				continue // swallow the query
			}
			if resp := udpReply(query); resp != nil {
				_, _ = pc.WriteTo(resp, addr)
			}
		}
	}()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			tcpConns.Add(1)
			go func(c net.Conn) {
				defer c.Close()
				var lb [2]byte
				if _, err := io.ReadFull(c, lb[:]); err != nil {
					return
				}
				msg := make([]byte, binary.BigEndian.Uint16(lb[:]))
				if _, err := io.ReadFull(c, msg); err != nil {
					return
				}
				resp := answerFor(msg, net.ParseIP(realIP))
				binary.BigEndian.PutUint16(lb[:], uint16(len(resp)))
				_, _ = c.Write(lb[:])
				_, _ = c.Write(resp)
			}(conn)
		}
	}()
	return pc.LocalAddr().String(), tcpConns
}

func plainResolver(t *testing.T, addr string) *resolver {
	t.Helper()
	r, err := newResolver(ResolverConfig{
		Upstreams: []ResolverUpstream{{ID: "plain", Name: "plain", Address: addr, Role: "domestic"}},
	}, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	r.setup()
	t.Cleanup(r.Close)
	return r
}

// TestExchangePlainTruncatedUDPFallsBackToTCP proves a TC=1 UDP answer is
// retried over TCP.
func TestExchangePlainTruncatedUDPFallsBackToTCP(t *testing.T) {
	addr, tcpConns := startTruncatingUpstream(t)
	r := plainResolver(t, addr)
	resp, err := r.exchangePlain(context.Background(), r.upstreams[0], makeQuery("trunc.example", typeA, 0xb1), "udp")
	if err != nil {
		t.Fatalf("exchangePlain: %v", err)
	}
	if ResponseTruncated(resp) {
		t.Fatal("truncated answer was not retried over TCP")
	}
	if ip, ok := AnswerA(resp); !ok || ip != realIP {
		t.Fatalf("answer=%q ok=%v", ip, ok)
	}
	if got := tcpConns.Load(); got == 0 {
		t.Fatal("no TCP connection was opened for the truncated answer")
	}
}

// TestExchangePlainUDPTimeoutSkipsTCP proves a plain UDP timeout does NOT waste
// a TCP dial against a UDP-only stock resolver.
func TestExchangePlainUDPTimeoutSkipsTCP(t *testing.T) {
	addr, tcpConns := startFakeUpstream(t, nil) // UDP never answers
	r := plainResolver(t, addr)
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	_, err := r.exchangePlain(ctx, r.upstreams[0], makeQuery("udptimeout.example", typeA, 0xb2), "udp")
	if err == nil {
		t.Fatal("silent UDP upstream reported success")
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("error=%v want deadline exceeded", err)
	}
	if got := tcpConns.Load(); got != 0 {
		t.Fatalf("UDP query dialled TCP %d times", got)
	}
}

// TestExchangePlainTCPClientFallsBackOnUDPError proves a TCP client still gets
// the TCP attempt when the UDP probe fails for a reason other than the deadline.
func TestExchangePlainTCPClientFallsBackOnUDPError(t *testing.T) {
	// The UDP side answers with a malformed message, which dialUDP rejects.
	addr, tcpConns := startFakeUpstream(t, func(query []byte) []byte {
		return []byte{0x00, 0x01, 0x02}
	})
	r := plainResolver(t, addr)
	resp, err := r.exchangePlain(context.Background(), r.upstreams[0], makeQuery("tcpprobe.example", typeA, 0xb3), "tcp")
	if err != nil {
		t.Fatalf("exchangePlain: %v", err)
	}
	if ip, ok := AnswerA(resp); !ok || ip != realIP {
		t.Fatalf("answer=%q ok=%v", ip, ok)
	}
	if got := tcpConns.Load(); got == 0 {
		t.Fatal("TCP client did not fall back to TCP")
	}
}

// TestExchangePlainUDPAnswerIsReturnedDirectly proves the happy path never
// touches TCP.
func TestExchangePlainUDPAnswerIsReturnedDirectly(t *testing.T) {
	addr, tcpConns := startFakeUpstream(t, func(query []byte) []byte {
		return answerFor(query, net.ParseIP(realIP))
	})
	r := plainResolver(t, addr)
	resp, err := r.exchangePlain(context.Background(), r.upstreams[0], makeQuery("plainok.example", typeA, 0xb4), "udp")
	if err != nil {
		t.Fatalf("exchangePlain: %v", err)
	}
	if ip, ok := AnswerA(resp); !ok || ip != realIP {
		t.Fatalf("answer=%q ok=%v", ip, ok)
	}
	if got := tcpConns.Load(); got != 0 {
		t.Fatalf("healthy UDP query dialled TCP %d times", got)
	}
}

// TestExchangePlainTruncatedOverTCP covers a truncated answer for a TCP client:
// it must still be retried over TCP.
func TestExchangePlainTruncatedOverTCP(t *testing.T) {
	addr, tcpConns := startTruncatingUpstream(t)
	r := plainResolver(t, addr)
	resp, err := r.exchangePlain(context.Background(), r.upstreams[0], makeQuery("trunctcp.example", typeA, 0xb5), "tcp")
	if err != nil {
		t.Fatalf("exchangePlain: %v", err)
	}
	if ip, ok := AnswerA(resp); !ok || ip != realIP {
		t.Fatalf("answer=%q ok=%v", ip, ok)
	}
	if got := tcpConns.Load(); got == 0 {
		t.Fatal("TCP retry never reached the upstream")
	}
}
