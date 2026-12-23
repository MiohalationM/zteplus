//go:build linux

package netcap

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	// Keep AF_PACKET socket receive buffer strictly bounded on BE5100 (512 MiB
	// RAM, kernel rmem_max=229,376) and reuse a single 4 KiB read buffer.
	captureRcvBufBytes = 256 << 10
	captureReadBufSize = 4096

	arphrdEther    uint16 = 1
	arphrdPPP      uint16 = 512
	arphrdTunnel   uint16 = 768
	arphrdTunnel6  uint16 = 769
	arphrdLoopback uint16 = 772
	arphrdNone     uint16 = 65534

	packetHost      uint8 = 0
	packetBroadcast uint8 = 1
	packetMulticast uint8 = 2
	packetOtherHost uint8 = 3
	packetOutgoing  uint8 = 4
)

// captureMu enforces single-flight live AF_PACKET capture so concurrent calls
// never stack raw sockets on the dual-core Cortex-A53.
var captureMu sync.Mutex

// openPacketSource is a package-internal test seam for exercising Capture's
// single-flight lock without CAP_NET_RAW.
var openPacketSource = openLinuxPacketSource

// Supported reports whether live AF_PACKET capture is supported on this OS.
func Supported() bool { return true }

// Capture performs one single-flight bounded AF_PACKET live capture on Linux.
func Capture(ctx context.Context, opts CaptureOpts) (CaptureReport, error) {
	if !captureMu.TryLock() {
		return CaptureReport{}, ErrCaptureBusy
	}
	defer captureMu.Unlock()

	iface := strings.TrimSpace(opts.Iface)
	if iface == "" {
		iface = "br0"
	}
	opts.Iface = iface

	src, err := openPacketSource(iface)
	if err != nil {
		return CaptureReport{}, err
	}
	return CaptureWithSource(ctx, opts, src)
}

func htons(v uint16) uint16 {
	var b [2]byte
	binary.BigEndian.PutUint16(b[:], v)
	return binary.NativeEndian.Uint16(b[:])
}

func linkTypeForHatype(hatype uint16, halen uint8) LinkType {
	switch hatype {
	case arphrdEther, arphrdLoopback:
		return LinkEthernet
	case arphrdPPP, arphrdNone, arphrdTunnel, arphrdTunnel6:
		return LinkRawIP
	default:
		if halen == 6 {
			return LinkEthernet
		}
		return LinkRawIP
	}
}

func directionForPkttype(pkttype uint8) string {
	switch pkttype {
	case packetHost:
		return "in"
	case packetOutgoing:
		return "out"
	case packetBroadcast:
		return "bcast"
	case packetMulticast:
		return "mcast"
	case packetOtherHost:
		return "other"
	default:
		return ""
	}
}

type linuxPacketSource struct {
	fd      int
	iface   string
	buf     []byte
	ifNames map[int]string
	closed  bool
	closeMu sync.Mutex
}

func openLinuxPacketSource(iface string) (PacketSource, error) {
	proto := htons(syscall.ETH_P_ALL)
	fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_RAW, int(proto))
	if err != nil {
		return nil, fmt.Errorf("netcap: open AF_PACKET socket: %w", err)
	}
	// Best-effort bounded receive buffer and short read timeout so ctx
	// cancellation wakes Recvfrom promptly without busy-spinning.
	_ = syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_RCVBUF, captureRcvBufBytes)
	tv := syscall.Timeval{Usec: 200_000}
	_ = syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv)

	ifIndex := 0
	if iface != "" && iface != "any" {
		ifi, err := net.InterfaceByName(iface)
		if err != nil {
			_ = syscall.Close(fd)
			return nil, fmt.Errorf("netcap: interface %q: %w", iface, err)
		}
		ifIndex = ifi.Index
	}
	sa := &syscall.SockaddrLinklayer{
		Protocol: proto,
		Ifindex:  ifIndex,
	}
	if err := syscall.Bind(fd, sa); err != nil {
		_ = syscall.Close(fd)
		return nil, fmt.Errorf("netcap: bind AF_PACKET %q: %w", iface, err)
	}
	return &linuxPacketSource{
		fd:      fd,
		iface:   iface,
		buf:     make([]byte, captureReadBufSize),
		ifNames: make(map[int]string, 8),
	}, nil
}

func (s *linuxPacketSource) Next(ctx context.Context) (RawPacket, error) {
	for {
		if err := ctx.Err(); err != nil {
			return RawPacket{}, err
		}
		n, from, err := syscall.Recvfrom(s.fd, s.buf, 0)
		if err != nil {
			if errors.Is(err, syscall.EAGAIN) || errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EINTR) {
				continue
			}
			if ctx.Err() != nil {
				return RawPacket{}, ctx.Err()
			}
			if errors.Is(err, syscall.EBADF) {
				return RawPacket{}, io.EOF
			}
			return RawPacket{}, err
		}
		if n <= 0 {
			continue
		}
		link := LinkEthernet
		dir := ""
		ifName := s.iface
		if ll, ok := from.(*syscall.SockaddrLinklayer); ok && ll != nil {
			link = linkTypeForHatype(ll.Hatype, ll.Halen)
			dir = directionForPkttype(ll.Pkttype)
			if s.iface == "any" && ll.Ifindex > 0 {
				if cached, ok := s.ifNames[ll.Ifindex]; ok {
					ifName = cached
				} else if ifi, err := net.InterfaceByIndex(ll.Ifindex); err == nil {
					s.ifNames[ll.Ifindex] = ifi.Name
					ifName = ifi.Name
				}
			}
		}
		return RawPacket{
			Timestamp: time.Now(),
			Iface:     ifName,
			Direction: dir,
			Link:      link,
			Data:      s.buf[:n],
		}, nil
	}
}

func (s *linuxPacketSource) Close() error {
	s.closeMu.Lock()
	defer s.closeMu.Unlock()
	if s.closed {
		return nil
	}
	s.closed = true
	return syscall.Close(s.fd)
}
