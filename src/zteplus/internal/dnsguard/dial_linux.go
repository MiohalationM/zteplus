//go:build linux

package dnsguard

import (
	"net"
	"syscall"
	"time"
)

// NewMarkedDialer returns a net.Dialer that sets Linux SO_MARK on every
// non-loopback socket so outbound DNS queries follow the specified WAN policy
// routing table (e.g. fwmark 0x3 -> WAN2).
func NewMarkedDialer(mark uint32, timeout time.Duration) *net.Dialer {
	if timeout <= 0 {
		timeout = upstreamTimeout
	}
	d := &net.Dialer{Timeout: timeout, KeepAlive: 30 * time.Second}
	if mark == 0 {
		return d
	}
	d.Control = func(network, address string, c syscall.RawConn) error {
		if isLoopbackAddress(address) {
			return nil
		}
		var sockErr error
		if err := c.Control(func(fd uintptr) {
			sockErr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_MARK, int(mark))
		}); err != nil {
			return err
		}
		return sockErr
	}
	return d
}

func isLoopbackAddress(address string) bool {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		host = address
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
