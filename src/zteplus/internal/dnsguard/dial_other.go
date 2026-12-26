//go:build !linux

package dnsguard

import (
	"net"
	"time"
)

// NewMarkedDialer returns a plain net.Dialer on non-Linux hosts where SO_MARK
// is unavailable (tests and macOS/Windows development builds).
func NewMarkedDialer(_ uint32, timeout time.Duration) *net.Dialer {
	if timeout <= 0 {
		timeout = upstreamTimeout
	}
	return &net.Dialer{Timeout: timeout, KeepAlive: 30 * time.Second}
}
