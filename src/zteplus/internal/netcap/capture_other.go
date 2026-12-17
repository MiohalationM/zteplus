//go:build !linux

package netcap

import "context"

// Supported reports whether live AF_PACKET capture is supported on this OS.
func Supported() bool { return false }

// Capture returns ErrUnsupportedPlatform on non-Linux operating systems.
func Capture(_ context.Context, _ CaptureOpts) (CaptureReport, error) {
	return CaptureReport{}, ErrUnsupportedPlatform
}
