//go:build !linux

package clock

import (
	"errors"
	"time"
)

// SetSystemTime is unavailable on the development host.  --dev-mock never
// touches the clock; the real ARM64 build uses set_linux.go.
func SetSystemTime(t time.Time) error {
	return errors.New("clock: setting the system clock is only supported on Linux")
}
