//go:build !linux

package platform

// HealShadowedDev is a Linux-only operation; non-Linux hosts skip it cleanly.
func HealShadowedDev(_ string) (DevHealResult, error) {
	return DevHealResult{Skipped: true, Reason: "unsupported_os"}, nil
}
