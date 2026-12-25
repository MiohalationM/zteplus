//go:build !linux

package main

func isZTEStockLinux() bool {
	return false
}

// healShadowedDev is a Linux-only operation; non-Linux hosts skip it cleanly.
func healShadowedDev(_ string) (devHealResult, error) {
	return devHealResult{Skipped: true, Reason: "unsupported_os"}, nil
}
