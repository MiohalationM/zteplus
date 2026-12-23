//go:build !windows && !linux && !android && !darwin

package localui

func detectPlatformDefaultGateway() (string, string) {
	return "", ""
}
