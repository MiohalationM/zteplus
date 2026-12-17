//go:build linux || android

package localui

import "os"

func detectPlatformDefaultGateway() (string, string) {
	data, err := os.ReadFile("/proc/net/route")
	if err != nil {
		return "", ""
	}
	gw := parseLinuxProcNetRoute(string(data))
	if gw == "" {
		return "", ""
	}
	return gw, "default_route"
}
