//go:build darwin && !ios

package localui

import (
	"context"
	"os/exec"
	"time"
)

func detectPlatformDefaultGateway() (string, string) {
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	if out, err := exec.CommandContext(ctx, "/sbin/route", "-n", "get", "default").Output(); err == nil {
		if gw := parseDarwinRouteOutput(string(out)); gw != "" {
			return gw, "default_route"
		}
	}
	ctx2, cancel2 := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel2()
	if out, err := exec.CommandContext(ctx2, "/usr/sbin/netstat", "-rn", "-f", "inet").Output(); err == nil {
		if gw := parseDarwinNetstatOutput(string(out)); gw != "" {
			return gw, "default_route"
		}
	}
	return "", ""
}
