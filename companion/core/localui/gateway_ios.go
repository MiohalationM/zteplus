//go:build ios

package localui

// detectPlatformDefaultGateway returns empty on iOS because app sandboxes
// cannot execute /sbin/route or /usr/sbin/netstat. The UI falls back cleanly
// to the saved router host and default 192.168.5.1.
func detectPlatformDefaultGateway() (string, string) {
	return "", ""
}
