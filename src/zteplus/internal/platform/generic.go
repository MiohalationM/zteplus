package platform

import (
	"context"
	"sort"
	"strings"

	"zteplus/internal/hwprofile"
)

// GenericAdapter implements Adapter as a universal Linux / OpenWrt fallback
// when vendor-specific procfs markers are absent.
type GenericAdapter struct{}

func init() {
	Register(PriorityGeneric, func() Adapter { return GenericAdapter{} })
}

func (GenericAdapter) Name() string              { return "generic" }
func (GenericAdapter) DisplayName() string       { return "Generic Linux / OpenWrt" }
func (GenericAdapter) SupportsStockTuning() bool { return false }
func (GenericAdapter) DefaultDataDir() string    { return "/data/zteplus" }
func (GenericAdapter) DefaultLANBridge() string  { return "br-lan" }

func (GenericAdapter) Detect(_ context.Context, fs hwprofile.FSReader) bool {
	if fs == nil {
		fs = hwprofile.OSReader{}
	}
	for _, marker := range []string{"/etc/openwrt_release", "/etc/os-release", "/proc/version"} {
		if _, err := fs.Stat(marker); err == nil {
			return true
		}
	}
	return false
}

func (GenericAdapter) ProbeHardware(ctx context.Context, fs hwprofile.FSReader, cmd hwprofile.CmdRunner) hwprofile.Profile {
	if fs == nil {
		fs = hwprofile.OSReader{}
	}
	p := hwprofile.Probe(ctx, fs, cmd)
	if !p.USB.Present {
		if connected := countGenericUSBDevices(fs); connected > 0 {
			p.USB.Present = true
			p.USB.ConnectedDevices = connected
			if !p.HasCapability(hwprofile.CapUSB) {
				p.Capabilities = append(p.Capabilities, hwprofile.CapUSB)
				sort.Strings(p.Capabilities)
			}
		}
	}
	return p
}

// countGenericUSBDevices counts non-root-hub USB devices in /sys/bus/usb/devices
// on hosts that do not expose /proc/capability/portinfo.
func countGenericUSBDevices(fs hwprofile.FSReader) int {
	entries, err := fs.ReadDir("/sys/bus/usb/devices")
	if err != nil {
		return 0
	}
	count := 0
	for _, e := range entries {
		name := e.Name()
		if strings.HasPrefix(name, "usb") || strings.Contains(name, ":") {
			continue
		}
		if strings.Contains(name, "-") {
			count++
		}
	}
	return count
}
