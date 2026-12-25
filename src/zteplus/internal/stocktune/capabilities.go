package stocktune

import (
	"context"
	"maps"
	"os"
	"slices"
	"strings"

	"zteplus/internal/hwprofile"
)

// FS abstracts read/write procfs/sysfs access for 100% offline unit tests.
type FS interface {
	ReadFile(path string) ([]byte, error)
	WriteFile(path string, data []byte, perm os.FileMode) error
	Stat(path string) (os.FileInfo, error)
	ReadDir(path string) ([]os.DirEntry, error)
}

// CmdRunner executes whitelisted router commands (never arbitrary shell!).
type CmdRunner interface {
	Run(ctx context.Context, name string, args ...string) (stdout, stderr []byte, err error)
}

// OSFS implements FS against the live host OS filesystem.
type OSFS struct{}

func (OSFS) ReadFile(path string) ([]byte, error) { return os.ReadFile(path) }
func (OSFS) WriteFile(path string, data []byte, perm os.FileMode) error {
	return os.WriteFile(path, data, perm)
}
func (OSFS) Stat(path string) (os.FileInfo, error)      { return os.Stat(path) }
func (OSFS) ReadDir(path string) ([]os.DirEntry, error) { return os.ReadDir(path) }

// AllowedCSPTables is the strict whitelist of CSP tables accessible to
// stock_csp_inspect (read-only, projected WAN fields or legacy redaction). Sensitive credential
// tables (WLANPSK, WLANWEP, WLANWPS, UserInfo, DevAuthInfo, TelnetCfg) are
// permanently excluded.
var AllowedCSPTables = append([]string{
	"DevInfo",
	"WANC",
	"WanAddrStatus",
	"DHCP4sPool",
	"DHCP4sStaticAddr",
	"DHCPSHostInfo",
	"NatPtMapping",
	"FWPM",
	"UPnPCfg",
	"UPnPPortMap",
	"WLANBase",
	"WLANAD",
	"LEDCfg",
	"LedTimerCfg",
	"QOSBasic",
	"dynQoS",
	"PluginInfo",
	"QDCfg",
	"CloudServer",
	"TimeUpgrade",
	"Upgrade",
	"SambaCfg",
}, slices.Sorted(maps.Keys(wanCSPFields))...)

var allowedCSPTableSet = func() map[string]bool {
	m := make(map[string]bool, len(AllowedCSPTables))
	for _, t := range AllowedCSPTables {
		m[t] = true
	}
	return m
}()

// IsAllowedCSPTable reports whether table is on the read-only inspect whitelist.
func IsAllowedCSPTable(table string) bool {
	return allowedCSPTableSet[strings.TrimSpace(table)]
}

// ProbeCapabilities inspects the host router's read-only capabilities once at
// startup so multi-model differences degrade cleanly without hardcoding.
func ProbeCapabilities(ctx context.Context, fs FS, cmd CmdRunner) Capabilities {
	if fs == nil {
		fs = OSFS{}
	}
	caps := Capabilities{
		WiFiApplyMode: "unsupported",
		ReadinessMode: "none",
		CSPTables:     map[string]bool{},
	}
	fileExists := func(paths ...string) bool {
		for _, p := range paths {
			if _, err := fs.Stat(p); err == nil {
				return true
			}
		}
		return false
	}

	caps.HasSendcmd = fileExists("/bin/sendcmd", "/sbin/sendcmd", "/usr/bin/sendcmd")
	caps.IWPath = hwprofile.ResolveIW(fs)
	caps.HasIW = caps.IWPath != ""
	caps.HasApstats = fileExists("/sbin/apstats", "/usr/sbin/apstats")
	caps.HasWlanconfig = fileExists("/sbin/wlanconfig", "/usr/sbin/wlanconfig")
	caps.HasTempSensor = fileExists("/proc/tempsensor")
	caps.HasThermalTool = fileExists("/sbin/thermaltool", "/usr/sbin/thermaltool")
	caps.HasFFEInfo = fileExists("/proc/zte/sys/ffe/ffeinfo")
	caps.HasConntrackSysctl = fileExists("/proc/sys/net/netfilter/nf_conntrack_max")
	caps.HasRPSSysfs = fileExists("/sys/class/net/br0/queues/rx-0/rps_cpus")

	if caps.HasIW {
		caps.ReadinessMode = "iw_operstate"
	} else if fileExists("/sys/class/net/wlan0/carrier", "/sys/class/net/wlan4/carrier") {
		caps.ReadinessMode = "carrier"
	}

	if caps.HasSendcmd && cmd != nil {
		// Wired-only routers (e.g. ZXSLC SR1010) can still respond to
		// `wlan_mgr cardbase` for EasyMesh virtual cards while having no local
		// Wi-Fi tools or wlan* interfaces; keep WiFiApplyMode "unsupported"
		// unless a local radio stack is present.
		hasLocalWiFi := caps.HasIW || caps.HasApstats || caps.HasWlanconfig || caps.ReadinessMode != "none"
		if hasLocalWiFi {
			if out, _, err := cmd.Run(ctx, "sendcmd", "1", "wlan_mgr", "cardbase"); err == nil && strings.Contains(string(out), "CardBaseInfo") {
				caps.HasWlanMgr = true
				caps.WiFiApplyMode = "wlan_mgr_hot"
			} else {
				caps.WiFiApplyMode = "db_only"
			}
		}
		// Probe core tables lazily via single `sendcmd 1 DB all` to avoid 20 subprocesses.
		// Handle diverse formats (single-column, multi-column, trailing row counts, or XML <Tbl name="...">).
		// Leave caps.CSPTables empty if zero whitelisted tables matched so InspectCSP falls back to live `DB p`.
		if out, _, err := cmd.Run(ctx, "sendcmd", "1", "DB", "all"); err == nil && len(out) > 0 {
			present := map[string]bool{}
			for line := range strings.SplitSeq(string(out), "\n") {
				if name, ok := extractAttr(line, "name"); ok && allowedCSPTableSet[name] {
					present[name] = true
				}
				for _, tok := range strings.Fields(line) {
					clean := strings.Trim(tok, `"'<>[](),;:/`)
					if allowedCSPTableSet[clean] {
						present[clean] = true
					}
				}
			}
			if len(present) > 0 {
				for _, tbl := range AllowedCSPTables {
					caps.CSPTables[tbl] = present[tbl]
				}
			}
		}
	}
	return caps
}
