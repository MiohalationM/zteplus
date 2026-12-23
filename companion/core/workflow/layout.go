package workflow

import "zteplus-companion/core/ztecfg"

// Device layout constants. Every path here is fixed by the stock firmware and
// by src/zteplus/scripts/init.sh — never invent a new location.
const (
	// PluginRoot is the only writable flash partition.
	PluginRoot = "/Plugin"
	// PkgDir is the ZTEPlus package directory.
	PkgDir = "/Plugin/zteplus"
	// BinDir holds the compressed daemon and its digest sidecar.
	BinDir = PkgDir + "/bin"
	// CoreDir is kept only for legacy cleanup of older installations.
	CoreDir = PkgDir + "/core"
	// PanelDir holds the static web panel.
	PanelDir = PkgDir + "/panel"
	// ConfigDir holds config.json.
	ConfigDir = PkgDir + "/config"
	// ConfigPath is the daemon configuration file.
	ConfigPath = ConfigDir + "/config.json"
	// StockTuningAttestationPath is the firmware-bound Level-3 unlock attestation.
	StockTuningAttestationPath = ConfigDir + "/stock-tuning-attestation.json"
	// StockTuningJournalPath is the on-flash Level-3 baseline & rollback journal.
	StockTuningJournalPath = ConfigDir + "/stock-tuning-journal.json"
	// RulesDir holds the rule sets.
	RulesDir = PkgDir + "/rules"
	// AppDir holds the PluginInfo wrappers and lifecycle scripts.
	AppDir = "/Plugin/apps/zteplus"
	// SSH32Dir is the real dropbear runtime tree.
	SSH32Dir = "/Plugin/ssh32"
	// SSH32AppDir holds the ssh32 PluginInfo wrappers.
	SSH32AppDir = "/Plugin/apps/ssh32"

	// BusyBox is the ROM BusyBox. Using it costs zero /Plugin flash.
	BusyBox = "/lxc/lxclower/bin/busybox"

	// FlashFloorBytes is the mandatory JFFS2 GC reserve (2.5 MiB).
	FlashFloorBytes = 2_621_440
	// MiB is one mebibyte.
	MiB = 1024 * 1024

	// ConsolePort is the ZTEPlus console port.
	ConsolePort = 9099
	// WebPort is the stock admin port.
	WebPort = 80
	// TelnetPort is the stock LAN Telnet port.
	TelnetPort = 23
	// SSHPort is the stock SSH port.
	SSHPort = 22

	// DaemonXZ is the compressed daemon path.
	DaemonXZ = BinDir + "/zteplus.xz"
	// DaemonSHA is its digest sidecar.
	DaemonSHA = DaemonXZ + ".sha256"
	// ZteplusXZ is the canonical daemon file name.
	ZteplusXZ = "zteplus.xz"

	// RecordName is the install record file written into a backup directory.
	RecordName = "install-record.json"
	// RemoteRecordPath is the install record persisted on the router so
	// RestoreStock can restore original switches and pre-existing SSH ownership.
	RemoteRecordPath = PkgDir + "/" + RecordName
	// SSHMetaPath stores companion SSH ownership and original upgrade switches
	// under /Plugin/ssh32 when SetupSSH runs standalone.
	SSHMetaPath = SSH32Dir + "/companion-meta.json"

	// ZTEPlus-Lite (Beta) layout for legacy routers without /Plugin (e.g. ZXHN E2631).
	LiteRoot        = "/status"
	LiteDir         = "/status/zteplus-lite"
	LiteSSHDir      = LiteDir + "/ssh"
	LiteBinDir      = LiteDir + "/bin"
	LiteHookDir     = "/owdptsplugin/bin/owdpts"
	LiteHookVersion = "99.0.0"
	LiteRunDir      = "/tmp/zteplus-lite"
	LiteBinaryXZ    = LiteBinDir + "/zteplus-lite.xz"
	LiteMetaPath    = LiteSSHDir + "/companion-meta.json"
	LiteRecordPath  = LiteDir + "/install-record.json"
	LiteConfigPath  = LiteDir + "/config.json"
	LiteAdsGZPath   = LiteDir + "/ads.txt.gz"
	LiteCAGZPath    = LiteDir + "/ca-certificates.crt.gz"
)

// ExpectedStartCMD is the PluginInfo StartCMD this installer owns.
//
// Red line 3: a row whose StartCMD does not match is never touched.
func ExpectedStartCMD(pluginID string) string {
	return "/bin/sh /apps/apps/" + pluginID + "/start.sh"
}

// ExpectedStopCMD is the matching StopCMD.
func ExpectedStopCMD(pluginID string) string {
	return "/bin/sh /apps/apps/" + pluginID + "/stop.sh"
}

// StockPluginIDs are the vendor rows the companion must never modify or delete.
var StockPluginIDs = []string{"uu", "wanchen"}

// UpgradeSwitches are the four silent-upgrade switches SetupSSH closes.
//
// Each entry is {table, row, field, closedValue}.
var UpgradeSwitches = [][4]string{
	{"CloudServer", "0", "AutoUpgrade", "0"},
	{"CloudServer", "0", "ScheduledUpgrade", "0"},
	{"TimeUpgrade", "0", "TimerSwitch", "0"},
	{"Upgrade", "0", "UpgradeUserCfgEn", "0"},
}

// OptionalUpgradeSwitches lists model-specific silent-upgrade switches that
// are recorded, locked to "0", and restored only when present in the router's
// DB / config.bin (e.g. CloudServer.RandomUpgrade on ZXSLC SR7011).
var OptionalUpgradeSwitches = [][4]string{
	{"CloudServer", "0", "RandomUpgrade", "0"},
}

// UpgradeSwitchFields is the set of field names those switches live in.
var UpgradeSwitchFields = map[string]bool{
	"AutoUpgrade":      true,
	"ScheduledUpgrade": true,
	"RandomUpgrade":    true,
	"TimerSwitch":      true,
	"UpgradeUserCfgEn": true,
}

func allUpgradeSwitches() [][4]string {
	out := make([][4]string, 0, len(UpgradeSwitches)+len(OptionalUpgradeSwitches))
	out = append(out, UpgradeSwitches...)
	out = append(out, OptionalUpgradeSwitches...)
	return out
}

// Profiles returns the registered device profiles.
func Profiles() []ztecfg.DeviceProfile {
	return ztecfg.DefaultProfiles()
}
