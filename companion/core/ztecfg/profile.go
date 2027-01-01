package ztecfg

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
)

// FirmwareMin is the oldest supported stock firmware for the reference device.
const FirmwareMin = "V1.0.0.4B8.8000"

// DeviceProfile is the extensibility point called out in the architecture doc
// (§3 red line 7). Adding support for another ZTE 4B8+ model means appending a
// profile here — the workflows and the UI never change.
type DeviceProfile struct {
	// ID is a stable, machine-readable identifier.
	ID string
	// DisplayName is shown in the UI.
	DisplayName string
	// Model is the stock model string, if known.
	Model string
	// BoardType is the value of /proc/capability/boardtype, if known.
	BoardType string
	// Aliases lists additional exact board/product identifiers (for example
	// "SR7110" when /proc/capability/boardtype reports "E3710P").
	Aliases []string
	// SharedDevInfoModels lists shared firmware-base model codes (for example
	// "SR7110" on 4B8 siblings SR7310 and SR7100 whose FwDescription is
	// "ZXSLC SR7110") that may appear inside a real device's config.bin DevInfo
	// table even though the hardware itself is this profile.
	SharedDevInfoModels []string
	// SharedBoardTypes lists /proc/capability/boardtype codes shared with
	// another registered profile (for example ZXSLC SR6105 shares baseboard
	// "E1630" with ZXHN E2631). It never claims board-only ownership in
	// ProfileByBoardOrModel("", bt) so the primary baseboard owner keeps its
	// default match, while live conflict guards and shell probes accept it for
	// this sibling and prefer explicit DevInfo model strings when present.
	SharedBoardTypes []string
	// Keys lists the candidate container keys in discovery order.
	Keys []KeyPair
	// DeclaredKeysOnly disables board-prefix inference for a model whose
	// verified container format is shared with a differently named board.
	DeclaredKeysOnly bool
	// ChunkSize is the preferred plaintext chunk size for fresh encodes.
	ChunkSize uint32
	// FirmwareMin is the oldest supported firmware version.
	FirmwareMin string
	// TelnetTable / TelnetPortControlTable name the XML tables patched by
	// EnableLANTelnet. They default to the 4B8 names.
	TelnetTable             string
	TelnetPortControlTable  string
	TelnetPortControlServer string
	// NoPluginPlatform marks legacy stock-firmware models (such as 32-bit ARM
	// soft-float ZX279128R/S routers like ZXHN E2631) that lack a dedicated
	// writable /Plugin partition and PluginInfo autostart table. Such models
	// never enter the ARM64 /Plugin + PluginInfo workflows; models that also
	// set LitePlatform use the isolated /status/zteplus-lite Beta lifecycle.
	NoPluginPlatform bool
	// LitePlatform marks models without /Plugin that support the isolated
	// ZTEPlus-Lite (Beta) stack: persistent static Dropbear SSH (ARMv5 or
	// ARM64 when StaticDropbearARM64 is set) and a lightweight :9099
	// DNS/Adblock/Hosts/WOL daemon stored under /status/zteplus-lite with
	// an /owdptsplugin/bin/owdpts autostart hook.
	LitePlatform bool
	// AutostartMode selects the router-side persistence hook ("plugininfo" by
	// default when empty, "qduu" for QDCfg.QdUUplugindEnable + /Plugin/uuplugin,
	// "owdpts" for LitePlatform /owdptsplugin/bin/owdpts).
	AutostartMode string
	// StaticDropbearARM64 selects the embedded static aarch64-linux-musl
	// Dropbear runtime (dropbear-arm64.xz) instead of the dynamically linked
	// ARMv7 ld-linux.so.3 Dropbear binary. AutostartMode independently selects
	// PluginInfo or QDUU registration.
	StaticDropbearARM64 bool
	// DirectFlashELF stores decompressed raw ELFs directly on /Plugin JFFS2
	// instead of keeping compressed .xz packages and unpacking into tmpfs RAM
	// (avoids pinning ~25 MiB of tmpfs on 256 MiB RAM models such as SR7011).
	DirectFlashELF bool
	// BusyBoxPath overrides the ROM BusyBox path (defaults to
	// /lxc/lxclower/bin/busybox when empty; "/bin/busybox" on SR7011).
	BusyBoxPath string
	// TelnetPortEnable marks Venus firmware (such as ZXHN E2633) whose
	// PortControl[TELNET] row uses PortEnable + PortLANEnable
	// instead of ServIPMode to gate LAN Telnet access.
	TelnetPortEnable bool
}

// EffectiveAutostartMode returns the normalized autostart mode ("owdpts" for
// LitePlatform when unset, "plugininfo" otherwise, or lower-cased AutostartMode
// such as "qduu" or "plugindaemon").
func (p DeviceProfile) EffectiveAutostartMode() string {
	if m := strings.ToLower(strings.TrimSpace(p.AutostartMode)); m != "" {
		return m
	}
	if p.LitePlatform {
		return "owdpts"
	}
	return "plugininfo"
}

// UsesPluginDaemonAutostart reports whether this LitePlatform model persists
// startup under /tmpapp/permanent/zteplus-lite via /tmpapp/net/pluginDaemon
// instead of /status/zteplus-lite via /owdptsplugin/bin/owdpts.
func (p DeviceProfile) UsesPluginDaemonAutostart() bool {
	return p.LitePlatform && p.EffectiveAutostartMode() == "plugindaemon"
}

// UsesQDUUAutostart reports whether this model persists startup through
// QDCfg.QdUUplugindEnable and /Plugin/uuplugin + /Plugin/uu.conf instead of
// the PluginInfo table.
func (p DeviceProfile) UsesQDUUAutostart() bool {
	return p.EffectiveAutostartMode() == "qduu"
}

// EffectiveBusyBox returns the ROM BusyBox binary path for this profile.
func (p DeviceProfile) EffectiveBusyBox() string {
	if b := strings.TrimSpace(p.BusyBoxPath); b != "" {
		return b
	}
	return "/lxc/lxclower/bin/busybox"
}

// SupportsPluginPlatform reports whether this model exposes a dedicated
// /Plugin partition and PluginInfo autostart table for persistent Dropbear SSH
// and full ZTEPlus deployment.
func (p DeviceProfile) SupportsPluginPlatform() bool {
	return !p.NoPluginPlatform
}

// SupportsLitePlatform reports whether this model supports the isolated
// ZTEPlus-Lite (Beta) persistent SSH and lightweight daemon lifecycle.
func (p DeviceProfile) SupportsLitePlatform() bool {
	return p.LitePlatform
}

// LiteArtifactKind returns the release manifest artifact kind for LitePlatform
// profiles ("zteplus-lite-arm64" on 64-bit ARM64 Lite models such as SR6110,
// "zteplus-lite" on 32-bit ARMv5 Lite models such as E2631, and "" otherwise).
func (p DeviceProfile) LiteArtifactKind() string {
	if !p.LitePlatform {
		return ""
	}
	if p.StaticDropbearARM64 {
		return "zteplus-lite-arm64"
	}
	return "zteplus-lite"
}

// LiteArtifactName returns the release artifact filename for LitePlatform
// profiles ("zteplus-lite-arm64.xz" on 64-bit ARM64 Lite models such as SR6110,
// "zteplus-lite-arm5.xz" on 32-bit ARMv5 Lite models such as E2631, and "" otherwise).
func (p DeviceProfile) LiteArtifactName() string {
	if !p.LitePlatform {
		return ""
	}
	if p.StaticDropbearARM64 {
		return "zteplus-lite-arm64.xz"
	}
	return "zteplus-lite-arm5.xz"
}

// ProfileCapabilities describes the concrete runtime feature contract derived
// from a DeviceProfile so all front ends and workflows share one truth source.
type ProfileCapabilities struct {
	Tier                  string `json:"tier"`
	CanSSH                bool   `json:"can_ssh"`
	CanManageSSHKeys      bool   `json:"can_manage_ssh_keys"`
	SSHAuthorizedKeysPath string `json:"ssh_authorized_keys_path,omitempty"`
	CanInstall            bool   `json:"can_install"`
	InstallProduct        string `json:"install_product,omitempty"`
	LiteArtifactName      string `json:"lite_artifact_name,omitempty"`
	CanResetPanelPassword bool   `json:"can_reset_panel_password"`
	CanStockTuning        bool   `json:"can_stock_tuning"`
	CanLockUpgrade        bool   `json:"can_lock_upgrade"`
	CanRestoreStandard    bool   `json:"can_restore_standard"`
}

// Capabilities returns the derived feature contract for this profile.
func (p DeviceProfile) Capabilities() ProfileCapabilities {
	if p.LitePlatform {
		authPath := "/status/zteplus-lite/ssh/authorized_keys"
		if p.UsesPluginDaemonAutostart() {
			authPath = "/tmpapp/permanent/zteplus-lite/ssh/authorized_keys"
		}
		return ProfileCapabilities{
			Tier:                  "lite_beta",
			CanSSH:                true,
			CanManageSSHKeys:      true,
			SSHAuthorizedKeysPath: authPath,
			CanInstall:            true,
			InstallProduct:        p.LiteArtifactKind(),
			LiteArtifactName:      p.LiteArtifactName(),
			CanResetPanelPassword: false,
			CanStockTuning:        false,
			CanLockUpgrade:        true,
			CanRestoreStandard:    true,
		}
	}
	if p.NoPluginPlatform {
		return ProfileCapabilities{
			Tier: "tier1_config",
		}
	}
	return ProfileCapabilities{
		Tier:                  "full",
		CanSSH:                true,
		CanManageSSHKeys:      true,
		SSHAuthorizedKeysPath: "/Plugin/ssh32/dbd/authorized_keys",
		CanInstall:            true,
		InstallProduct:        "zteplus",
		CanResetPanelPassword: true,
		CanStockTuning:        true,
		CanLockUpgrade:        true,
		CanRestoreStandard:    true,
	}
}

// Validate checks internal consistency of a DeviceProfile.
func (p DeviceProfile) Validate() error {
	if strings.TrimSpace(p.ID) == "" {
		return fmt.Errorf("ztecfg: profile id must not be empty")
	}
	if len(p.Keys) == 0 {
		return fmt.Errorf("ztecfg: profile %q must declare at least one key", p.ID)
	}
	if !p.NoPluginPlatform && p.LitePlatform {
		return fmt.Errorf("ztecfg: profile %q cannot enable LitePlatform when NoPluginPlatform is false", p.ID)
	}
	return nil
}

// SupportTier returns a stable machine-readable capability tier string:
// "full" for ARM64 /Plugin + PluginInfo models, "lite_beta" for isolated
// /status/zteplus-lite Beta models, and "tier1_config" for config/Telnet-only
// models.
func (p DeviceProfile) SupportTier() string {
	return p.Capabilities().Tier
}

// TelnetTableName returns the effective TelnetCfg table name.
func (p DeviceProfile) TelnetTableName() string {
	if p.TelnetTable != "" {
		return p.TelnetTable
	}
	return "TelnetCfg"
}

// PortControlTableName returns the effective PortControl table name.
func (p DeviceProfile) PortControlTableName() string {
	if p.TelnetPortControlTable != "" {
		return p.TelnetPortControlTable
	}
	return "PortControl"
}

// TelnetServerName returns the ServName value that identifies the Telnet row.
func (p DeviceProfile) TelnetServerName() string {
	if p.TelnetPortControlServer != "" {
		return p.TelnetPortControlServer
	}
	return "TELNET"
}

// DefaultChunkSize returns the chunk size used for fresh encodes.
func (p DeviceProfile) DefaultChunkSize() uint32 {
	if p.ChunkSize != 0 {
		return p.ChunkSize
	}
	return 64 * 1024
}

var defaultProfiles = []DeviceProfile{
	{
		ID:                  "be5100",
		DisplayName:         "中兴巡天 BE5100（ZXSLC SR7100）",
		Model:               "BE5100 / ZXSLC SR7100",
		BoardType:           "SR7100",
		SharedDevInfoModels: []string{"SR7110"},
		Keys: []KeyPair{
			{Key: "SR7110Key80718010", IV: "SR7110Iv80718010"},
			{Key: "SR7110Key80748010", IV: "SR7110Iv80748010"},
			{Key: "SR7100Key80718010", IV: "SR7100Iv80718010"},
			{Key: "SR7100Key80748010", IV: "SR7100Iv80748010"},
			{Key: "SR7115Key80718010", IV: "SR7115Iv80718010"},
			{Key: "SR7410Key80748010", IV: "SR7410Iv80748010"},
			{Key: "SR7420Key80748010", IV: "SR7420Iv80748010"},
		},
		ChunkSize:   64 * 1024,
		FirmwareMin: FirmwareMin,
	},
	{
		ID:          "sr7410",
		DisplayName: "中兴问天 BE7200 Pro+（ZXSLC SR7410）",
		Model:       "BE7200 Pro+ / ZXSLC SR7410",
		BoardType:   "SR7410",
		Keys: []KeyPair{
			{Key: "SR7410Key80748010", IV: "SR7410Iv80748010"},
		},
		ChunkSize:   64 * 1024,
		FirmwareMin: "V1.0.0.7B4.8000",
	},
	{
		ID:                  "sr7310",
		DisplayName:         "中兴问天 BE6800 Pro+（ZXSLC SR7310）",
		Model:               "BE6800 Pro+ / ZXSLC SR7310",
		BoardType:           "SR7310",
		SharedDevInfoModels: []string{"SR7110"},
		Keys: []KeyPair{
			{Key: "SR7110Key80718010", IV: "SR7110Iv80718010"},
		},
		ChunkSize:   64 * 1024,
		FirmwareMin: "V1.0.0.4B8.8000",
	},
	{
		ID:          "sr7110",
		DisplayName: "中兴巡天 BE5100 Pro+（ZXSLC SR7110）",
		Model:       "BE5100 Pro+ / ZXSLC SR7110",
		BoardType:   "E3710P",
		Aliases:     []string{"SR7110", "E3710P"},
		Keys: []KeyPair{
			{Key: "SR7110Key80718010", IV: "SR7110Iv80718010"},
		},
		ChunkSize:   64 * 1024,
		FirmwareMin: "V1.0.0.4B8.8000",
	},
	{
		ID:               "sr7115",
		DisplayName:      "中兴晴天 BE5100 Pro+（ZXSLC SR7115）",
		Model:            "晴天 BE5100 Pro+ / ZXSLC SR7115",
		BoardType:        "SR7115",
		Aliases:          []string{"晴天BE5100Pro+", "晴天 BE5100 Pro+"},
		SharedBoardTypes: []string{"E3710P"},
		DeclaredKeysOnly: true,
		Keys: []KeyPair{
			{Key: "SR7110Key80718010", IV: "SR7110Iv80718010"},
		},
		ChunkSize:   64 * 1024,
		FirmwareMin: "V1.0.0.4B8.8000",
	},
	{
		ID:          "e2631",
		DisplayName: "中兴巡天 AX3000（ZXHN E2631）",
		Model:       "AX3000 / ZXHN E2631",
		BoardType:   "E1630",
		Aliases:     []string{"E2631"},
		Keys: []KeyPair{
			{Key: "E2631Key13515211", IV: "E2631Iv13515211"},
		},
		ChunkSize:        64 * 1024,
		FirmwareMin:      "V1.0.0.7B6.8000",
		NoPluginPlatform: true,
		LitePlatform:     true,
		AutostartMode:    "owdpts",
	},
	{
		ID:          "sr7011",
		DisplayName: "中兴巡天 BE3600 Pro（ZXSLC SR7011）",
		Model:       "BE3600 Pro / ZXSLC SR7011",
		BoardType:   "SR7011",
		Aliases:     []string{"SR7010", "BE3600Pro", "BE3600"},
		Keys: []KeyPair{
			{Key: "SR7010Key80718010", IV: "SR7010Iv80718010"},
		},
		ChunkSize:           64 * 1024,
		FirmwareMin:         "V1.0.0.2B4.8000",
		AutostartMode:       "qduu",
		StaticDropbearARM64: true,
		DirectFlashELF:      true,
		BusyBoxPath:         "/bin/busybox",
	},
	{
		ID:          "sr7420",
		DisplayName: "中兴问天 BE7200 Max（ZXSLC SR7420）",
		Model:       "BE7200 Max / ZXSLC SR7420",
		BoardType:   "SR7420",
		Aliases:     []string{"BE7200Max"},
		// 2B4 exports use the Pro+ format. Keep sr7410 first for key-only
		// lookups and let Web identity or DevInfo distinguish the Max.
		Keys: []KeyPair{
			{Key: "SR7410Key80748010", IV: "SR7410Iv80748010"},
		},
		DeclaredKeysOnly: true,
		ChunkSize:        64 * 1024,
		FirmwareMin:      "V1.0.0.2B4.8000",
	},
	{
		ID:          "sr1010",
		DisplayName: "中兴星云 MAX（ZXSLC SR1010）",
		Model:       "星云 MAX / ZXSLC SR1010",
		BoardType:   "SR1010",
		Aliases:     []string{"SR1010_P", "星云MAX", "NebulaMax"},
		Keys: []KeyPair{
			{Key: "SR1010Key05100001", IV: "SR1010Iv05100001"},
		},
		ChunkSize:   64 * 1024,
		FirmwareMin: "V1.0.0.2B7.8000",
	},
	{
		ID:          "sr6110",
		DisplayName: "中兴巡天 AX3000 Pro+（ZXSLC SR6110）",
		Model:       "AX3000 Pro+ / ZXSLC SR6110",
		BoardType:   "SR6110",
		Aliases:     []string{"AX3000Pro+", "AX3000 Pro+", "巡天AX3000Pro+"},
		Keys: []KeyPair{
			{Key: "SR6110Key80618010", IV: "SR6110Iv80618010"},
		},
		ChunkSize:           64 * 1024,
		FirmwareMin:         "V1.0.0.5B7.8000",
		NoPluginPlatform:    true,
		LitePlatform:        true,
		AutostartMode:       "owdpts",
		StaticDropbearARM64: true,
	},
	{
		ID:          "sr6211",
		DisplayName: "中兴 AX5400 Pro+（ZXSLC SR6211）",
		Model:       "AX5400 Pro+ / ZXSLC SR6211",
		BoardType:   "SR6211",
		Aliases:     []string{"AX5400Pro+", "AX5400 Pro+", "中兴AX5400Pro+"},
		Keys: []KeyPair{
			{Key: "SR6211Key18416211", IV: "SR6211Iv18416211"},
		},
		ChunkSize:           64 * 1024,
		FirmwareMin:         "V1.0.0.7B6.8000",
		NoPluginPlatform:    true,
		LitePlatform:        true,
		AutostartMode:       "owdpts",
		StaticDropbearARM64: true,
	},
	{
		ID:          "sr6001t",
		DisplayName: "中兴巡天青春版 AX1500（ZXSLC SR6001_T）",
		Model:       "巡天青春版 AX1500 / ZXSLC SR6001_T",
		BoardType:   "SR6001T",
		Aliases:     []string{"SR6001_T", "巡天青春版AX1500", "AX1500"},
		Keys: []KeyPair{
			{Key: "SR6001Key80608001", IV: "SR6001Iv80608001"},
		},
		ChunkSize:        64 * 1024,
		FirmwareMin:      "V1.0.0.4B3.8000",
		NoPluginPlatform: true,
		LitePlatform:     false,
		AutostartMode:    "none",
	},
	{
		ID:          "e2631t",
		DisplayName: "中兴巡天 AX3000T（ZXHN E2631_T）",
		Model:       "巡天 AX3000T / ZXHN E2631_T",
		BoardType:   "E2631T",
		Aliases:     []string{"E2631_T", "巡天AX3000T", "AX3000T"},
		Keys: []KeyPair{
			{Key: "E2631Key80268031", IV: "E2631Iv80268031"},
		},
		ChunkSize:        64 * 1024,
		FirmwareMin:      "V1.0.0.8B6.8000",
		NoPluginPlatform: true,
		LitePlatform:     false,
		AutostartMode:    "none",
	},
	{
		ID:               "sr6105",
		DisplayName:      "中兴晴天墙面路由 AX3000（ZXSLC SR6105）",
		Model:            "晴天 AX3000 / ZXSLC SR6105",
		BoardType:        "SR6105",
		Aliases:          []string{"晴天AX3000", "晴天墙面路由", "晴天墙面路由器"},
		SharedBoardTypes: []string{"E1630"},
		// Stock 6B5 exports share the E2631 Type-4 key (curUpgradeKey1=0x1351,
		// curUpgradeKey2=0x5211) and E1630 baseboard. Keep e2631 first for
		// key-only / board-only lookups and let Web identity or DevInfo
		// (ModelName/ProductClass=ZXSLC SR6105) distinguish SR6105.
		Keys: []KeyPair{
			{Key: "E2631Key13515211", IV: "E2631Iv13515211"},
		},
		DeclaredKeysOnly: true,
		ChunkSize:        64 * 1024,
		FirmwareMin:      "V1.0.0.6B5.8000",
		NoPluginPlatform: true,
		LitePlatform:     true,
		AutostartMode:    "owdpts",
	},
	{
		ID:               "e2633",
		DisplayName:      "中兴巡天 AX3000（ZXHN E2633）",
		Model:            "AX3000 / ZXHN E2633",
		BoardType:        "E2633",
		Aliases:          []string{"ZXHN E2633", "E2633_YD_UBUS"},
		SharedBoardTypes: []string{"E1630"},
		Keys: []KeyPair{
			{Key: "E2633Key0238002E", IV: "E2633Iv0238002E"},
		},
		DeclaredKeysOnly: true,
		ChunkSize:        64 * 1024,
		FirmwareMin:      "V1.0.9",
		NoPluginPlatform: true,
		LitePlatform:     true,
		AutostartMode:    "plugindaemon",
		TelnetPortEnable: true,
	},
}

// DefaultProfiles returns the built-in profile registry. The first entry is the
// primary (reference) device and is the one the UI defaults to.
func DefaultProfiles() []DeviceProfile {
	out := make([]DeviceProfile, len(defaultProfiles))
	copy(out, defaultProfiles)
	return out
}

// ProfileByID looks a profile up by its stable identifier.
func ProfileByID(id string) (DeviceProfile, bool) {
	want := strings.ToLower(strings.TrimSpace(id))
	for _, p := range DefaultProfiles() {
		if strings.ToLower(p.ID) == want {
			return p, true
		}
	}
	return DeviceProfile{}, false
}

var explicitBoardCodeRE = regexp.MustCompile(`\b(?:SR|E)\d{4}(?:[A-Z0-9]|_[A-Z0-9])*\b`)
var marketingModelCodeRE = regexp.MustCompile(`\b(?:AX|BE)\d{4}[A-Z0-9+_-]*`)
var trailingTierModifierRE = regexp.MustCompile(`^(?:\+|(?:PRO|MAX|PLUS|ULTRA|LITE)(?:[^A-Z0-9_]|$))`)
var zteSeriesPrefixes = []string{"巡天", "问天", "晴天", "星云"}

// HasExplicitBoardCode reports whether s contains an explicit ZTE board/model
// code such as SR1000, SR7999, E3630, or E2631_T.
func HasExplicitBoardCode(s string) bool {
	return explicitBoardCodeRE.MatchString(strings.ToUpper(strings.TrimSpace(s)))
}

// HasModelIdentifier reports whether s contains an explicit ZTE board code or
// marketing model code (such as BE3600 Pro+, AX3000 Pro, SR7999, or E3630).
func HasModelIdentifier(s string) bool {
	u := strings.ToUpper(strings.TrimSpace(s))
	return explicitBoardCodeRE.MatchString(u) || marketingModelCodeRE.MatchString(u)
}

func isTokenBoundaryChar(b byte) bool {
	return (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_' || b == '+'
}

func hasTrailingTierModifier(haystack string, end int) bool {
	rest := strings.TrimLeft(haystack[end:], " \t-/")
	if rest == "" {
		return false
	}
	return trailingTierModifierRE.MatchString(rest)
}

func conflictsSeriesPrefix(p DeviceProfile, haystack string) bool {
	profSeries := ""
	for _, s := range zteSeriesPrefixes {
		if strings.Contains(p.DisplayName, s) {
			profSeries = s
			break
		}
	}
	if profSeries == "" {
		return false
	}
	for _, s := range zteSeriesPrefixes {
		if s != profSeries && strings.Contains(haystack, s) {
			return true
		}
	}
	return false
}

func isSharedBoardCode(code string, profiles []DeviceProfile) bool {
	want := strings.ToUpper(strings.TrimSpace(code))
	if want == "" {
		return false
	}
	for _, other := range profiles {
		for _, shared := range other.SharedBoardTypes {
			if strings.EqualFold(strings.TrimSpace(shared), want) {
				return true
			}
		}
	}
	return false
}

func boardTypeMatchesModel(p DeviceProfile, profiles []DeviceProfile) bool {
	bt := strings.ToUpper(strings.TrimSpace(p.BoardType))
	if bt == "" {
		return false
	}
	if !isSharedBoardCode(bt, profiles) {
		return true
	}
	normBT := strings.ReplaceAll(bt, "_", "")
	for _, code := range explicitBoardCodeRE.FindAllString(strings.ToUpper(p.Model), -1) {
		if strings.ReplaceAll(code, "_", "") == normBT {
			return true
		}
	}
	return false
}

func containsMarketingTokenBounded(haystack, tok string) bool {
	if tok == "" || len(tok) > len(haystack) {
		return false
	}
	offset := 0
	for {
		idx := strings.Index(haystack[offset:], tok)
		if idx < 0 {
			return false
		}
		start := offset + idx
		end := start + len(tok)
		leftOK := start == 0 || !isTokenBoundaryChar(haystack[start-1])
		rightOK := end == len(haystack) || !isTokenBoundaryChar(haystack[end])
		if leftOK && rightOK && !hasTrailingTierModifier(haystack, end) {
			return true
		}
		offset = start + 1
	}
}

// containsTokenBounded reports whether tok appears inside haystack as a
// boundary-delimited identifier so sibling/variant names such as "BE5100Pro+"
// or "SR7100A" never match shorter prefixes like "BE5100" or "SR7100".
func containsTokenBounded(haystack, tok string) bool {
	if tok == "" || len(tok) > len(haystack) {
		return false
	}
	offset := 0
	for {
		idx := strings.Index(haystack[offset:], tok)
		if idx < 0 {
			return false
		}
		start := offset + idx
		end := start + len(tok)
		leftOK := start == 0 || !isTokenBoundaryChar(haystack[start-1])
		rightOK := end == len(haystack) || !isTokenBoundaryChar(haystack[end])
		if leftOK && rightOK {
			return true
		}
		offset = start + 1
	}
}

func stripTokenBounded(haystack, tok string) (string, bool) {
	if tok == "" || len(tok) > len(haystack) {
		return haystack, false
	}
	var b strings.Builder
	offset := 0
	found := false
	for {
		idx := strings.Index(haystack[offset:], tok)
		if idx < 0 {
			if !found {
				return haystack, false
			}
			b.WriteString(haystack[offset:])
			return b.String(), true
		}
		start := offset + idx
		end := start + len(tok)
		leftOK := start == 0 || !isTokenBoundaryChar(haystack[start-1])
		rightOK := end == len(haystack) || !isTokenBoundaryChar(haystack[end])
		if leftOK && rightOK {
			b.WriteString(haystack[offset:start])
			b.WriteByte(' ')
			offset = end
			found = true
			continue
		}
		b.WriteString(haystack[offset : start+1])
		offset = start + 1
	}
}

// AcceptsSharedDevInfo reports whether devInfoValue only carries an expected
// shared firmware-base token declared in p.SharedDevInfoModels (for example
// "ZXSLC SR7110" or "ZXSLC SR7110-000000" on 4B8 siblings SR7310 and SR7100)
// without any conflicting sibling model or board code (such as "E3710P" or
// "BE5100 Pro+").
func (p DeviceProfile) AcceptsSharedDevInfo(devInfoValue string) bool {
	if len(p.SharedDevInfoModels) == 0 {
		return false
	}
	remainder := strings.ToUpper(strings.TrimSpace(devInfoValue))
	if remainder == "" {
		return false
	}
	matchedTok := false
	for _, rawTok := range p.SharedDevInfoModels {
		tok := strings.ToUpper(strings.TrimSpace(rawTok))
		if tok == "" {
			continue
		}
		if next, stripped := stripTokenBounded(remainder, tok); stripped {
			matchedTok = true
			remainder = next
		}
	}
	if !matchedTok {
		return false
	}
	if other, ok := ProfileByBoardOrModel(remainder, ""); ok {
		return strings.EqualFold(other.ID, p.ID)
	}
	return !explicitBoardCodeRE.MatchString(remainder) && !marketingModelCodeRE.MatchString(remainder)
}

// AcceptsSharedBoardType reports whether a live /proc/capability/boardtype
// value contains only explicit board code(s) listed in p.SharedBoardTypes.
func (p DeviceProfile) AcceptsSharedBoardType(boardType string) bool {
	if len(p.SharedBoardTypes) == 0 {
		return false
	}
	hay := strings.ToUpper(strings.TrimSpace(boardType))
	if hay == "" {
		return false
	}
	codes := explicitBoardCodeRE.FindAllString(hay, -1)
	if len(codes) == 0 {
		return false
	}
	for _, code := range codes {
		allowed := false
		for _, raw := range p.SharedBoardTypes {
			if strings.EqualFold(strings.TrimSpace(raw), code) {
				allowed = true
				break
			}
		}
		if !allowed {
			return false
		}
	}
	return true
}

// AcceptsBoardType reports whether a live /proc/capability/boardtype value
// matches this profile directly or via one of its declared SharedBoardTypes.
func (p DeviceProfile) AcceptsBoardType(boardType string) bool {
	if matched, ok := ProfileByBoardOrModel("", boardType); ok && strings.EqualFold(matched.ID, p.ID) {
		return true
	}
	return p.AcceptsSharedBoardType(boardType)
}

// ProfileByBoardOrModel matches a registered profile from /proc/capability/boardtype
// output or the stock Web UI model string (for example "ZXSLC SR7410", "E3710P",
// or "BE5100 Pro+"). BoardType and Aliases are checked before loose model tokens
// using boundary-aware matching, and within each tier the longest matching token
// wins so sibling/unregistered models such as "BE5100 Pro+", "BE5100Pro+",
// "SR7999", or "SR7100A" are never falsely shadowed by shorter prefixes.
func ProfileByBoardOrModel(model, boardType string) (DeviceProfile, bool) {
	boardUpper := strings.ToUpper(strings.TrimSpace(boardType))
	modelUpper := strings.ToUpper(strings.TrimSpace(model))
	profiles := DefaultProfiles()

	matchLongest := func(haystack string, tokensFn func(DeviceProfile) []string) (DeviceProfile, bool) {
		hasBoardCode := explicitBoardCodeRE.MatchString(haystack)
		var (
			best    DeviceProfile
			bestLen int
		)
		for _, p := range profiles {
			for _, rawTok := range tokensFn(p) {
				tok := strings.ToUpper(strings.TrimSpace(rawTok))
				if tok == "" || len(tok) <= bestLen {
					continue
				}
				tokHasBoard := explicitBoardCodeRE.MatchString(tok)
				// A compact marketing alias such as BE7200Max must not override
				// a different or unsupported explicit board code in the same label.
				if hasBoardCode && !tokHasBoard {
					continue
				}
				if tokHasBoard {
					if containsTokenBounded(haystack, tok) {
						best = p
						bestLen = len(tok)
					}
					continue
				}
				if conflictsSeriesPrefix(p, haystack) {
					continue
				}
				if containsMarketingTokenBounded(haystack, tok) {
					best = p
					bestLen = len(tok)
				}
			}
		}
		return best, bestLen > 0
	}
	boardTokens := func(p DeviceProfile) []string {
		out := make([]string, 0, 1+len(p.Aliases))
		if p.BoardType != "" {
			out = append(out, p.BoardType)
		}
		out = append(out, p.Aliases...)
		return out
	}
	// Web/DevInfo model matching excludes shared baseboards whose code differs
	// from the retail Model (such as E1630 shared by E2631 and SR6105) so
	// carrier routers like ZXHN E1630 cannot falsely match retail profiles.
	modelPrimaryTokens := func(p DeviceProfile) []string {
		out := make([]string, 0, 1+len(p.Aliases))
		if boardTypeMatchesModel(p, profiles) {
			out = append(out, p.BoardType)
		}
		out = append(out, p.Aliases...)
		return out
	}
	modelTokens := func(p DeviceProfile) []string {
		return strings.Split(p.Model, "/")
	}

	if boardUpper != "" {
		if p, ok := matchLongest(boardUpper, boardTokens); ok {
			if modelUpper != "" {
				if mp, ok2 := matchLongest(modelUpper, modelPrimaryTokens); ok2 {
					if !strings.EqualFold(mp.ID, p.ID) && mp.AcceptsSharedBoardType(boardType) {
						return mp, true
					}
					return p, true
				}
				// On a shared baseboard (such as E1630 shared by E2631 and SR6105),
				// an explicit unrecognized Web model code (such as carrier router
				// "ZXHN E1630") must not be forced onto the retail primary profile.
				if isSharedBoardCode(p.BoardType, profiles) && explicitBoardCodeRE.MatchString(modelUpper) {
					return DeviceProfile{}, false
				}
			}
			return p, true
		}
		if explicitBoardCodeRE.MatchString(boardUpper) {
			return DeviceProfile{}, false
		}
	}
	if modelUpper != "" {
		if p, ok := matchLongest(modelUpper, modelPrimaryTokens); ok {
			return p, true
		}
		if explicitBoardCodeRE.MatchString(modelUpper) {
			return DeviceProfile{}, false
		}
		if p, ok := matchLongest(modelUpper, modelTokens); ok {
			return p, true
		}
	}
	return DeviceProfile{}, false
}

// AcceptsKey reports whether keyStr is a valid Type-4 container key for this
// profile. It allows sibling models that legitimately share a primary key
// (e.g. be5100 and sr7310 both use SR7110Key80718010) while still rejecting
// cross-family fallback entries kept on the reference profile (such as
// SR7410Key80748010 inside be5100.Keys).
func (p DeviceProfile) AcceptsKey(keyStr string) bool {
	want := strings.TrimSpace(keyStr)
	if want == "" {
		return false
	}
	wantUpper := strings.ToUpper(want)
	if len(p.Keys) > 0 && strings.EqualFold(strings.TrimSpace(p.Keys[0].Key), want) {
		return true
	}
	bt := strings.ToUpper(strings.TrimSpace(p.BoardType))
	if !p.DeclaredKeysOnly && bt != "" && strings.HasPrefix(wantUpper, bt) {
		return true
	}
	for _, kp := range p.Keys {
		if !strings.EqualFold(strings.TrimSpace(kp.Key), want) {
			continue
		}
		if len(bt) >= 4 && len(wantUpper) >= 4 && strings.HasPrefix(bt, "SR") && strings.HasPrefix(wantUpper, "SR") {
			if bt[:4] != wantUpper[:4] {
				continue
			}
		}
		return true
	}
	return false
}

// ProfileByKey maps a discovered Type-4 container key string (for example
// "SR7410Key80748010" or "SR7110Key80718010") back to the owning DeviceProfile.
//
// Primary keys (Keys[0]) and exact BoardType prefixes are checked before
// secondary fallback keys so legacy compatibility keys listed on the reference
// profile (such as SR7410Key80748010 inside be5100.Keys) never shadow the
// dedicated sr7410 profile.
func ProfileByKey(keyStr string) (DeviceProfile, bool) {
	want := strings.TrimSpace(keyStr)
	if want == "" {
		return DeviceProfile{}, false
	}
	wantUpper := strings.ToUpper(want)
	profiles := DefaultProfiles()

	// 1) Primary key match (Keys[0] is authoritative for each profile).
	for _, p := range profiles {
		if len(p.Keys) > 0 && strings.EqualFold(strings.TrimSpace(p.Keys[0].Key), want) {
			return p, true
		}
	}
	// 2) Exact BoardType prefix match (e.g. SR7100Key* -> be5100, SR7410Key* -> sr7410).
	for _, p := range profiles {
		bt := strings.ToUpper(strings.TrimSpace(p.BoardType))
		if !p.DeclaredKeysOnly && bt != "" && strings.HasPrefix(wantUpper, bt) {
			return p, true
		}
	}
	// 3) Secondary key match, ignoring cross-family legacy fallback entries on
	// the reference profile (e.g. SR7420Key* must not masquerade as be5100).
	for _, p := range profiles {
		if len(p.Keys) <= 1 {
			continue
		}
		for _, kp := range p.Keys[1:] {
			if !strings.EqualFold(strings.TrimSpace(kp.Key), want) {
				continue
			}
			bt := strings.ToUpper(strings.TrimSpace(p.BoardType))
			if len(bt) >= 4 && len(wantUpper) >= 4 && strings.HasPrefix(bt, "SR") && strings.HasPrefix(wantUpper, "SR") {
				if bt[:4] != wantUpper[:4] {
					continue
				}
			}
			return p, true
		}
	}
	return DeviceProfile{}, false
}

// RegisterProfile appends a profile to the registry. It is the documented
// extension hook for new 4B8+ models; duplicate IDs and invalid capability
// combinations are rejected.
func RegisterProfile(p DeviceProfile) error {
	if strings.TrimSpace(p.ID) == "" {
		return fmt.Errorf("ztecfg: profile id must not be empty")
	}
	if _, ok := ProfileByID(p.ID); ok {
		return fmt.Errorf("ztecfg: profile %q is already registered", p.ID)
	}
	if err := p.Validate(); err != nil {
		return err
	}
	defaultProfiles = append(defaultProfiles, p)
	return nil
}

var (
	firmwareRE      = regexp.MustCompile(`^[vV]?(\d+)\.(\d+)\.(\d+)\.(\d+)([A-Za-z]*)(\d*)\.(\d+)$`)
	shortFirmwareRE = regexp.MustCompile(`^[vV]?(\d+)\.(\d+)\.(\d+)$`)
)

// ParseFirmware converts a stock version string into a comparable tuple.
// Retail 4B8+ builds return a 7-element tuple; 3-segment Venus builds
// (such as V1.0.9 on ZXHN E2633) return a 3-element tuple so the two families
// never cross-compare as compatible.
func ParseFirmware(value string) ([]int, bool) {
	trimmed := strings.TrimSpace(value)
	if m := firmwareRE.FindStringSubmatch(trimmed); m != nil {
		out := make([]int, 0, 7)
		for _, idx := range []int{1, 2, 3, 4} {
			n, ok := atoi(m[idx])
			if !ok {
				return nil, false
			}
			out = append(out, n)
		}
		letter := 0
		if m[5] != "" {
			letter = int(strings.ToUpper(m[5])[0])
		}
		out = append(out, letter)
		build, ok := atoi(m[6])
		if !ok {
			return nil, false
		}
		out = append(out, build)
		patch, ok := atoi(m[7])
		if !ok {
			return nil, false
		}
		out = append(out, patch)
		return out, true
	}
	if m := shortFirmwareRE.FindStringSubmatch(trimmed); m != nil {
		out := make([]int, 0, 3)
		for _, idx := range []int{1, 2, 3} {
			n, ok := atoi(m[idx])
			if !ok {
				return nil, false
			}
			out = append(out, n)
		}
		return out, true
	}
	return nil, false
}

// CompareFirmware returns -1, 0 or +1. Unparseable or cross-family values fall
// back to a plain case-insensitive string comparison so the caller never gets
// a silent "equal".
func CompareFirmware(current, minimum string) int {
	cur, okA := ParseFirmware(current)
	req, okB := ParseFirmware(minimum)
	if !okA || !okB || len(cur) != len(req) {
		a := strings.ToLower(strings.TrimSpace(current))
		b := strings.ToLower(strings.TrimSpace(minimum))
		switch {
		case a < b:
			return -1
		case a > b:
			return 1
		default:
			return 0
		}
	}
	for i := range cur {
		if cur[i] < req[i] {
			return -1
		}
		if cur[i] > req[i] {
			return 1
		}
	}
	return 0
}

// FirmwareSupported reports whether version parses cleanly, matches the version
// family of minimum, and is at or above minimum (empty minimum defaults to
// FirmwareMin). Unparseable or cross-family versions are always rejected.
func FirmwareSupported(version, minimum string) bool {
	cur, okA := ParseFirmware(version)
	if !okA {
		return false
	}
	if strings.TrimSpace(minimum) == "" {
		minimum = FirmwareMin
	}
	req, okB := ParseFirmware(minimum)
	if !okB || len(cur) != len(req) {
		return false
	}
	return CompareFirmware(version, minimum) >= 0
}

func atoi(s string) (int, bool) {
	if s == "" {
		return 0, true
	}
	n := 0
	for _, r := range s {
		if r < '0' || r > '9' {
			return 0, false
		}
		n = n*10 + int(r-'0')
		if n > 1<<30 {
			return 0, false
		}
	}
	return n, true
}

// ProfileIDs returns the registered profile IDs in registry order.
func ProfileIDs() []string {
	out := make([]string, 0, len(defaultProfiles))
	for _, p := range defaultProfiles {
		out = append(out, p.ID)
	}
	sort.SliceStable(out, func(i, j int) bool { return false })
	return out
}
