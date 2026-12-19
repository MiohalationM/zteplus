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
	// Keys lists the candidate container keys in discovery order.
	Keys []KeyPair
	// ChunkSize is the preferred plaintext chunk size for fresh encodes.
	ChunkSize uint32
	// FirmwareMin is the oldest supported firmware version.
	FirmwareMin string
	// TelnetTable / TelnetPortControlTable name the XML tables patched by
	// EnableLANTelnet. They default to the 4B8 names.
	TelnetTable             string
	TelnetPortControlTable  string
	TelnetPortControlServer string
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
		ID:          "be5100",
		DisplayName: "中兴巡天 BE5100（ZXSLC SR7100）",
		Model:       "BE5100 / ZXSLC SR7100",
		BoardType:   "SR7100",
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

// ProfileByBoardOrModel matches a registered profile from /proc/capability/boardtype
// output or the stock Web UI model string (for example "ZXSLC SR7410" or "BE7200 Pro+").
// BoardType is checked first so exact board identifiers win over loose text.
func ProfileByBoardOrModel(model, boardType string) (DeviceProfile, bool) {
	boardUpper := strings.ToUpper(strings.TrimSpace(boardType))
	modelUpper := strings.ToUpper(strings.TrimSpace(model))
	profiles := DefaultProfiles()
	if boardUpper != "" {
		for _, p := range profiles {
			bt := strings.ToUpper(strings.TrimSpace(p.BoardType))
			if bt != "" && strings.Contains(boardUpper, bt) {
				return p, true
			}
		}
	}
	if modelUpper != "" {
		for _, p := range profiles {
			bt := strings.ToUpper(strings.TrimSpace(p.BoardType))
			if bt != "" && strings.Contains(modelUpper, bt) {
				return p, true
			}
		}
		for _, p := range profiles {
			for _, tok := range strings.Split(p.Model, "/") {
				tokUpper := strings.ToUpper(strings.TrimSpace(tok))
				if tokUpper != "" && strings.Contains(modelUpper, tokUpper) {
					return p, true
				}
			}
		}
	}
	return DeviceProfile{}, false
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
		if bt != "" && strings.HasPrefix(wantUpper, bt) {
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
// extension hook for new 4B8+ models; duplicate IDs are rejected.
func RegisterProfile(p DeviceProfile) error {
	if strings.TrimSpace(p.ID) == "" {
		return fmt.Errorf("ztecfg: profile id must not be empty")
	}
	if _, ok := ProfileByID(p.ID); ok {
		return fmt.Errorf("ztecfg: profile %q is already registered", p.ID)
	}
	if len(p.Keys) == 0 {
		return fmt.Errorf("ztecfg: profile %q must declare at least one key", p.ID)
	}
	defaultProfiles = append(defaultProfiles, p)
	return nil
}

var firmwareRE = regexp.MustCompile(`^[vV]?(\d+)\.(\d+)\.(\d+)\.(\d+)([A-Za-z]*)(\d*)\.(\d+)$`)

// ParseFirmware converts a stock version string into a comparable tuple.
func ParseFirmware(value string) ([]int, bool) {
	m := firmwareRE.FindStringSubmatch(strings.TrimSpace(value))
	if m == nil {
		return nil, false
	}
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

// CompareFirmware returns -1, 0 or +1. Unparseable values fall back to a plain
// case-insensitive string comparison so the caller never gets a silent "equal".
func CompareFirmware(current, minimum string) int {
	cur, okA := ParseFirmware(current)
	req, okB := ParseFirmware(minimum)
	if !okA || !okB {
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

// FirmwareSupported reports whether version is at or above minimum (empty
// minimum defaults to FirmwareMin).
func FirmwareSupported(version, minimum string) bool {
	if strings.TrimSpace(minimum) == "" {
		minimum = FirmwareMin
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
