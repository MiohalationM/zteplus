package workflow

import (
	"context"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"zteplus-companion/core/ztecfg"
)

var (
	rowNoRE     = regexp.MustCompile(`<Row\s+No="(\d+)"`)
	dmPairRE    = regexp.MustCompile(`<DM\s+name="([^"]+)"\s+val="([^"]*)"`)
	dmTagRE     = regexp.MustCompile(`<DM\b(?:[^>"']|"[^"]*"|'[^']*')*>`)
	xmlNameAttr = regexp.MustCompile(`\sname="([^"]+)"`)
	xmlValAttr  = regexp.MustCompile(`\sval="([^"]*)"`)
)

// PluginInfoRow is one parsed `sendcmd 1 DB p PluginInfo` row.
type PluginInfoRow struct {
	Row       int
	ID        string
	Name      string
	StartCMD  string
	StartMode string
	Enable    string
	Fields    map[string]string
}

// readPluginInfoRows parses the PluginInfo table.
//
// It fails closed: a non-zero exit status or non-empty but unparseable output is
// an error, never an empty table. Treating a failed read as "no rows" would make
// the installer believe a stock row is free and overwrite it.
func readPluginInfoRows(ctx context.Context, tr Transport) ([]PluginInfoRow, error) {
	out, errOut, code, err := tr.Run(ctx, "sendcmd 1 DB p PluginInfo 2>/dev/null")
	if err != nil {
		return nil, err
	}
	if code != 0 {
		return nil, fmt.Errorf("cannot read PluginInfo (rc=%d): %s", code, truncate(strings.TrimSpace(errOut+" "+out), 200))
	}
	return parsePluginInfo(out)
}

func parsePluginInfo(out string) ([]PluginInfoRow, error) {
	if strings.TrimSpace(out) == "" {
		return nil, nil
	}
	if !strings.Contains(out, "<Tbl") {
		return nil, fmt.Errorf("PluginInfo output is not a table: %q", truncate(strings.TrimSpace(out), 200))
	}
	var rows []PluginInfoRow
	var current *PluginInfoRow
	for _, raw := range strings.Split(out, "\n") {
		line := strings.TrimSpace(raw)
		// A real sendcmd dump puts one element per line, but tolerate a
		// compact single-line table by splitting on <Row boundaries first.
		for _, segment := range strings.Split(line, "<Row") {
			if segment == "" {
				continue
			}
			if m := rowNoRE.FindStringSubmatch("<Row" + segment); m != nil {
				no, _ := strconv.Atoi(m[1])
				rows = append(rows, PluginInfoRow{Row: no, Fields: map[string]string{}})
				current = &rows[len(rows)-1]
			}
			if current == nil {
				continue
			}
			for _, dm := range dmPairRE.FindAllStringSubmatch(segment, -1) {
				current.Fields[dm[1]] = dm[2]
				switch dm[1] {
				case "ID":
					current.ID = dm[2]
				case "Name":
					current.Name = dm[2]
				case "StartCMD":
					current.StartCMD = dm[2]
				case "StartMode":
					current.StartMode = dm[2]
				case "Enable":
					current.Enable = dm[2]
				}
			}
		}
	}
	if strings.Contains(out, "<Row") && len(rows) == 0 {
		return nil, fmt.Errorf("PluginInfo output is unparseable: %q", truncate(strings.TrimSpace(out), 200))
	}
	sort.SliceStable(rows, func(i, j int) bool { return rows[i].Row < rows[j].Row })
	return rows, nil
}

// findPluginRow returns the row for a plugin id (ID or Name).
func findPluginRow(rows []PluginInfoRow, pluginID string) *PluginInfoRow {
	for i := range rows {
		if rows[i].ID == pluginID || rows[i].Name == pluginID {
			return &rows[i]
		}
	}
	return nil
}

// resolvePluginRow returns the unique row for pluginID and refuses to act when
// duplicate rows exist or StartCMD is empty/drifted.
//
// Red line 3: a row that does not point at the exact script this installer owns
// belongs to somebody else and is left untouched.
func resolvePluginRow(rows []PluginInfoRow, pluginID string) (*PluginInfoRow, error) {
	var matches []*PluginInfoRow
	for i := range rows {
		if rows[i].ID == pluginID || rows[i].Name == pluginID {
			matches = append(matches, &rows[i])
		}
	}
	if len(matches) == 0 {
		return nil, nil
	}
	if len(matches) > 1 {
		rowNos := make([]string, 0, len(matches))
		for _, m := range matches {
			rowNos = append(rowNos, strconv.Itoa(m.Row))
		}
		return nil, fmt.Errorf(
			"PluginInfo 中存在 %d 条同名 %q 插件行（行 %s）；拒绝改动",
			len(matches), pluginID, strings.Join(rowNos, ", "))
	}
	row := matches[0]
	want := ExpectedStartCMD(pluginID)
	if strings.TrimSpace(row.StartCMD) != want {
		return nil, fmt.Errorf(
			"PluginInfo 行 %d 的 StartCMD 为 %q，期望 %q；拒绝改动该行", row.Row, row.StartCMD, want)
	}
	return row, nil
}

// parseDMFields flattens a table block into field -> value, handling multiple
// <DM .../> elements on the same line and arbitrary XML attribute ordering.
func parseDMFields(out string) map[string]string {
	fields := map[string]string{}
	for _, tag := range dmTagRE.FindAllString(out, -1) {
		nm := xmlNameAttr.FindStringSubmatch(tag)
		vm := xmlValAttr.FindStringSubmatch(tag)
		if nm != nil && vm != nil {
			fields[nm[1]] = vm[1]
		}
	}
	return fields
}

// nextPluginRow returns the first free row number.
func nextPluginRow(rows []PluginInfoRow) int {
	max := -1
	for _, row := range rows {
		if row.Row > max {
			max = row.Row
		}
	}
	return max + 1
}

// assertStockRowsUntouched verifies the vendor rows still exist unchanged.
func assertStockRowsUntouched(before, after []PluginInfoRow) error {
	for _, id := range StockPluginIDs {
		prev := findPluginRow(before, id)
		if prev == nil {
			continue
		}
		now := findPluginRow(after, id)
		if now == nil {
			return fmt.Errorf("原厂插件行 %s 在操作后消失了；立即停止", id)
		}
		if prev.StartCMD != now.StartCMD || prev.Row != now.Row {
			return fmt.Errorf("原厂插件行 %s 被改动（行 %d→%d，StartCMD %q→%q）；立即停止",
				id, prev.Row, now.Row, prev.StartCMD, now.StartCMD)
		}
	}
	return nil
}

// profileHintFromXML inspects DevInfo.ModelName, DevInfo.ProductClass, and
// DevInfo.HostName (in priority order, tolerant of XML attribute ordering)
// inside a decoded stock XML document to distinguish sibling models that share
// the same Type-4 encryption key (such as be5100 and sr7310). Any matched
// profile must also accept containerKey.
func profileHintFromXML(xmlDoc []byte, containerKey string) (ztecfg.DeviceProfile, bool) {
	tbl := extractXMLTable(xmlDoc, "DevInfo")
	if tbl == "" {
		return ztecfg.DeviceProfile{}, false
	}
	fields := parseDMFields(tbl)
	for _, name := range []string{"ModelName", "ProductClass", "HostName"} {
		val := strings.TrimSpace(fields[name])
		if val == "" {
			continue
		}
		if matched, ok := ztecfg.ProfileByBoardOrModel(val, ""); ok && matched.AcceptsKey(containerKey) {
			return matched, true
		}
	}
	return ztecfg.DeviceProfile{}, false
}

// probeTransportProfile resolves a router's DeviceProfile over a live SSH/Telnet
// session when auto-detecting. It tries /proc/capability/boardtype first, then
// falls back to sendcmd DevInfo (ModelName / ProductClass / HostName) so models
// on shared baseboards (such as ZXSLC SR6211 reporting E3630V10a) still resolve
// accurately without aliasing the shared baseboard code.
func probeTransportProfile(ctx context.Context, tr Transport, liveBT string) (ztecfg.DeviceProfile, bool) {
	if strings.TrimSpace(liveBT) != "" {
		if matched, ok := ztecfg.ProfileByBoardOrModel("", strings.TrimSpace(liveBT)); ok {
			return matched, true
		}
	}
	if tr == nil {
		return ztecfg.DeviceProfile{}, false
	}
	out, _, code, err := tr.Run(ctx, "sendcmd 1 DB p DevInfo 2>/dev/null")
	if err != nil || code != 0 || strings.TrimSpace(out) == "" {
		return ztecfg.DeviceProfile{}, false
	}
	tbl := extractXMLTable([]byte(out), "DevInfo")
	if tbl == "" {
		tbl = out
	}
	fields := parseDMFields(tbl)
	for _, key := range []string{"ModelName", "ProductClass", "HostName"} {
		val := strings.TrimSpace(fields[key])
		if val == "" {
			continue
		}
		if matched, ok := ztecfg.ProfileByBoardOrModel(val, ""); ok {
			return matched, true
		}
	}
	return ztecfg.DeviceProfile{}, false
}

// ResolveContainerProfile determines the owning DeviceProfile for a decoded
// Type-4 config.bin container using a single unified precedence across
// workflow and localui:
//  1. Explicit DevInfo (ModelName / ProductClass / HostName) hint that accepts c.Key.
//  2. Non-"auto" manifestProfileID that accepts c.Key.
//  3. Container key ownership via ztecfg.ProfileByKey(c.Key) (fromKeyOnly=true).
func ResolveContainerProfile(manifestProfileID string, c *ztecfg.Container) (prof ztecfg.DeviceProfile, ok bool, fromKeyOnly bool) {
	if c == nil {
		return ztecfg.DeviceProfile{}, false, false
	}
	if matched, found := profileHintFromXML(c.XML, c.Key); found {
		return matched, true, false
	}
	if !isAutoProfileID(manifestProfileID) {
		if mp, found := ztecfg.ProfileByID(manifestProfileID); found && mp.AcceptsKey(c.Key) {
			return mp, true, false
		}
	}
	if matched, found := ztecfg.ProfileByKey(c.Key); found {
		return matched, true, true
	}
	return ztecfg.DeviceProfile{}, false, false
}

// ProfileOption is the unified device profile descriptor exposed to desktop,
// CLI, mobile, and MCP front ends.
type ProfileOption struct {
	ID               string                     `json:"id"`
	DisplayName      string                     `json:"display_name"`
	BoardType        string                     `json:"board_type,omitempty"`
	FirmwareMin      string                     `json:"firmware_min,omitempty"`
	SupportTier      string                     `json:"support_tier"`
	AutostartMode    string                     `json:"autostart_mode,omitempty"`
	DirectFlashELF   bool                       `json:"direct_flash_elf,omitempty"`
	LiteArtifactName string                     `json:"lite_artifact_name,omitempty"`
	Capabilities     ztecfg.ProfileCapabilities `json:"capabilities"`
}

// ProfileOptions returns every registered device profile along with its
// derived SupportTier and Capabilities in registry order.
func ProfileOptions() []ProfileOption {
	profiles := ztecfg.DefaultProfiles()
	out := make([]ProfileOption, 0, len(profiles))
	for _, p := range profiles {
		caps := p.Capabilities()
		out = append(out, ProfileOption{
			ID:               p.ID,
			DisplayName:      p.DisplayName,
			BoardType:        p.BoardType,
			FirmwareMin:      p.FirmwareMin,
			SupportTier:      caps.Tier,
			AutostartMode:    p.EffectiveAutostartMode(),
			DirectFlashELF:   p.DirectFlashELF,
			LiteArtifactName: p.LiteArtifactName(),
			Capabilities:     caps,
		})
	}
	return out
}

// patchedTelnetXML applies EnableLANTelnet / DisableLANTelnet to a config blob.
func patchedTelnetXML(blob []byte, password string, enable bool, profile ztecfg.DeviceProfile) ([]byte, []ztecfg.Change, *ztecfg.Container, error) {
	c, err := ztecfg.DecodeAuto(blob)
	if err != nil {
		return nil, nil, nil, err
	}
	var (
		edited  []byte
		changes []ztecfg.Change
	)
	if enable {
		edited, changes, err = ztecfg.EnableLANTelnetProfile(c.XML, password, profile)
	} else {
		edited, changes, err = ztecfg.DisableLANTelnetProfile(c.XML, profile)
	}
	if err != nil {
		return nil, nil, nil, err
	}
	return edited, changes, c, nil
}
