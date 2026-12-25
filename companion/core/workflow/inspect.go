package workflow

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"zteplus-companion/core/sshclient"
	"zteplus-companion/core/ztecfg"
)

// PortState is one probed TCP port.
type PortState struct {
	Port  int    `json:"port"`
	Open  bool   `json:"open"`
	Label string `json:"label"`
}

// SSHFact is one read-only fact collected over SSH.
type SSHFact struct {
	Name  string `json:"name"`
	Value string `json:"value"`
	OK    bool   `json:"ok"`
	Note  string `json:"note,omitempty"`
}

// InspectResult is the read-only report rendered by the UI.
type InspectResult struct {
	Host              string              `json:"host"`
	ProfileID         string              `json:"profile_id"`
	SupportTier       string              `json:"support_tier,omitempty"`
	Model             string              `json:"model"`
	Firmware          string              `json:"firmware"`
	Hardware          string              `json:"hardware"`
	Serial            string              `json:"-"`
	WebOK             bool                `json:"web_ok"`
	WebDetail         string              `json:"web_detail,omitempty"`
	Ports             []PortState         `json:"ports"`
	Telnet            TelnetFact          `json:"telnet"`
	SSH               SSHSection          `json:"ssh"`
	ZTEPlus           PluginFact          `json:"zteplus"`
	PluginFree        int64               `json:"plugin_free_bytes"`
	BadBlocks         int                 `json:"bad_blocks"`
	Switches          []SwitchFact        `json:"upgrade_switches"`
	Warnings          []string            `json:"warnings"`
	StockUUDetected   bool                `json:"stock_uu_detected,omitempty"`
	StockUUChained    bool                `json:"stock_uu_chained,omitempty"`
	ThirdPartyPlugins []string            `json:"third_party_plugins,omitempty"`
	NetworkHints      []string            `json:"network_hints,omitempty"`
	StockTuning       *InspectStockTuning `json:"stock_tuning,omitempty"`
	Facts             []SSHFact           `json:"facts"`
}

// InspectStockTuning reports read-only Level-3 stock tuning attestation and
// recorded modification status collected during Inspect.
type InspectStockTuning struct {
	AttestationPresent bool     `json:"attestation_present"`
	AttestationValid   bool     `json:"attestation_valid"`
	AttestedFirmware   string   `json:"attested_firmware,omitempty"`
	BackupSHA256Short  string   `json:"backup_sha256_short,omitempty"`
	BackupCleanStock   *bool    `json:"backup_clean_stock,omitempty"`
	BaselineCount      int      `json:"baseline_count"`
	ChangedItems       []string `json:"changed_items,omitempty"`
	JournalSource      string   `json:"journal_source,omitempty"`
}

// TelnetFact reports Telnet state.
type TelnetFact struct {
	// Enabled is true when TCP/23 accepts connections.
	Enabled bool `json:"enabled"`
	// LanEnabled mirrors TelnetCfg.Lan_Enable when it was readable.
	LanEnabled bool `json:"lan_enabled"`
	// Known is false when the config could not be inspected.
	Known bool `json:"known"`
}

// SSHSection reports SSH state.
type SSHSection struct {
	// Open is true when TCP/22 accepts connections.
	Open bool `json:"open"`
	// Authenticated is true when the provided key actually logged in.
	Authenticated bool   `json:"authenticated"`
	User          string `json:"user,omitempty"`
	Detail        string `json:"detail,omitempty"`
	// HostKeyFingerprint is the SHA-256 fingerprint observed from the SSH server.
	HostKeyFingerprint string `json:"host_key_fingerprint,omitempty"`
	// HostKeyChanged is true when SSH rejected the server because its host key
	// did not match the pinned fingerprint.
	HostKeyChanged bool `json:"host_key_changed,omitempty"`
}

// PluginFact reports ZTEPlus install state.
type PluginFact struct {
	// ConsoleOpen is true when TCP/9099 accepts connections.
	ConsoleOpen bool `json:"console_open"`
	// Installed is true when /Plugin/zteplus exists.
	Installed bool `json:"installed"`
	// Version is the installed ZTEPlus version read from install-record.json when available.
	Version string `json:"version,omitempty"`
	// PluginInfoRow is the row number (including valid row 0), or -1 when absent.
	PluginInfoRow int `json:"plugininfo_row"`
	// PluginInfoKnown is true when PluginInfo was read successfully over SSH.
	PluginInfoKnown bool `json:"plugininfo_known,omitempty"`
	// PluginInfoReadFailed is true when reading PluginInfo over SSH failed.
	PluginInfoReadFailed bool `json:"plugininfo_read_failed,omitempty"`
}

// SwitchFact is one silent-upgrade switch.
type SwitchFact struct {
	Table string `json:"table"`
	Field string `json:"field"`
	Value string `json:"value"`
	Open  bool   `json:"open"`
}

// Inspect probes the device without writing anything.
//
// HTTP:80, Telnet:23, SSH:22 and ZTEPlus:9099 are always probed. When a web
// password is supplied the stock identity tags are read. When an SSH key works,
// flash free space, NAND bad blocks, the four silent-upgrade switches, TelnetCfg,
// PluginInfo and the running processes are collected too.
func Inspect(ctx context.Context, req Request, deps Deps, emit ProgressFunc) (*InspectResult, error) {
	host := req.HostOrDefault()
	autoProfile := isAutoProfileID(req.ProfileID)
	profile, err := resolveProfile(req.ProfileID)
	if err != nil {
		return nil, err
	}
	res := &InspectResult{
		Host:        host,
		ProfileID:   profile.ID,
		SupportTier: profile.SupportTier(),
		Model:       profile.DisplayName,
		Ports:       []PortState{},
		Warnings:    []string{},
		Facts:       []SSHFact{},
	}
	Emit(emit, StepPreflight, TotalSteps, "开始检测", host, LevelInfo, 5)

	// 1) TCP reachability for the four services of interest, overlapped with
	// stock web login + DeviceInfo so initial connect finishes in ~0.4s on LAN.
	type probe struct {
		port  int
		label string
	}
	probes := []probe{
		{WebPort, "原厂 Web"},
		{TelnetPort, "Telnet"},
		{SSHPort, "SSH"},
		{ConsolePort, "ZTEPlus 控制台"},
	}
	type probeResult struct {
		state PortState
	}
	results := make(chan probeResult, len(probes))
	for _, p := range probes {
		p := p
		go func() {
			results <- probeResult{state: PortState{Port: p.port, Label: p.label, Open: deps.probe(ctx, host, p.port, 450*time.Millisecond)}}
		}()
	}

	type webOutcome struct {
		ok       bool
		detail   string
		info     WebDeviceInfo
		warnings []string
	}
	var webCh chan webOutcome
	if req.WebPassword != "" {
		webCh = make(chan webOutcome, 1)
		go func() {
			var out webOutcome
			web, webErr := deps.newWeb(req)
			if webErr != nil {
				out.warnings = append(out.warnings, "未配置 Web 客户端，跳过原厂信息读取")
				webCh <- out
				return
			}
			defer web.CloseIdleConnections()
			if err := web.Login(ctx, req.WebPassword); err != nil {
				out.detail = "登录失败"
				out.warnings = append(out.warnings, "原厂 Web 登录失败："+safeErr(err))
				webCh <- out
				return
			}
			out.ok = true
			info, err := web.DeviceInfo(ctx)
			if err != nil {
				out.warnings = append(out.warnings, "读取设备信息失败："+safeErr(err))
			} else {
				out.info = info
			}
			webCh <- out
		}()
	} else {
		res.WebDetail = "未提供管理员密码"
	}

	byPort := map[int]bool{}
	for range probes {
		r := <-results
		res.Ports = append(res.Ports, r.state)
		byPort[r.state.Port] = r.state.Open
	}
	sort.Slice(res.Ports, func(i, j int) bool { return res.Ports[i].Port < res.Ports[j].Port })

	res.Telnet.Enabled = byPort[TelnetPort]
	res.SSH.Open = byPort[SSHPort]
	res.ZTEPlus.ConsoleOpen = byPort[ConsolePort]
	res.ZTEPlus.PluginInfoRow = -1

	Emit(emit, StepPreflight, TotalSteps, "端口探测完成",
		fmt.Sprintf("Web=%v Telnet=%v SSH=%v 控制台=%v",
			byPort[WebPort], byPort[TelnetPort], byPort[SSHPort], byPort[ConsolePort]),
		LevelInfo, 30)

	// 2) Collect overlapped stock web identity result.
	if webCh != nil {
		w := <-webCh
		res.WebOK = w.ok
		if w.detail != "" {
			res.WebDetail = w.detail
		}
		if w.ok {
			res.Model = firstNonEmpty(w.info.Model, res.Model)
			res.Firmware = w.info.Firmware
			res.Hardware = w.info.Hardware
			res.Serial = w.info.Serial
			if autoProfile {
				if matched, ok := ztecfg.ProfileByBoardOrModel(w.info.Model, ""); ok {
					profile = matched
					res.ProfileID = matched.ID
					res.SupportTier = matched.SupportTier()
				}
			}
		}
		res.Warnings = append(res.Warnings, w.warnings...)
	}
	Emit(emit, StepPreflight, TotalSteps, "原厂信息", firstNonEmpty(res.Firmware, "未读取"), LevelInfo, 55)

	// 3) SSH facts. Skip dialing when a real TCP probe already confirmed port 22
	// is closed, avoiding multi-second refused-port stalls on stock routers.
	if deps.Probe == nil && !res.SSH.Open {
		res.SSH.Detail = "SSH 端口未开启"
	} else {
		tr, sshErr := deps.openSSH(ctx, req)
		if sshErr != nil {
			res.SSH.Detail = safeErr(sshErr)
			if errors.Is(sshErr, sshclient.ErrHostKeyChanged) {
				res.SSH.HostKeyChanged = true
				res.Warnings = append(res.Warnings, "SSH 主机指纹已变更，与本机已固定记录不一致（若路由器刚重置/重刷过 SSH，可点击重新信任主机指纹）："+safeErr(sshErr))
			} else if res.SSH.Open {
				res.Warnings = append(res.Warnings, "SSH 端口开放但无法登录："+safeErr(sshErr))
			}
		} else {
			defer func() { _ = tr.Close() }()
			res.SSH.Authenticated = true
			if u, ok := tr.(interface{ User() string }); ok {
				res.SSH.User = u.User()
			}
			if hk, ok := tr.(interface{ HostKeyFingerprint() string }); ok {
				res.SSH.HostKeyFingerprint = strings.TrimSpace(hk.HostKeyFingerprint())
			}
			Emit(emit, StepVerify, TotalSteps, "SSH 已登录", firstNonEmpty(res.SSH.User, "root"), LevelInfo, 75)
			if autoProfile {
				modelHint := ""
				if res.WebOK {
					modelHint = res.Model
				}
				if btOut, _, btCode, btErr := tr.Run(ctx, "cat /proc/capability/boardtype 2>/dev/null"); btErr == nil && btCode == 0 {
					if matched, ok := ztecfg.ProfileByBoardOrModel(modelHint, strings.TrimSpace(btOut)); ok {
						profile = matched
						res.ProfileID = matched.ID
						res.SupportTier = matched.SupportTier()
						if res.Model == "" || res.Model == ztecfg.DefaultProfiles()[0].DisplayName {
							res.Model = matched.DisplayName
						}
					}
				}
			}
			collectSSHFactsForProfile(ctx, tr, res, profile)
			if autoProfile && res.ProfileID == ztecfg.DefaultProfiles()[0].ID {
				boardType := ""
				for _, f := range res.Facts {
					if f.Name == "机型" {
						boardType = f.Value
						break
					}
				}
				if matched, ok := ztecfg.ProfileByBoardOrModel(res.Model, boardType); ok {
					profile = matched
					res.ProfileID = matched.ID
					res.SupportTier = matched.SupportTier()
					if res.Model == "" || res.Model == ztecfg.DefaultProfiles()[0].DisplayName {
						res.Model = matched.DisplayName
					}
				}
			}
			if profile.SupportsLitePlatform() {
				collectLiteSSHFacts(ctx, tr, res)
				sort.SliceStable(res.Facts, func(i, j int) bool { return res.Facts[i].Name < res.Facts[j].Name })
			} else {
				if profile.UsesQDUUAutostart() {
					collectQDUUSSHFacts(ctx, tr, res)
					sort.SliceStable(res.Facts, func(i, j int) bool { return res.Facts[i].Name < res.Facts[j].Name })
				}
				collectStockTuningInspect(ctx, tr, req, host, res)
			}
		}
	}

	// 4) Firmware gate.
	if res.Firmware == "" {
		res.Warnings = append(res.Warnings,
			"无法读取固件版本：请提供原厂管理员密码，或先固化 SSH 以便完整检测")
	}
	if res.Firmware != "" && !ztecfg.FirmwareSupported(res.Firmware, profile.FirmwareMin) {
		res.Warnings = append(res.Warnings,
			fmt.Sprintf("固件 %s 低于支持基线 %s", res.Firmware, firstNonEmpty(profile.FirmwareMin, ztecfg.FirmwareMin)))
	}
	if res.BadBlocks > MaxAllowedNANDBadBlocks {
		res.Warnings = append(res.Warnings, fmt.Sprintf("检测到 %d 个 NAND 坏块（超过安全阈值 %d，闪存健康异常）", res.BadBlocks, MaxAllowedNANDBadBlocks))
	} else if res.BadBlocks > 0 {
		res.Warnings = append(res.Warnings, fmt.Sprintf("检测到 %d 个 NAND 坏块（在 SPI-NAND 正常容差 ≤%d 内，不影响安装）", res.BadBlocks, MaxAllowedNANDBadBlocks))
	}
	open := 0
	for _, sw := range res.Switches {
		if sw.Open {
			open++
		}
	}
	res.SupportTier = profile.SupportTier()
	if !profile.SupportsPluginPlatform() {
		appendPluginPlatformNotice(res, profile)
	}
	if open > 0 {
		if profile.SupportsPluginPlatform() || profile.SupportsLitePlatform() {
			res.Warnings = append(res.Warnings, fmt.Sprintf("仍有 %d 项静默升级开关开启（一键固化 SSH 会关闭）", open))
		} else {
			res.Warnings = append(res.Warnings, fmt.Sprintf("仍有 %d 项静默升级开关开启（可在原厂后台关闭定时/自动升级）", open))
		}
	}

	if !res.WebOK || (res.ZTEPlus.Installed && !res.ZTEPlus.ConsoleOpen) {
		res.NetworkHints = detectNetworkHintsFunc(host)
	}

	Emit(emit, StepDone, TotalSteps, "检测完成", fmt.Sprintf("%d 条提示", len(res.Warnings)), LevelDone, 100)
	return res, nil
}

// PopulateInspectFromConfigBin enriches an InspectResult (when SSH is not yet
// authenticated) by reading the four silent-upgrade switches, TelnetCfg status,
// and PluginInfo presence from a local verified config.bin file without making
// any extra HTTP downloads against the router.
func PopulateInspectFromConfigBin(res *InspectResult, configBinPath, profileID string) bool {
	if res == nil || res.SSH.Authenticated || strings.TrimSpace(configBinPath) == "" {
		return false
	}
	blob, err := os.ReadFile(configBinPath)
	if err != nil || len(blob) <= 72 {
		return false
	}
	container, err := ztecfg.DecodeAuto(blob)
	if err != nil || len(container.XML) == 0 {
		return false
	}
	profile, err := resolveProfile(profileID)
	if err != nil {
		profile = ztecfg.DefaultProfiles()[0]
	}
	if isAutoProfileID(profileID) {
		hintID := ""
		defaultID := ztecfg.DefaultProfiles()[0].ID
		if res.ProfileID != "" && !strings.EqualFold(res.ProfileID, defaultID) {
			hintID = res.ProfileID
		}
		if matched, ok, _ := ResolveContainerProfile(hintID, container); ok {
			profile = matched
			res.ProfileID = matched.ID
			defaultDisplay := ztecfg.DefaultProfiles()[0].DisplayName
			if res.Model == "" || res.Model == defaultDisplay {
				res.Model = matched.DisplayName
			}
			reconcileFirmwareWarning(res, matched)
		}
	}
	res.SupportTier = profile.SupportTier()
	if !profile.SupportsPluginPlatform() {
		appendPluginPlatformNotice(res, profile)
	}
	collectConfigBinFacts(container.XML, profile, res)
	return true
}

func appendPluginPlatformNotice(res *InspectResult, profile ztecfg.DeviceProfile) {
	if res == nil || profile.SupportsPluginPlatform() {
		return
	}
	name := firstNonEmpty(profile.DisplayName, profile.Model, profile.ID)
	if profile.SupportsLitePlatform() {
		const marker = "Beta 轻量增强模式"
		for _, w := range res.Warnings {
			if strings.Contains(w, marker) {
				return
			}
		}
		if profile.StaticDropbearARM64 {
			res.Warnings = append(res.Warnings,
				fmt.Sprintf("%s为 Beta 轻量增强模式（ARM64）：支持持久公钥 SSH 与 ZTEPlus-Lite 轻量面板（加密 DoT DNS、通用域名过滤、IPv6 防逃逸、自定义 Hosts、WOL、单槽扩展插件/在线脚本与可选停用原厂 UU）；无 /Plugin 分区且受 /status 与 256 MiB 内存限制，不含 AI MCP 与原厂底层调优", name))
			return
		}
		res.Warnings = append(res.Warnings,
			fmt.Sprintf("%s为 Beta 轻量增强模式：支持持久公钥 SSH 与 ZTEPlus-Lite 轻量面板（加密 DoT DNS、通用域名过滤、IPv6 防逃逸、自定义 Hosts、WOL、单槽扩展插件/在线脚本与可选停用原厂 UU）；受 32 位软浮点与 256 MiB 内存限制，不含 AI MCP 与原厂底层调优", name))
		return
	}
	const marker = "仅支持 Tier 1 基础工具箱能力"
	for _, w := range res.Warnings {
		if strings.Contains(w, marker) {
			return
		}
	}
	res.Warnings = append(res.Warnings,
		fmt.Sprintf("%s 无原厂 /Plugin 分区与 PluginInfo 自启平台，%s（原厂配置冷备与校验、开关局域网 Telnet、导入纯净备份还原原厂）；不支持固化持久 SSH 与安装 ZTEPlus 控制台", name, marker))
}

func reconcileFirmwareWarning(res *InspectResult, profile ztecfg.DeviceProfile) {
	if res == nil || strings.TrimSpace(res.Firmware) == "" {
		return
	}
	filtered := make([]string, 0, len(res.Warnings))
	for _, w := range res.Warnings {
		if strings.Contains(w, "低于支持基线") {
			continue
		}
		filtered = append(filtered, w)
	}
	res.Warnings = filtered
	if !ztecfg.FirmwareSupported(res.Firmware, profile.FirmwareMin) {
		res.Warnings = append(res.Warnings,
			fmt.Sprintf("固件 %s 低于支持基线 %s", res.Firmware, firstNonEmpty(profile.FirmwareMin, ztecfg.FirmwareMin)))
	}
}

// collectConfigBinFacts populates silent-upgrade switches, TelnetCfg, and
// installed plugin presence directly from a decoded stock config.bin XML when
// SSH is not yet connected (so new devices immediately see the real router
// environment before taking any action).
func collectConfigBinFacts(xmlDoc []byte, profile ztecfg.DeviceProfile, res *InspectResult) {
	if len(res.Switches) == 0 {
		for _, sw := range allUpgradeSwitches() {
			val, ok := switchField(xmlDoc, sw[0], sw[1], sw[2])
			if !ok {
				continue
			}
			res.Switches = append(res.Switches, SwitchFact{
				Table: sw[0],
				Field: sw[2],
				Value: val,
				Open:  val != sw[3],
			})
		}
	}
	if tbl := extractXMLTable(xmlDoc, QDUUTable); tbl != "" {
		fields := parseDMFields(tbl)
		if profile.UsesQDUUAutostart() {
			if v := strings.TrimSpace(fields[QDUUEnableField]); v != "" {
				res.Facts = append(res.Facts, SSHFact{
					Name:  "QDCfg 自启（来自配置）",
					Value: QDUUEnableField + "=" + v,
					OK:    v == "1",
				})
			}
		} else if profile.SupportsLitePlatform() {
			if v := strings.TrimSpace(fields["OwdptsplugindEnable"]); v != "" {
				res.Facts = append(res.Facts, SSHFact{
					Name:  "QDCfg 自启（来自配置）",
					Value: "OwdptsplugindEnable=" + v,
					OK:    v == "1",
				})
			}
		}
	}
	if !res.Telnet.Known {
		if ts, err := ztecfg.InspectTelnetProfile(xmlDoc, profile); err == nil && ts.HasTelnetTable {
			res.Telnet.Known = true
			res.Telnet.LanEnabled = ts.LanEnabled
			if ts.LANAccessible() {
				res.Telnet.Enabled = true
			}
		}
	}
	if hasZTEPlus, hasSSH32, err := inspectConfigBinPlugins(xmlDoc); err == nil {
		if hasZTEPlus {
			res.ZTEPlus.Installed = true
		}
		if hasZTEPlus || hasSSH32 {
			var installed []string
			if hasZTEPlus {
				installed = append(installed, "zteplus")
			}
			if hasSSH32 {
				installed = append(installed, "ssh32")
			}
			res.Facts = append(res.Facts, SSHFact{
				Name:  "已检测插件（来自配置）",
				Value: strings.Join(installed, ", "),
				OK:    true,
			})
		}
	}
	if tbl := extractXMLTable(xmlDoc, "PluginInfo"); tbl != "" {
		if rows, err := parsePluginInfo(tbl); err == nil {
			recordThirdPartyPlugins(rows, res)
		}
	}
}

func thirdPartyPluginIDs(rows []PluginInfoRow) []string {
	known := map[string]bool{
		"zteplus": true,
		"ssh32":   true,
	}
	for _, stock := range StockPluginIDs {
		known[strings.ToLower(strings.TrimSpace(stock))] = true
	}
	seen := map[string]bool{}
	var others []string
	for _, row := range rows {
		id := strings.TrimSpace(firstNonEmpty(row.ID, row.Name))
		if id == "" {
			continue
		}
		low := strings.ToLower(id)
		if known[low] || seen[low] {
			continue
		}
		seen[low] = true
		others = append(others, id)
	}
	sort.Strings(others)
	return others
}

func recordThirdPartyPlugins(rows []PluginInfoRow, res *InspectResult) {
	others := thirdPartyPluginIDs(rows)
	if len(others) == 0 {
		return
	}
	res.ThirdPartyPlugins = others
	joined := strings.Join(others, ", ")
	res.Facts = append(res.Facts, SSHFact{
		Name:  "其他第三方插件",
		Value: joined,
		OK:    true,
		Note:  "本工具只读识别，不会修改或删除",
	})
	warn := fmt.Sprintf("检测到其他第三方插件自启项：%s（本工具不会修改或删除它们；如空间不足或端口冲突请自行排查）", joined)
	for _, existing := range res.Warnings {
		if existing == warn {
			return
		}
	}
	res.Warnings = append(res.Warnings, warn)
}

func collectSSHFactsForProfile(ctx context.Context, tr Transport, res *InspectResult, profile ztecfg.DeviceProfile) {
	addFact := func(name, value string, ok bool, note string) {
		res.Facts = append(res.Facts, SSHFact{Name: name, Value: value, OK: ok, Note: note})
	}

	// Firmware from /proc (authoritative when the web tags were unavailable).
	if out, _, code, err := tr.Run(ctx, "cat /proc/zte/verinfo/softVersion 2>/dev/null"); err == nil && code == 0 {
		if v := strings.TrimSpace(out); v != "" {
			res.Firmware = v
			addFact("固件", v, true, "")
		}
	}
	if res.Firmware == "" {
		if out, _, code, err := tr.Run(ctx, "cat /proc/zte/verinfo/othersoftVersion 2>/dev/null"); err == nil && code == 0 {
			if v := strings.TrimSpace(out); v != "" {
				res.Firmware = v
				addFact("固件", v, true, "othersoftVersion")
			}
		}
	}
	if out, _, code, err := tr.Run(ctx, "cat /proc/capability/boardtype 2>/dev/null"); err == nil && code == 0 {
		if v := strings.TrimSpace(out); v != "" {
			addFact("机型", v, true, "")
		}
	}

	// /Plugin free space.
	if free, err := dfBytes(ctx, tr, PluginRoot); err == nil {
		res.PluginFree = free
		addFact("/Plugin 剩余", humanBytes(free), free >= FlashFloorBytes, "")
	} else {
		addFact("/Plugin 剩余", "读取失败", false, safeErr(err))
	}

	// NAND bad blocks.
	if bad, verified, err := readNANDBadBlocks(ctx, tr); err != nil {
		res.BadBlocks = -1
		addFact("NAND 坏块", "读取失败", false, safeErr(err))
	} else if !verified {
		res.BadBlocks = -1
		addFact("NAND 坏块", "无法确认（sysfs 不可读）", false, "未能读取任何 /sys/class/mtd/mtd*/bad_blocks 文件")
		res.Warnings = append(res.Warnings, "未能读取任何 MTD NAND 坏块计数（/sys/class/mtd 不可读），无法确认坏块为 0")
	} else {
		res.BadBlocks = bad
		if bad == 0 {
			addFact("NAND 坏块", "0", true, "")
		} else if bad <= MaxAllowedNANDBadBlocks {
			addFact("NAND 坏块", fmt.Sprintf("%d（正常容差内）", bad), true, fmt.Sprintf("SPI-NAND 出厂允许少量坏块（≤%d），系统会自动跳过", MaxAllowedNANDBadBlocks))
		} else {
			addFact("NAND 坏块", strconv.Itoa(bad), false, fmt.Sprintf("超过安全阈值 %d，建议先评估闪存健康状况", MaxAllowedNANDBadBlocks))
		}
	}

	// Silent-upgrade switches.
	switches, readErr := readUpgradeSwitches(ctx, tr)
	if readErr != nil {
		res.Warnings = append(res.Warnings, "静默升级开关读取不完整："+safeErr(readErr))
	}
	for _, sw := range allUpgradeSwitches() {
		if value, ok := switches[sw[0]+"."+sw[2]]; ok {
			res.Switches = append(res.Switches, SwitchFact{Table: sw[0], Field: sw[2], Value: value, Open: value != sw[3]})
		}
	}

	telnetTable := profile.TelnetTableName()
	if out, _, code, err := tr.Run(ctx, "sendcmd 1 DB p "+telnetTable+" 2>/dev/null"); err == nil && code == 0 {
		fields := parseDMFields(out)
		res.Telnet.Known = true
		res.Telnet.LanEnabled = fields["Lan_Enable"] == "1"
		if fields["TS_Enable"] == "1" {
			res.Telnet.Enabled = true
		}
		addFact(telnetTable, fmt.Sprintf("TS_Enable=%s Lan_Enable=%s Wan_Enable=%s",
			firstNonEmpty(fields["TS_Enable"], "?"),
			firstNonEmpty(fields["Lan_Enable"], "?"),
			firstNonEmpty(fields["Wan_Enable"], "?")), true, "")
	}

	// ZTEPlus install state.
	if out, _, code, err := tr.Run(ctx, "test -e "+PkgDir+" && echo yes || echo no"); err == nil && code == 0 {
		res.ZTEPlus.Installed = strings.TrimSpace(out) == "yes"
	}
	if res.ZTEPlus.Installed {
		var (
			rec    *installRecord
			recErr error
		)
		if profile.UsesQDUUAutostart() {
			rec, recErr = readRemoteInstallRecordLite(ctx, tr)
		} else {
			rec, recErr = readRemoteInstallRecord(ctx, tr)
		}
		if recErr == nil && rec != nil {
			res.ZTEPlus.Version = strings.TrimSpace(rec.Version)
		}
	}
	if !profile.UsesQDUUAutostart() {
		if rows, err := readPluginInfoRows(ctx, tr); err == nil {
			res.ZTEPlus.PluginInfoKnown = true
			res.ZTEPlus.PluginInfoRow = -1
			for _, row := range rows {
				if row.ID == "zteplus" || row.Name == "zteplus" {
					res.ZTEPlus.PluginInfoRow = row.Row
				}
			}
			addFact("PluginInfo 行数", strconv.Itoa(len(rows)), true, "")
			recordThirdPartyPlugins(rows, res)
		} else {
			res.ZTEPlus.PluginInfoReadFailed = true
			addFact("PluginInfo 行数", "读取失败", false, safeErr(err))
		}

		// Running processes of interest.
		if out, _, code, err := tr.Run(ctx, "ps 2>/dev/null | "+BusyBox+" grep -E 'zteplus|dropbear' | "+BusyBox+" grep -v grep"); err == nil && code == 0 {
			n := len(nonEmptyLines(out))
			addFact("相关进程", strconv.Itoa(n), true, "")
		}
	}

	sort.SliceStable(res.Facts, func(i, j int) bool { return res.Facts[i].Name < res.Facts[j].Name })
}

func nonEmptyLines(s string) []string {
	var out []string
	for _, line := range strings.Split(s, "\n") {
		if strings.TrimSpace(line) != "" {
			out = append(out, line)
		}
	}
	return out
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

func safeErr(err error) string {
	if err == nil {
		return ""
	}
	return Redact(err.Error())
}

// dialOK reports whether host:port accepts a TCP connection.
func dialOK(ctx context.Context, host string, port int, timeout time.Duration) bool {
	d := net.Dialer{Timeout: timeout}
	c, err := d.DialContext(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(port)))
	if err != nil {
		return false
	}
	_ = c.Close()
	return true
}

// dfBytes parses BusyBox `df -k` free space for a mount point.
func dfBytes(ctx context.Context, tr Transport, path string) (int64, error) {
	out, _, code, err := tr.Run(ctx, fmt.Sprintf("df -k %s 2>/dev/null", shellQuote(path)))
	if err != nil {
		return 0, err
	}
	if code != 0 {
		return 0, fmt.Errorf("df failed (rc=%d)", code)
	}
	lines := nonEmptyLines(out)
	for i := len(lines) - 1; i >= 0; i-- {
		fields := strings.Fields(lines[i])
		if len(fields) < 5 {
			continue
		}
		// BusyBox: [Filesystem] 1K-blocks Used Available Use% Mounted-on
		// Indexing from the right handles wrapped long filesystem paths where
		// the continuation line has 5 fields (1K-blocks..Mounted-on).
		if n, convErr := strconv.ParseInt(fields[len(fields)-3], 10, 64); convErr == nil {
			return n * 1024, nil
		}
	}
	return 0, fmt.Errorf("cannot parse df output: %q", truncate(strings.TrimSpace(out), 160))
}

// readNANDBadBlocks sums every readable non-overlapping MTD bad-block counter
// and also reports whether at least one sysfs counter file was actually
// readable.
//
// ZTE routers expose mtd0 as "whole flash" / "Whole flash" covering mtd1..mtdN.
// Including mtd0 alongside child partitions double-counts every bad block, so
// whole-flash aggregate entries are tracked separately and only used as a
// fallback when no child MTD partitions are readable.
//
// Real routers emit "<sum> <readable_count>". When readable_count is 0,
// verified is false so unreadable sysfs is never silently treated as 0 bad
// blocks. Single-integer outputs (e.g. "0") from legacy mock transports remain
// accepted with verified=true.
func readNANDBadBlocks(ctx context.Context, tr Transport) (int, bool, error) {
	const cmd = `n=0; c=0; w=0; wc=0; for f in /sys/class/mtd/mtd*/bad_blocks; do ` +
		`[ -r "$f" ] || continue; v=$(cat "$f" 2>/dev/null) || continue; ` +
		`case "$v" in ''|*[!0-9]*) continue;; esac; ` +
		`d=${f%/bad_blocks}; nm=$(cat "$d/name" 2>/dev/null | tr 'A-Z' 'a-z' || true); ` +
		`case "$nm" in "whole flash"|"full flash"|all|spi-nand|spinand) w=$((w + v)); wc=$((wc + 1)); continue;; esac; ` +
		`n=$((n + v)); c=$((c + 1)); done; ` +
		`if [ "$c" -gt 0 ]; then echo "$n $c"; else echo "$w $wc"; fi`
	out, _, code, err := tr.Run(ctx, cmd)
	if err != nil {
		return 0, false, err
	}
	if code != 0 {
		return 0, false, fmt.Errorf("bad block scan failed (rc=%d)", code)
	}
	lines := nonEmptyLines(out)
	if len(lines) == 0 {
		return 0, false, errors.New("bad block scan returned no output")
	}
	lastLine := strings.TrimSpace(lines[len(lines)-1])
	fields := strings.Fields(lastLine)
	if len(fields) == 0 {
		return 0, false, errors.New("bad block scan returned no output")
	}
	n, convErr := strconv.Atoi(fields[0])
	if convErr != nil {
		return 0, false, fmt.Errorf("cannot parse the bad block count: %q", lastLine)
	}
	if len(fields) >= 2 {
		count, countErr := strconv.Atoi(fields[1])
		if countErr != nil {
			return 0, false, fmt.Errorf("cannot parse the bad block file count: %q", lastLine)
		}
		if count <= 0 {
			return 0, false, nil
		}
	}
	return n, true, nil
}

// badBlocks sums every MTD bad-block counter, failing closed when no sysfs
// counter files were readable.
func badBlocks(ctx context.Context, tr Transport) (int, error) {
	bad, verified, err := readNANDBadBlocks(ctx, tr)
	if err != nil {
		return 0, err
	}
	if !verified {
		return 0, errors.New("no readable MTD bad_blocks counters in /sys/class/mtd")
	}
	return bad, nil
}

// Read each table independently so a later successful command cannot mask a failure.
func readUpgradeSwitches(ctx context.Context, tr Transport) (map[string]string, error) {
	result := map[string]string{}
	for _, table := range []string{"CloudServer", "TimeUpgrade", "Upgrade"} {
		out, _, code, err := tr.Run(ctx, "sendcmd 1 DB p "+table+" 2>/dev/null")
		if err != nil {
			return result, fmt.Errorf("读取 %s 失败: %w", table, err)
		}
		if code != 0 {
			return result, fmt.Errorf("读取 %s 失败（rc=%d）", table, code)
		}
		for _, sw := range allUpgradeSwitches() {
			if sw[0] != table {
				continue
			}
			val, ok := switchField([]byte(out), sw[0], sw[1], sw[2])
			if ok {
				result[table+"."+sw[2]] = val
			}
		}
	}
	for _, sw := range UpgradeSwitches {
		key := sw[0] + "." + sw[2]
		if _, ok := result[key]; !ok {
			return result, fmt.Errorf("未能完整读取必需升级开关 %s（行 %s），拒绝写入", key, sw[1])
		}
	}
	return result, nil
}

var switchRowRE = regexp.MustCompile(`(?s)<Row\s+No="(\d+)"[^>]*>.*?</Row>`)

func switchField(doc []byte, table, rowNo, field string) (string, bool) {
	tbl := extractXMLTable(doc, table)
	var value string
	for _, row := range switchRowRE.FindAllStringSubmatch(tbl, -1) {
		if row[1] != rowNo {
			continue
		}
		for _, tag := range dmTagRE.FindAllString(row[0], -1) {
			name := xmlNameAttr.FindStringSubmatch(tag)
			if name == nil || name[1] != field {
				continue
			}
			val := xmlValAttr.FindStringSubmatch(tag)
			if value != "" || val == nil || !isSafeSwitchValue(val[1]) {
				return "", false
			}
			value = val[1]
		}
	}
	return value, value != ""
}

func verifyUpgradeSwitches(ctx context.Context, tr Transport, want map[string]string) error {
	got, err := readUpgradeSwitches(ctx, tr)
	if err != nil {
		return fmt.Errorf("升级开关回读失败: %w", err)
	}
	for k, v := range want {
		if got[k] != v {
			return fmt.Errorf("升级开关 %s 回读与目标值不一致", k)
		}
	}
	return nil
}

// humanBytes renders a byte count for display.
func humanBytes(n int64) string {
	switch {
	case n < 1024:
		return fmt.Sprintf("%d B", n)
	case n < MiB:
		return fmt.Sprintf("%.1f KiB", float64(n)/1024)
	default:
		return fmt.Sprintf("%.2f MiB", float64(n)/float64(MiB))
	}
}

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}
