package localui

import (
	"errors"
	"fmt"
	"regexp"
	"runtime"
	"strings"
	"time"
	"unicode/utf8"

	"zteplus-companion/core/sshclient"
	"zteplus-companion/core/workflow"
	"zteplus-companion/core/ztecfg"
)

// DiagnosticInspectSummary is a redacted view of the most recent router probe.
type DiagnosticInspectSummary struct {
	ProfileID        string   `json:"profile_id,omitempty"`
	SupportTier      string   `json:"support_tier,omitempty"`
	Model            string   `json:"model,omitempty"`
	Firmware         string   `json:"firmware,omitempty"`
	WebOK            bool     `json:"web_ok"`
	WebErrorSummary  string   `json:"web_error_summary,omitempty"`
	TelnetPortOpen   bool     `json:"telnet_port_open"`
	SSHOpen          bool     `json:"ssh_open"`
	SSHAuthOK        bool     `json:"ssh_auth_ok"`
	SSHHostKeyPinned bool     `json:"ssh_host_key_pinned"`
	ZTEPlusInstalled bool     `json:"zteplus_installed"`
	ZTEPlusConsole   bool     `json:"zteplus_console_open"`
	ZTEPlusVersion   string   `json:"zteplus_version,omitempty"`
	PluginFreeBytes  int64    `json:"plugin_free_bytes,omitempty"`
	NANDBadBlocks    int      `json:"nand_bad_blocks,omitempty"`
	EnvironmentFlags []string `json:"environment_flags,omitempty"`
}

// DiagnosticConfigSummary exposes only safe operational toggles (never hosts,
// paths, passwords, or backup contents).
type DiagnosticConfigSummary struct {
	MirrorMode     string `json:"mirror_mode,omitempty"`
	ProfilePinned  bool   `json:"profile_pinned,omitempty"`
	BackupRecorded bool   `json:"backup_recorded,omitempty"`
	SSHKeyReady    bool   `json:"ssh_key_ready,omitempty"`
}

// DiagnosticOperationSummary is a strictly redacted summary of a workflow run.
type DiagnosticOperationSummary struct {
	Action       string   `json:"action"`
	Outcome      string   `json:"outcome"` // running | ok | error
	StartedAt    string   `json:"started_at,omitempty"`
	FinishedAt   string   `json:"finished_at,omitempty"`
	DurationMS   int64    `json:"duration_ms,omitempty"`
	LastStep     string   `json:"last_step,omitempty"`
	ErrorCode    string   `json:"error_code,omitempty"`
	ErrorSummary string   `json:"error_summary,omitempty"`
	Trail        []string `json:"trail,omitempty"`
}

// DiagnosticReport is a strictly redacted troubleshooting snapshot suitable for
// pasting into GitHub Issues or device-adaptation reports.
type DiagnosticReport struct {
	GeneratedAt   string                      `json:"generated_at"`
	ToolVersion   string                      `json:"tool_version"`
	OS            string                      `json:"os"`
	Arch          string                      `json:"arch"`
	Platform      string                      `json:"platform"`
	StorageMode   string                      `json:"storage_mode"`
	Config        *DiagnosticConfigSummary    `json:"config,omitempty"`
	Inspect       *DiagnosticInspectSummary   `json:"inspect,omitempty"`
	LastOperation *DiagnosticOperationSummary `json:"last_operation,omitempty"`
	LastFailure   *DiagnosticOperationSummary `json:"last_failure,omitempty"`
	Markdown      string                      `json:"markdown"`
}

// Public reports never open a backup or include raw network/gateway/path strings.
// The display model comes from the built-in profile, not a free-form name from the network.
var (
	diagnosticFirmware = regexp.MustCompile(`^V[0-9]{1,3}(\.[0-9]{1,6}){2,5}(B[0-9]{1,5})?(\.[0-9]{1,6})?$`)
	diagnosticVersion  = regexp.MustCompile(`^v?[0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4}(-(rc|beta|alpha)(\.[0-9]{1,4})?)?$`)

	diagURLCredRe         = regexp.MustCompile(`(?i)(https?://)[^/\s@]+@`)
	diagURLQueryFragRe    = regexp.MustCompile(`(?i)(https?://[^\s"'` + "`" + `?#]+)([?#][^\s"'` + "`" + `]*?)([,;)\]]*(?:[\s"'` + "`" + `]|$))`)
	diagIPv4Re            = regexp.MustCompile(`(^|[^0-9A-Za-z.])((?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3})(?:/\d{1,2})?(:\d{1,5})?($|[^0-9A-Za-z.])`)
	diagIPv6Re            = regexp.MustCompile(`(?i)\[?(?:[0-9a-f]{0,4}:){2,7}[0-9a-f]{0,4}\]?(?:/\d{1,3})?`)
	diagMACRe             = regexp.MustCompile(`(?i)\b(?:[0-9a-f]{2}[:-]){5}[0-9a-f]{2}\b`)
	diagSHA256FPRe        = regexp.MustCompile(`SHA256:[A-Za-z0-9+/=_-]{12,}`)
	diagLongHexRe         = regexp.MustCompile(`(?i)\b[0-9a-f]{32,}\b`)
	diagQuotedWinPathRe   = regexp.MustCompile(`"[A-Za-z]:\\[^"]*"|'[A-Za-z]:\\[^']*'|` + "`" + `[A-Za-z]:\\[^` + "`" + `]*` + "`")
	diagQuotedLocalPathRe = regexp.MustCompile(`"/(?:Users|home|var/folders|var/mobile|private/var|data/user|data/data|storage/emulated|sdcard|mnt|tmp/Test)[^"]*"|'/(?:Users|home|var/folders|var/mobile|private/var|data/user|data/data|storage/emulated|sdcard|mnt|tmp/Test)[^']*'|` + "`" + `/(?:Users|home|var/folders|var/mobile|private/var|data/user|data/data|storage/emulated|sdcard|mnt|tmp/Test)[^` + "`" + `]*` + "`")
	diagWinPathRe         = regexp.MustCompile(`[A-Za-z]:\\[^\s"'` + "`" + `,;)\]]+`)
	diagLocalPathRe       = regexp.MustCompile(`/(?:Users|home|var/folders|var/mobile|private/var|data/user|data/data|storage/emulated|sdcard|mnt|tmp/Test)(?:Application Support/|[^\s"'` + "`" + `,;)\]])*`)
	diagSpacesRe          = regexp.MustCompile(`\s+`)
)

const (
	maxDiagnosticSummaryRunes = 240
	maxDiagnosticTrailItems   = 10
	maxDiagnosticTrailRunes   = 140
)

type diagnosticBuildInput struct {
	ToolVersion, Platform string
	Config                *DiagnosticConfigSummary
	LastInspect           *workflow.InspectResult
	LastOperation         *DiagnosticOperationSummary
	LastFailure           *DiagnosticOperationSummary
}

func cloneDiagnosticOp(op *DiagnosticOperationSummary) *DiagnosticOperationSummary {
	if op == nil {
		return nil
	}
	cp := *op
	if len(op.Trail) > 0 {
		cp.Trail = append([]string(nil), op.Trail...)
	}
	return &cp
}

func normalizeDiagnosticAction(action string) string {
	switch strings.TrimSpace(action) {
	case "connect", "inspect", "backup", "telnet-on", "telnet-off",
		"ssh", "install", "restore-standard", "restore-full",
		"upgrade-lock", "panel-password", "plugin-rescue",
		"stock-authorize", "stock-rollback", "tool-update":
		return strings.TrimSpace(action)
	default:
		return "unknown"
	}
}

func normalizeDiagnosticMirrorMode(mode string) string {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "auto", "mirror", "direct":
		return strings.ToLower(strings.TrimSpace(mode))
	default:
		return "auto"
	}
}

// sanitizeDiagnosticText strips secrets, IPs, MACs, fingerprints, long hex
// tokens, and local host filesystem paths so troubleshooting text can be pasted
// publicly without exposing sensitive personal or router data.
func sanitizeDiagnosticText(raw string) string {
	s := strings.TrimSpace(workflow.Redact(raw))
	if s == "" {
		return ""
	}
	s = diagURLCredRe.ReplaceAllString(s, "${1}<cred>@")
	s = diagURLQueryFragRe.ReplaceAllStringFunc(s, func(match string) string {
		sub := diagURLQueryFragRe.FindStringSubmatch(match)
		if len(sub) < 4 {
			return match
		}
		sep := "?"
		if strings.HasPrefix(sub[2], "#") {
			sep = "#"
		}
		return sub[1] + sep + "<redacted>" + sub[3]
	})
	s = diagSHA256FPRe.ReplaceAllString(s, "<fingerprint>")
	s = diagMACRe.ReplaceAllString(s, "<mac>")
	replaceQuotedPath := func(match string) string {
		if len(match) < 2 {
			return "<path>"
		}
		q := match[:1]
		return q + "<path>" + q
	}
	s = diagQuotedWinPathRe.ReplaceAllStringFunc(s, replaceQuotedPath)
	s = diagQuotedLocalPathRe.ReplaceAllStringFunc(s, replaceQuotedPath)
	s = diagWinPathRe.ReplaceAllString(s, "<path>")
	s = diagLocalPathRe.ReplaceAllString(s, "<path>")
	s = diagIPv4Re.ReplaceAllStringFunc(s, func(match string) string {
		sub := diagIPv4Re.FindStringSubmatch(match)
		if len(sub) < 5 {
			return match
		}
		prefix, port, suffix := sub[1], sub[3], sub[4]
		return prefix + "<ip>" + port + suffix
	})
	s = diagIPv6Re.ReplaceAllStringFunc(s, func(match string) string {
		// Require at least one "::" or 3 colons so timestamps like 12:34:56 stay intact.
		if !strings.Contains(match, "::") && strings.Count(match, ":") < 3 {
			return match
		}
		return "<ip>"
	})
	s = diagLongHexRe.ReplaceAllString(s, "<hex>")
	s = diagSpacesRe.ReplaceAllString(s, " ")
	s = strings.TrimSpace(s)
	return truncateRunes(s, maxDiagnosticSummaryRunes)
}

func truncateRunes(s string, maxRunes int) string {
	if maxRunes <= 0 || utf8.RuneCountInString(s) <= maxRunes {
		return s
	}
	runes := []rune(s)
	return string(runes[:maxRunes-1]) + "…"
}

func classifyDiagnosticError(err error) string {
	if err == nil {
		return ""
	}
	if errors.Is(err, sshclient.ErrHostKeyChanged) {
		return "host_key_changed"
	}
	if errors.Is(err, workflow.ErrStockUUConflict) {
		return "stock_uu_conflict"
	}
	if errors.Is(err, workflow.ErrBackupRequired) {
		return "backup_required"
	}
	if isCloudDownloadErr(err) {
		return "cloud_download_failed"
	}
	msg := strings.ToLower(err.Error())
	switch {
	case strings.Contains(msg, "坏块"):
		return "nand_bad_blocks"
	case strings.Contains(msg, "下载") || strings.Contains(msg, "manifest") || strings.Contains(msg, "镜像") || strings.Contains(msg, "release"):
		return "cloud_download_failed"
	case strings.Contains(msg, "software caused connection abort") || strings.Contains(msg, "connection reset by peer") || strings.Contains(msg, "broken pipe"):
		if strings.Contains(msg, "telnet") {
			return "telnet_connection_aborted"
		}
		if strings.Contains(msg, "ssh") {
			return "ssh_connection_aborted"
		}
		return "connection_aborted"
	case strings.Contains(msg, "context canceled") || strings.Contains(msg, "context deadline exceeded") || strings.Contains(msg, "i/o timeout") || strings.Contains(msg, "超时"):
		if strings.Contains(msg, "telnet") {
			return "telnet_unreachable"
		}
		if strings.Contains(msg, "ssh") {
			return "ssh_unreachable"
		}
		if strings.Contains(msg, "重启") || strings.Contains(msg, "reboot") {
			return "reboot_wait_timeout"
		}
		return "canceled_or_timeout"
	case strings.Contains(msg, "telnet"):
		if strings.Contains(msg, "password") || strings.Contains(msg, "login") || strings.Contains(msg, "密码") || strings.Contains(msg, "登录") || strings.Contains(msg, "incorrect") || strings.Contains(msg, "auth") {
			return "telnet_auth_failed"
		}
		return "telnet_unreachable"
	case strings.Contains(msg, "ssh") && (strings.Contains(msg, "auth") || strings.Contains(msg, "unable to authenticate") || strings.Contains(msg, "公钥") || strings.Contains(msg, "登录") || strings.Contains(msg, "handshake")):
		return "ssh_auth_failed"
	case strings.Contains(msg, "原厂管理员密码") || strings.Contains(msg, "web 登录") || strings.Contains(msg, "密码错误") || strings.Contains(msg, "webclient: login"):
		return "web_auth_failed"
	case strings.Contains(msg, "原厂后台") || strings.Contains(msg, "设备暂未连通") || strings.Contains(msg, "connection refused") || strings.Contains(msg, "no route to host") || strings.Contains(msg, "network is unreachable"):
		return "web_unreachable"
	case strings.Contains(msg, "空间不足") || strings.Contains(msg, "enospc") || strings.Contains(msg, "底线") || strings.Contains(msg, "tmpfs"):
		return "flash_or_ram_space_low"
	case strings.Contains(msg, "冷备") || strings.Contains(msg, "config.bin") || strings.Contains(msg, "往返校验"):
		return "backup_failed"
	case strings.Contains(msg, "桥接") || strings.Contains(msg, "slave") || strings.Contains(msg, "ap 模式"):
		return "bridge_or_slave_mode"
	case strings.Contains(msg, "机型档案") || strings.Contains(msg, "不符") || strings.Contains(msg, "unsupported"):
		return "profile_or_firmware_mismatch"
	case strings.Contains(msg, "rc=") || strings.Contains(msg, "exit"):
		return "remote_command_failed"
	default:
		return "other"
	}
}

// classifyEnvironmentFlags extracts strictly whitelisted diagnostic flag enums
// from InspectResult without ever copying raw network hints or warning text.
func classifyEnvironmentFlags(ins *workflow.InspectResult) []string {
	if ins == nil {
		return nil
	}
	seen := map[string]bool{}
	var flags []string
	add := func(flag string) {
		if !seen[flag] {
			seen[flag] = true
			flags = append(flags, flag)
		}
	}
	for _, h := range ins.NetworkHints {
		low := strings.ToLower(h)
		switch {
		case strings.Contains(low, "代理变量") || strings.Contains(low, "http_proxy"):
			add("proxy_env_detected")
		case strings.Contains(low, "vpn/tun") || strings.Contains(low, "虚拟网卡"):
			add("vpn_tun_active")
		case strings.Contains(low, "不在同一局域网网段"):
			add("subnet_mismatch")
		case strings.Contains(low, "未检测到活跃的局域网 ipv4") || strings.Contains(low, "未连入局域网"):
			add("no_active_ipv4")
		}
	}
	for _, w := range ins.Warnings {
		low := strings.ToLower(w)
		switch {
		case strings.Contains(low, "桥接") || strings.Contains(low, "slave"):
			add("bridge_or_mesh_slave")
		case strings.Contains(low, "非 zteplus 的原厂") || strings.Contains(low, "uuplugin"):
			add("foreign_autostart_hook")
		case strings.Contains(low, "固件") && (strings.Contains(low, "过低") || strings.Contains(low, "不支持") || strings.Contains(low, "低于")):
			add("firmware_unsupported")
		case strings.Contains(low, "空间") && (strings.Contains(low, "不足") || strings.Contains(low, "低于")):
			add("flash_space_low")
		}
	}
	if ins.Telnet.Enabled && !ins.SSH.Open {
		add("telnet_open_without_ssh")
	}
	if ins.PluginFree > 0 && ins.PluginFree < workflow.FlashFloorBytes {
		add("flash_space_low")
	}
	if ins.BadBlocks > 0 {
		add("nand_bad_blocks_present")
	}
	return flags
}

func buildDiagnosticReport(in diagnosticBuildInput) DiagnosticReport {
	rep := DiagnosticReport{
		GeneratedAt: time.Now().UTC().Format(time.RFC3339),
		OS:          runtime.GOOS,
		Arch:        runtime.GOARCH,
		Platform:    runtime.GOOS,
		StorageMode: StorageMode(in.Platform),
	}
	if isMobilePlatform(in.Platform) {
		rep.Platform = strings.ToLower(strings.TrimSpace(in.Platform))
	}
	if diagnosticVersion.MatchString(in.ToolVersion) {
		rep.ToolVersion = in.ToolVersion
	} else {
		rep.ToolVersion = "dev"
	}
	if in.Config != nil {
		cp := *in.Config
		cp.MirrorMode = normalizeDiagnosticMirrorMode(cp.MirrorMode)
		rep.Config = &cp
	}
	if ins := in.LastInspect; ins != nil {
		out := &DiagnosticInspectSummary{
			WebOK:            ins.WebOK,
			TelnetPortOpen:   ins.Telnet.Enabled,
			SSHOpen:          ins.SSH.Open,
			SSHAuthOK:        ins.SSH.Authenticated,
			SSHHostKeyPinned: ins.SSH.HostKeyFingerprint != "",
			ZTEPlusInstalled: ins.ZTEPlus.Installed,
			ZTEPlusConsole:   ins.ZTEPlus.ConsoleOpen,
			PluginFreeBytes:  ins.PluginFree,
			NANDBadBlocks:    ins.BadBlocks,
			EnvironmentFlags: classifyEnvironmentFlags(ins),
		}
		if !ins.WebOK && strings.TrimSpace(ins.WebDetail) != "" {
			out.WebErrorSummary = sanitizeDiagnosticText(ins.WebDetail)
		}
		if p, ok := ztecfg.ProfileByID(ins.ProfileID); ok {
			out.ProfileID = p.ID
			out.SupportTier = p.Capabilities().Tier
			out.Model = p.Model
		}
		if diagnosticFirmware.MatchString(ins.Firmware) {
			out.Firmware = ins.Firmware
		}
		if diagnosticVersion.MatchString(ins.ZTEPlus.Version) {
			out.ZTEPlusVersion = ins.ZTEPlus.Version
		}
		rep.Inspect = out
	}
	if in.LastOperation != nil {
		rep.LastOperation = sanitizeDiagnosticOp(in.LastOperation)
	}
	if in.LastFailure != nil {
		rep.LastFailure = sanitizeDiagnosticOp(in.LastFailure)
	}
	rep.Markdown = renderDiagnosticMarkdown(rep)
	return rep
}

func sanitizeDiagnosticOp(in *DiagnosticOperationSummary) *DiagnosticOperationSummary {
	if in == nil {
		return nil
	}
	out := &DiagnosticOperationSummary{
		Action:       normalizeDiagnosticAction(in.Action),
		Outcome:      in.Outcome,
		StartedAt:    in.StartedAt,
		FinishedAt:   in.FinishedAt,
		DurationMS:   max(0, in.DurationMS),
		LastStep:     truncateRunes(sanitizeDiagnosticText(in.LastStep), maxDiagnosticTrailRunes),
		ErrorCode:    strings.TrimSpace(in.ErrorCode),
		ErrorSummary: sanitizeDiagnosticText(in.ErrorSummary),
	}
	switch out.Outcome {
	case "running", "ok", "error":
	default:
		out.Outcome = "unknown"
	}
	if len(in.Trail) > 0 {
		start := 0
		if len(in.Trail) > maxDiagnosticTrailItems {
			start = len(in.Trail) - maxDiagnosticTrailItems
		}
		out.Trail = make([]string, 0, len(in.Trail)-start)
		for _, item := range in.Trail[start:] {
			clean := truncateRunes(sanitizeDiagnosticText(item), maxDiagnosticTrailRunes)
			if clean != "" {
				out.Trail = append(out.Trail, clean)
			}
		}
	}
	return out
}

func formatDiagDuration(ms int64) string {
	if ms < 1000 {
		return fmt.Sprintf("%dms", ms)
	}
	return fmt.Sprintf("%.1fs", float64(ms)/1000.0)
}

func writeOpMarkdown(b *strings.Builder, heading string, op *DiagnosticOperationSummary) {
	if op == nil {
		return
	}
	b.WriteString("\n#### " + heading + "\n")
	fmt.Fprintf(b, "- **操作 / 结果**：`%s` / `%s`（耗时 `%s`）\n", op.Action, op.Outcome, formatDiagDuration(op.DurationMS))
	if op.LastStep != "" {
		fmt.Fprintf(b, "- **最后步骤**：`%s`\n", op.LastStep)
	}
	if op.ErrorCode != "" {
		fmt.Fprintf(b, "- **错误分类**：`%s`\n", op.ErrorCode)
	}
	if op.ErrorSummary != "" {
		fmt.Fprintf(b, "- **脱敏摘要**：`%s`\n", op.ErrorSummary)
	}
	if len(op.Trail) > 0 {
		b.WriteString("- **步骤轨迹**：\n")
		for _, line := range op.Trail {
			fmt.Fprintf(b, "  - `%s`\n", line)
		}
	}
}

func renderDiagnosticMarkdown(rep DiagnosticReport) string {
	var b strings.Builder
	b.WriteString("### ZTEPlus 工具箱脱敏排障报告\n\n")
	fmt.Fprintf(&b, "- **生成时间 (UTC)**：%s\n", rep.GeneratedAt)
	fmt.Fprintf(&b, "- **工具版本**：`zteplus-tool %s` (%s/%s, platform=%s, storage=%s)\n",
		rep.ToolVersion, rep.OS, rep.Arch, rep.Platform, rep.StorageMode)
	if cfg := rep.Config; cfg != nil {
		fmt.Fprintf(&b, "- **运行配置**：下载加速=`%s`, 锁定机型=%v, 本机冷备记录=%v, 本机 SSH 密钥=%v\n",
			cfg.MirrorMode, cfg.ProfilePinned, cfg.BackupRecorded, cfg.SSHKeyReady)
	}
	if rep.Inspect != nil {
		ins := rep.Inspect
		b.WriteString("\n#### 最近一次路由器检测\n")
		fmt.Fprintf(&b, "- **档案**：`%s`\n", firstNonEmpty(ins.ProfileID, "auto"))
		if ins.SupportTier != "" {
			fmt.Fprintf(&b, "- **支持层级**：`%s`\n", ins.SupportTier)
		}
		fmt.Fprintf(&b, "- **机型 / 固件**：%s / `%s`\n",
			firstNonEmpty(ins.Model, "未知"), firstNonEmpty(ins.Firmware, "未知"))
		fmt.Fprintf(&b, "- **通道状态**：原厂 Web=%v, Telnet=%v, SSH 端口=%v (已登录=%v)\n",
			ins.WebOK, ins.TelnetPortOpen, ins.SSHOpen, ins.SSHAuthOK)
		if ins.WebErrorSummary != "" {
			fmt.Fprintf(&b, "- **原厂 Web 异常摘要**：`%s`\n", ins.WebErrorSummary)
		}
		fmt.Fprintf(&b, "- **ZTEPlus 状态**：已安装=%v, 控制台在线=%v, 版本=`%s`\n",
			ins.ZTEPlusInstalled, ins.ZTEPlusConsole, firstNonEmpty(ins.ZTEPlusVersion, "-"))
		if ins.PluginFreeBytes > 0 {
			fmt.Fprintf(&b, "- **/Plugin 剩余空间 / NAND 坏块**：%.2f MiB / %d\n",
				float64(ins.PluginFreeBytes)/(1024*1024), ins.NANDBadBlocks)
		}
		if len(ins.EnvironmentFlags) > 0 {
			fmt.Fprintf(&b, "- **环境标记**：`%s`\n", strings.Join(ins.EnvironmentFlags, "`, `"))
		}
	}
	sameAsFailure := rep.LastOperation != nil && rep.LastFailure != nil &&
		rep.LastOperation.Outcome == "error" && rep.LastOperation.StartedAt == rep.LastFailure.StartedAt &&
		rep.LastOperation.Action == rep.LastFailure.Action
	if rep.LastOperation != nil && !sameAsFailure {
		writeOpMarkdown(&b, "最近一次操作", rep.LastOperation)
	}
	if rep.LastFailure != nil {
		writeOpMarkdown(&b, "最近一次失败任务（脱敏）", rep.LastFailure)
	}
	b.WriteString("\n> 仅供人工预览与反馈；已自动抹除 IP、MAC、主机指纹、本机路径、备份内容、密码与密钥。\n")
	return b.String()
}
