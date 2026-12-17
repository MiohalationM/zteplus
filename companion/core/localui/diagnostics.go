package localui

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"

	"zteplus-companion/core/workflow"
)

// DiagnosticBackupSummary counts local backups without exposing file contents.
type DiagnosticBackupSummary struct {
	Total           int    `json:"total"`
	CleanStockCount int    `json:"clean_stock_count"`
	SnapshotCount   int    `json:"snapshot_count"`
	LatestCreatedAt string `json:"latest_created_at,omitempty"`
	LatestModel     string `json:"latest_model,omitempty"`
	LatestFirmware  string `json:"latest_firmware,omitempty"`
}

// DiagnosticInspectSummary is a redacted view of the most recent router probe.
type DiagnosticInspectSummary struct {
	Host             string   `json:"host,omitempty"`
	ProfileID        string   `json:"profile_id,omitempty"`
	Model            string   `json:"model,omitempty"`
	Firmware         string   `json:"firmware,omitempty"`
	Hardware         string   `json:"hardware,omitempty"`
	WebOK            bool     `json:"web_ok"`
	TelnetPortOpen   bool     `json:"telnet_port_open"`
	SSHOpen          bool     `json:"ssh_open"`
	SSHAuthOK        bool     `json:"ssh_auth_ok"`
	SSHHostKeyPinned bool     `json:"ssh_host_key_pinned"`
	ZTEPlusInstalled bool     `json:"zteplus_installed"`
	ZTEPlusConsole   bool     `json:"zteplus_console_open"`
	ZTEPlusVersion   string   `json:"zteplus_version,omitempty"`
	PluginFreeBytes  int64    `json:"plugin_free_bytes,omitempty"`
	NANDBadBlocks    int      `json:"nand_bad_blocks,omitempty"`
	NetworkHints     []string `json:"network_hints,omitempty"`
}

// DiagnosticEvent is a single redacted recent progress/error entry.
type DiagnosticEvent struct {
	At      string `json:"at"`
	Level   string `json:"level"`
	Message string `json:"message"`
	Detail  string `json:"detail,omitempty"`
}

// DiagnosticReport is a strictly redacted troubleshooting snapshot suitable for
// pasting into GitHub Issues or device-adaptation reports.
type DiagnosticReport struct {
	GeneratedAt     string                    `json:"generated_at"`
	ToolVersion     string                    `json:"tool_version"`
	OS              string                    `json:"os"`
	Arch            string                    `json:"arch"`
	Platform        string                    `json:"platform"`
	StorageMode     string                    `json:"storage_mode"`
	WorkDirRedacted string                    `json:"work_dir_redacted"`
	DetectedGateway string                    `json:"detected_gateway,omitempty"`
	MirrorMode      string                    `json:"mirror_mode,omitempty"`
	Inspect         *DiagnosticInspectSummary `json:"inspect,omitempty"`
	Backups         DiagnosticBackupSummary   `json:"backups"`
	RecentEvents    []DiagnosticEvent         `json:"recent_events"`
	RedactedFields  []string                  `json:"redacted_fields"`
	Markdown        string                    `json:"markdown"`
}

var privateKeyMarkerRE = regexp.MustCompile(`(?i)-----\s*BEGIN\s+[A-Z0-9 ]*PRIVATE\s+KEY[^\r\n]*`)

func redactDiagnosticText(s, homeDir string) string {
	out := workflow.Redact(s)
	out = privateKeyMarkerRE.ReplaceAllString(out, "[REDACTED_PRIVATE_KEY]")
	return redactLocalPath(out, homeDir)
}

// redactLocalPath replaces the local OS user home directory prefix with "~" so
// personal usernames never leak into copied diagnostic reports.
func redactLocalPath(p, homeDir string) string {
	clean := strings.TrimSpace(p)
	if clean == "" {
		return ""
	}
	if h := strings.TrimSpace(homeDir); h != "" {
		normH := filepath.Clean(h)
		normP := filepath.Clean(clean)
		if strings.EqualFold(normP, normH) {
			return "~"
		}
		prefix := normH + string(filepath.Separator)
		if len(normP) > len(prefix) && strings.EqualFold(normP[:len(prefix)], prefix) {
			return "~" + normP[len(normH):]
		}
		// Also scrub forward-slash normalized variant inside log strings.
		slashH := strings.ReplaceAll(normH, `\`, `/`)
		clean = replaceCaseInsensitive(clean, normH, "~")
		clean = replaceCaseInsensitive(clean, slashH, "~")
	}
	return clean
}

func replaceCaseInsensitive(s, old, replacement string) string {
	if old == "" {
		return s
	}
	lowerS := strings.ToLower(s)
	lowerOld := strings.ToLower(old)
	var b strings.Builder
	i := 0
	for {
		idx := strings.Index(lowerS[i:], lowerOld)
		if idx < 0 {
			b.WriteString(s[i:])
			break
		}
		b.WriteString(s[i : i+idx])
		b.WriteString(replacement)
		i += idx + len(old)
	}
	return b.String()
}

type diagnosticBuildInput struct {
	ToolVersion     string
	Platform        string
	WorkDir         string
	HomeDir         string
	DetectedGateway string
	MirrorMode      string
	LastInspect     *workflow.InspectResult
	NetworkHints    []string
	Events          []workflow.Event
	Backups         []BackupEntry
}

func buildDiagnosticReport(in diagnosticBuildInput) DiagnosticReport {
	home := strings.TrimSpace(in.HomeDir)
	if home == "" {
		home, _ = os.UserHomeDir()
	}
	rep := DiagnosticReport{
		GeneratedAt:     time.Now().UTC().Format(time.RFC3339),
		ToolVersion:     firstNonEmpty(strings.TrimSpace(in.ToolVersion), DefaultVersion),
		OS:              runtime.GOOS,
		Arch:            runtime.GOARCH,
		Platform:        firstNonEmpty(strings.TrimSpace(in.Platform), runtime.GOOS),
		StorageMode:     StorageMode(in.Platform),
		WorkDirRedacted: redactLocalPath(in.WorkDir, home),
		DetectedGateway: strings.TrimSpace(in.DetectedGateway),
		MirrorMode:      firstNonEmpty(strings.TrimSpace(in.MirrorMode), "auto"),
		RecentEvents:    []DiagnosticEvent{},
		RedactedFields: []string{
			"router_admin_password",
			"ssh_private_key_material",
			"config_bin_payload_and_xml",
			"device_serial_number",
			"local_user_home_directory",
		},
	}

	// Backup counts only.
	rep.Backups.Total = len(in.Backups)
	for i, b := range in.Backups {
		if b.CleanStock != nil && !*b.CleanStock {
			rep.Backups.SnapshotCount++
		} else {
			rep.Backups.CleanStockCount++
		}
		if i == 0 {
			rep.Backups.LatestCreatedAt = b.CreatedAt
			rep.Backups.LatestModel = b.Model
			rep.Backups.LatestFirmware = b.Firmware
		}
	}

	if in.LastInspect != nil {
		ins := in.LastInspect
		hintSeen := map[string]bool{}
		var hints []string
		for _, h := range append(append([]string(nil), ins.NetworkHints...), in.NetworkHints...) {
			h = strings.TrimSpace(h)
			if h != "" && !hintSeen[h] {
				hintSeen[h] = true
				hints = append(hints, h)
			}
		}
		rep.Inspect = &DiagnosticInspectSummary{
			Host:             ins.Host,
			ProfileID:        ins.ProfileID,
			Model:            ins.Model,
			Firmware:         ins.Firmware,
			Hardware:         ins.Hardware,
			WebOK:            ins.WebOK,
			TelnetPortOpen:   ins.Telnet.Enabled,
			SSHOpen:          ins.SSH.Open,
			SSHAuthOK:        ins.SSH.Authenticated,
			SSHHostKeyPinned: ins.SSH.HostKeyFingerprint != "",
			ZTEPlusInstalled: ins.ZTEPlus.Installed,
			ZTEPlusConsole:   ins.ZTEPlus.ConsoleOpen,
			ZTEPlusVersion:   ins.ZTEPlus.Version,
			PluginFreeBytes:  ins.PluginFree,
			NANDBadBlocks:    ins.BadBlocks,
			NetworkHints:     hints,
		}
	}

	// Keep the last 25 events, strictly redacted.
	events := in.Events
	if len(events) > 25 {
		events = events[len(events)-25:]
	}
	for _, ev := range events {
		msg := redactDiagnosticText(ev.Title, home)
		detail := redactDiagnosticText(ev.Detail, home)
		at := ""
		if !ev.Timestamp.IsZero() {
			at = ev.Timestamp.UTC().Format("15:04:05")
		}
		rep.RecentEvents = append(rep.RecentEvents, DiagnosticEvent{
			At:      at,
			Level:   string(ev.Level),
			Message: msg,
			Detail:  detail,
		})
	}

	rep.Markdown = renderDiagnosticMarkdown(rep)
	return rep
}

func renderDiagnosticMarkdown(rep DiagnosticReport) string {
	var b strings.Builder
	b.WriteString("### ZTEPlus 工具箱脱敏排障报告\n\n")
	fmt.Fprintf(&b, "- **生成时间 (UTC)**：%s\n", rep.GeneratedAt)
	fmt.Fprintf(&b, "- **工具版本**：`zteplus-tool %s` (%s/%s, platform=%s, storage=%s)\n",
		rep.ToolVersion, rep.OS, rep.Arch, rep.Platform, rep.StorageMode)
	fmt.Fprintf(&b, "- **数据目录（已脱敏）**：`%s`\n", rep.WorkDirRedacted)
	if rep.DetectedGateway != "" {
		fmt.Fprintf(&b, "- **探测到的默认网关**：`%s`\n", rep.DetectedGateway)
	}
	fmt.Fprintf(&b, "- **下载镜像模式**：`%s`\n", rep.MirrorMode)
	fmt.Fprintf(&b, "- **本机备份统计**：共 %d 份（纯净原厂 %d 份 / 当前快照 %d 份）\n",
		rep.Backups.Total, rep.Backups.CleanStockCount, rep.Backups.SnapshotCount)

	if rep.Inspect != nil {
		ins := rep.Inspect
		b.WriteString("\n#### 最近一次路由器检测\n")
		fmt.Fprintf(&b, "- **目标地址 / 档案**：`%s` / `%s`\n", ins.Host, firstNonEmpty(ins.ProfileID, "be5100"))
		fmt.Fprintf(&b, "- **机型 / 固件 / 硬件**：%s / `%s` / `%s`\n",
			firstNonEmpty(ins.Model, "未知"), firstNonEmpty(ins.Firmware, "未知"), firstNonEmpty(ins.Hardware, "未知"))
		fmt.Fprintf(&b, "- **通道状态**：原厂 Web=%v, Telnet=%v, SSH 端口=%v (已登录=%v)\n",
			ins.WebOK, ins.TelnetPortOpen, ins.SSHOpen, ins.SSHAuthOK)
		fmt.Fprintf(&b, "- **ZTEPlus 状态**：已安装=%v, 控制台在线=%v, 版本=`%s`\n",
			ins.ZTEPlusInstalled, ins.ZTEPlusConsole, firstNonEmpty(ins.ZTEPlusVersion, "-"))
		if ins.PluginFreeBytes > 0 {
			fmt.Fprintf(&b, "- **/Plugin 剩余空间 / NAND 坏块**：%.2f MiB / %d\n",
				float64(ins.PluginFreeBytes)/(1024*1024), ins.NANDBadBlocks)
		}
		if len(ins.NetworkHints) > 0 {
			b.WriteString("- **网络环境提示**：\n")
			for _, h := range ins.NetworkHints {
				fmt.Fprintf(&b, "  - %s\n", h)
			}
		}
	}

	if len(rep.RecentEvents) > 0 {
		b.WriteString("\n#### 最近执行日志（已脱敏）\n```text\n")
		for _, ev := range rep.RecentEvents {
			line := fmt.Sprintf("[%s] [%s] %s", ev.At, ev.Level, ev.Message)
			if ev.Detail != "" {
				line += " — " + ev.Detail
			}
			b.WriteString(line + "\n")
		}
		b.WriteString("```\n")
	}

	b.WriteString("\n> 已自动脱敏：原厂管理员密码、SSH 私钥内容、config.bin 原文、设备序列号及本机用户目录名均未包含。\n")
	return b.String()
}
