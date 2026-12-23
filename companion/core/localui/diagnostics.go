package localui

import (
	"fmt"
	"regexp"
	"runtime"
	"strings"
	"time"

	"zteplus-companion/core/workflow"
	"zteplus-companion/core/ztecfg"
)

// DiagnosticInspectSummary is a redacted view of the most recent router probe.
type DiagnosticInspectSummary struct {
	ProfileID        string `json:"profile_id,omitempty"`
	SupportTier      string `json:"support_tier,omitempty"`
	Model            string `json:"model,omitempty"`
	Firmware         string `json:"firmware,omitempty"`
	WebOK            bool   `json:"web_ok"`
	TelnetPortOpen   bool   `json:"telnet_port_open"`
	SSHOpen          bool   `json:"ssh_open"`
	SSHAuthOK        bool   `json:"ssh_auth_ok"`
	SSHHostKeyPinned bool   `json:"ssh_host_key_pinned"`
	ZTEPlusInstalled bool   `json:"zteplus_installed"`
	ZTEPlusConsole   bool   `json:"zteplus_console_open"`
	ZTEPlusVersion   string `json:"zteplus_version,omitempty"`
	PluginFreeBytes  int64  `json:"plugin_free_bytes,omitempty"`
	NANDBadBlocks    int    `json:"nand_bad_blocks,omitempty"`
}

// DiagnosticReport is a strictly redacted troubleshooting snapshot suitable for
// pasting into GitHub Issues or device-adaptation reports.
type DiagnosticReport struct {
	GeneratedAt string                    `json:"generated_at"`
	ToolVersion string                    `json:"tool_version"`
	OS          string                    `json:"os"`
	Arch        string                    `json:"arch"`
	Platform    string                    `json:"platform"`
	StorageMode string                    `json:"storage_mode"`
	Inspect     *DiagnosticInspectSummary `json:"inspect,omitempty"`
	Markdown    string                    `json:"markdown"`
}

// Public reports never open a backup or inspect log text. The display model
// comes from the built-in profile, not a free-form name from the network.
var diagnosticFirmware = regexp.MustCompile(`^V[0-9]{1,3}(\.[0-9]{1,6}){2,5}(B[0-9]{1,5})?(\.[0-9]{1,6})?$`)
var diagnosticVersion = regexp.MustCompile(`^v?[0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4}(-(rc|beta|alpha)(\.[0-9]{1,4})?)?$`)

type diagnosticBuildInput struct {
	ToolVersion, Platform string
	LastInspect           *workflow.InspectResult
}

func buildDiagnosticReport(in diagnosticBuildInput) DiagnosticReport {
	rep := DiagnosticReport{GeneratedAt: time.Now().UTC().Format(time.RFC3339), OS: runtime.GOOS, Arch: runtime.GOARCH, Platform: runtime.GOOS, StorageMode: StorageMode(in.Platform)}
	if in.Platform == "android" {
		rep.Platform = "android"
	}
	if diagnosticVersion.MatchString(in.ToolVersion) {
		rep.ToolVersion = in.ToolVersion
	} else {
		rep.ToolVersion = "dev"
	}
	if ins := in.LastInspect; ins != nil {
		out := &DiagnosticInspectSummary{
			WebOK: ins.WebOK, TelnetPortOpen: ins.Telnet.Enabled, SSHOpen: ins.SSH.Open, SSHAuthOK: ins.SSH.Authenticated,
			SSHHostKeyPinned: ins.SSH.HostKeyFingerprint != "", ZTEPlusInstalled: ins.ZTEPlus.Installed, ZTEPlusConsole: ins.ZTEPlus.ConsoleOpen,
			PluginFreeBytes: ins.PluginFree, NANDBadBlocks: ins.BadBlocks,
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
	rep.Markdown = renderDiagnosticMarkdown(rep)
	return rep
}

func renderDiagnosticMarkdown(rep DiagnosticReport) string {
	var b strings.Builder
	b.WriteString("### ZTEPlus 工具箱脱敏排障报告\n\n")
	fmt.Fprintf(&b, "- **生成时间 (UTC)**：%s\n", rep.GeneratedAt)
	fmt.Fprintf(&b, "- **工具版本**：`zteplus-tool %s` (%s/%s, platform=%s, storage=%s)\n",
		rep.ToolVersion, rep.OS, rep.Arch, rep.Platform, rep.StorageMode)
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
		fmt.Fprintf(&b, "- **ZTEPlus 状态**：已安装=%v, 控制台在线=%v, 版本=`%s`\n",
			ins.ZTEPlusInstalled, ins.ZTEPlusConsole, firstNonEmpty(ins.ZTEPlusVersion, "-"))
		if ins.PluginFreeBytes > 0 {
			fmt.Fprintf(&b, "- **/Plugin 剩余空间 / NAND 坏块**：%.2f MiB / %d\n",
				float64(ins.PluginFreeBytes)/(1024*1024), ins.NANDBadBlocks)
		}
	}
	b.WriteString("\n> 仅供人工预览与反馈，不含网络地址、备份、密钥或执行日志。\n")
	return b.String()
}
