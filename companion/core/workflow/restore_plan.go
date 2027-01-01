package workflow

import (
	"fmt"
	"strings"

	"zteplus-companion/core/ztecfg"
)

// RestorePlanStep describes one planned action or prerequisite displayed before
// running RestoreStock.
type RestorePlanStep struct {
	Key    string `json:"key"`
	Label  string `json:"label"`
	Status string `json:"status"` // "run" | "prereq" | "skip"
	Detail string `json:"detail"`
}

// RestorePlan summarizes what RestoreStock will execute, what will be skipped,
// which management channel will be used, and whether a reboot is expected.
type RestorePlan struct {
	Tier              RestoreTier       `json:"tier"`
	AlreadyClean      bool              `json:"already_clean"`
	NothingToDoReason string            `json:"nothing_to_do_reason,omitempty"`
	Channel           string            `json:"channel"` // "ssh" | "telnet_existing" | "telnet_reboot" | "web" | "none"
	WillReboot        bool              `json:"will_reboot"`
	EstimatedDuration string            `json:"estimated_duration"`
	Summary           string            `json:"summary"`
	Steps             []RestorePlanStep `json:"steps"`
}

// restoreStateEval is the single pure state evaluator shared by PlanRestore
// (preflight) and RestoreStock (execution checks) across PluginInfo, QDUU, and
// Lite platforms.
type restoreStateEval struct {
	inspected        bool
	zteplusPresent   bool
	pluginRowPresent bool
	hookPresent      bool
	insufficientInfo bool
	unknownReason    string
	lockedSwitches   int
	alreadyClean     bool
	nothingReason    string
}

func hasPluginRowMatch(p PluginFact) bool {
	if p.PluginInfoKnown {
		return p.PluginInfoRow >= 0
	}
	return p.PluginInfoRow > 0
}

func factValueByName(ins *InspectResult, name string) (string, bool) {
	if ins == nil {
		return "", false
	}
	for _, f := range ins.Facts {
		if f.Name == name {
			return strings.TrimSpace(f.Value), true
		}
	}
	return "", false
}

func evaluateRestoreState(ins *InspectResult, tier RestoreTier, opts RestoreOptions) restoreStateEval {
	ev := restoreStateEval{}
	if ins == nil {
		return ev
	}
	ev.inspected = ins.SSH.Authenticated || ins.WebOK
	isLite := isLiteBetaInspect(ins)
	isQDUU := isQDUUInspect(ins)
	ev.pluginRowPresent = !isLite && !isQDUU && hasPluginRowMatch(ins.ZTEPlus)
	ev.zteplusPresent = ins.ZTEPlus.Installed || ins.ZTEPlus.ConsoleOpen || ev.pluginRowPresent

	for _, sw := range ins.Switches {
		if !sw.Open {
			ev.lockedSwitches++
		}
	}

	sshOpen := ins.SSH.Open || ins.SSH.Authenticated
	telnetOpen := ins.Telnet.Enabled

	switch {
	case isLite:
		layout := liteLayoutForInspect(ins)
		if layout.PluginDaemonMode {
			if val, ok := factValueByName(ins, "pluginDaemon 自启挂钩"); ok {
				if strings.Contains(val, "ZTEPlus-Lite") {
					ev.hookPresent = true
				} else if val == "读取失败" {
					ev.insufficientInfo = true
					ev.unknownReason = "未能确认 /tmpapp/net/pluginDaemon 挂钩状态，无法确认路由器是否干净"
				}
			}
		} else {
			if val, ok := factValueByName(ins, "QDCfg.OwdptsplugindEnable"); ok {
				if val == "1" {
					ev.hookPresent = true
				} else if val == "?" || val == "读取失败" {
					ev.insufficientInfo = true
					ev.unknownReason = "未能读取 QDCfg.OwdptsplugindEnable，无法确认路由器是否干净"
				}
			} else if val, ok := factValueByName(ins, "QDCfg 自启（来自配置）"); ok {
				if strings.Contains(val, "OwdptsplugindEnable=1") {
					ev.hookPresent = true
				}
			}
		}
		// Lite panel files live in layout.BaseDir (not in config.bin PluginInfo).
		// Without an authenticated SSH inspection we cannot prove flash is free of
		// crashed or leftover panel files, so never block RestoreStandard as already clean.
		if tier == RestoreStandard && !ins.SSH.Authenticated && !ev.zteplusPresent {
			ev.insufficientInfo = true
			ev.unknownReason = "尚未通过 SSH 检查 " + layout.BaseDir + "，无法确认是否存在残留面板文件"
		}
	case isQDUU:
		if val, ok := factValueByName(ins, "UU 自启钩子"); ok {
			if strings.HasPrefix(val, "zteplus") {
				ev.hookPresent = true
			} else if val == "读取失败" {
				ev.insufficientInfo = true
				ev.unknownReason = "未能确认 /Plugin/uuplugin 归属状态，无法确认路由器是否干净"
			}
		}
		if val, ok := factValueByName(ins, "QDCfg 自启"); ok && strings.Contains(val, "读取失败") {
			ev.insufficientInfo = true
			ev.unknownReason = "未能读取 QDCfg 自启开关，无法确认路由器是否干净"
		}
	default:
		if ins.ZTEPlus.PluginInfoReadFailed {
			ev.insufficientInfo = true
			ev.unknownReason = "未能读取 PluginInfo 表，无法确认是否存在残留注册项"
		}
	}

	switch tier {
	case RestoreStandard:
		if ev.inspected && !ev.insufficientInfo && !ev.zteplusPresent {
			ev.alreadyClean = true
			if isLite {
				ev.nothingReason = "未检测到已安装或运行中的 ZTEPlus-Lite，当前无需卸载"
			} else {
				ev.nothingReason = "未检测到已安装或运行中的 ZTEPlus，当前无需卸载"
			}
		}
	case RestoreFull:
		if !opts.RestoreConfigBin && ev.inspected && !ev.insufficientInfo &&
			!ev.zteplusPresent && !ev.hookPresent && !sshOpen && !telnetOpen && ev.lockedSwitches == 0 {
			ev.alreadyClean = true
			if isLite {
				ev.nothingReason = "未检测到 ZTEPlus-Lite、SSH、Telnet 或已锁定的原厂升级开关，路由器当前已是纯净原厂状态"
			} else {
				ev.nothingReason = "未检测到 ZTEPlus、SSH、Telnet 或已锁定的原厂升级开关，路由器当前已是纯净原厂状态"
			}
		}
	}
	return ev
}

// PlanRestore inspects the latest read-only device snapshot and restore options
// to build an accurate, zero-side-effect execution plan for UI preflight.
func PlanRestore(ins *InspectResult, opts RestoreOptions, hasWebPassword bool) RestorePlan {
	tier := opts.Tier
	if tier == "" {
		tier = RestoreStandard
	}

	sshAuth := ins != nil && ins.SSH.Authenticated
	sshOpen := ins != nil && (ins.SSH.Open || ins.SSH.Authenticated)
	hostKeyChanged := ins != nil && ins.SSH.HostKeyChanged
	telnetOpen := ins != nil && ins.Telnet.Enabled

	plan := RestorePlan{
		Tier: tier,
	}

	if isLiteBetaInspect(ins) {
		return planRestoreLiteBeta(ins, tier, opts, hasWebPassword)
	}
	if isTier1ConfigInspect(ins) {
		return planRestoreTier1Config(tier, opts, hasWebPassword)
	}

	eval := evaluateRestoreState(ins, tier, opts)
	inspected := eval.inspected
	zteplusPresent := eval.zteplusPresent
	lockedSwitches := eval.lockedSwitches
	if eval.alreadyClean {
		plan.AlreadyClean = true
		plan.NothingToDoReason = eval.nothingReason
	}

	if plan.AlreadyClean {
		plan.Channel = "none"
		plan.WillReboot = false
		plan.EstimatedDuration = "无需执行"
		if tier == RestoreStandard {
			plan.Summary = "路由器未安装 ZTEPlus，当前无需执行卸载"
		} else {
			plan.Summary = "路由器当前已是纯净原厂状态，无需重启或修改任何配置"
		}
	} else {
		switch {
		case sshAuth:
			plan.Channel = "ssh"
		case hostKeyChanged:
			plan.Channel = "none"
		case opts.AllowTelnetFallback && hasWebPassword:
			if telnetOpen {
				plan.Channel = "telnet_existing"
			} else {
				plan.Channel = "telnet_reboot"
			}
		default:
			plan.Channel = "none"
		}

		configBinReboot := tier == RestoreFull && opts.RestoreConfigBin
		afterReboot := tier == RestoreFull && !opts.RestoreConfigBin && opts.RebootAfter
		plan.WillReboot = plan.Channel == "telnet_reboot" || (plan.Channel != "none" && (configBinReboot || afterReboot))

		switch plan.Channel {
		case "ssh":
			if configBinReboot {
				plan.EstimatedDuration = "约 1-2 分钟（导入配置需重启）"
				plan.Summary = "通过现有 SSH 清理插件后导入原厂 config.bin 并等待重启"
			} else if afterReboot {
				plan.EstimatedDuration = "约 1-2 分钟（清理后自动重启）"
				plan.Summary = "通过现有 SSH 彻底恢复原厂状态，并自动重启路由器使原厂环境彻底生效"
			} else {
				plan.EstimatedDuration = "约 5-15 秒"
				if tier == RestoreStandard {
					plan.Summary = "通过现有 SSH 卸载 ZTEPlus 并清理防火墙规则（免重启，保留 SSH）"
				} else {
					plan.Summary = "通过现有 SSH 彻底恢复原厂状态并关闭 Telnet（免重启）"
				}
			}
		case "telnet_existing":
			if configBinReboot {
				plan.EstimatedDuration = "约 1-2 分钟（导入配置需重启）"
				plan.Summary = "直连现有 LAN Telnet 清理插件后导入原厂 config.bin 并等待重启"
			} else if afterReboot {
				plan.EstimatedDuration = "约 1-2 分钟（清理后自动重启）"
				plan.Summary = "直连现有 LAN Telnet 彻底恢复原厂，并自动重启路由器使原厂环境彻底生效"
			} else {
				plan.EstimatedDuration = "约 5-15 秒"
				if tier == RestoreStandard {
					plan.Summary = "直连现有 LAN Telnet 卸载 ZTEPlus（免重启），完成后自动关闭 Telnet"
				} else {
					plan.Summary = "直连现有 LAN Telnet 彻底恢复原厂并关闭 Telnet（免重启）"
				}
			}
		case "telnet_reboot":
			plan.EstimatedDuration = "约 2-4 分钟（含重启）"
			if configBinReboot {
				plan.Summary = "将先通过原厂密码开启临时 Telnet 并重启一次，清理插件后再导入原厂 config.bin 重启"
			} else if tier == RestoreStandard {
				plan.Summary = "将先通过原厂密码开启临时 Telnet 并重启一次，卸载 ZTEPlus 后自动关闭 Telnet"
			} else {
				plan.Summary = "将先通过原厂密码开启临时 Telnet 并重启一次，彻底清理插件、SSH 与临时 Telnet"
			}
		default:
			if hostKeyChanged {
				plan.EstimatedDuration = "需先处理前置项"
				plan.Summary = "SSH 主机指纹已变更，拒绝自动回退到明文 Telnet，请先重新信任主机指纹"
			} else {
				plan.EstimatedDuration = "需先满足前置条件"
				plan.Summary = "当前无可用 SSH 通道，请先配置 SSH 或启用原厂密码自动回退并提供管理员密码"
			}
		}
	}

	// Build step-by-step execution checklist.
	steps := make([]RestorePlanStep, 0, 6)

	// 1. Channel / prerequisite step.
	switch {
	case plan.AlreadyClean:
		steps = append(steps, RestorePlanStep{
			Key:    "channel",
			Label:  "管理通道",
			Status: "skip",
			Detail: "当前已是目标状态，无需建立连接或重启",
		})
	case plan.Channel == "ssh":
		detail := "SSH 已验证就绪，直接执行恢复（免重启）"
		if tier == RestoreFull && opts.RestoreConfigBin {
			detail = "SSH 已验证就绪，先清理插件再导入原厂配置备份"
		}
		steps = append(steps, RestorePlanStep{
			Key:    "channel",
			Label:  "使用现有 SSH 通道",
			Status: "run",
			Detail: detail,
		})
	case plan.Channel == "telnet_existing":
		steps = append(steps, RestorePlanStep{
			Key:    "channel",
			Label:  "直连现有 LAN Telnet 通道",
			Status: "prereq",
			Detail: "检测到 LAN Telnet 已开启，将从原厂配置自动获取口令直连（免重启），恢复完成后自动关闭",
		})
	case plan.Channel == "telnet_reboot":
		steps = append(steps, RestorePlanStep{
			Key:    "channel",
			Label:  "自动开启临时 LAN Telnet（需重启一次）",
			Status: "prereq",
			Detail: "本机无可用 SSH 私钥，将先冷备配置再通过原厂 Web 开启临时 Telnet 并等待重启，恢复完成后自动关闭",
		})
	default:
		detail := "需要可用的 SSH，或启用原厂密码自动回退并提供原厂管理员密码"
		if hostKeyChanged {
			detail = "SSH 主机指纹已变更，为防止中间人降级已拒绝回退 Telnet，请先重新信任主机指纹"
		} else if opts.AllowTelnetFallback && !hasWebPassword {
			detail = "已启用原厂密码自动回退，但尚未填写原厂管理员密码"
		}
		steps = append(steps, RestorePlanStep{
			Key:    "channel",
			Label:  "管理通道未就绪",
			Status: "prereq",
			Detail: detail,
		})
	}

	// 2. ZTEPlus uninstall step.
	if inspected && !eval.insufficientInfo && !zteplusPresent {
		steps = append(steps, RestorePlanStep{
			Key:    "zteplus",
			Label:  "卸载 ZTEPlus 与清理防火墙链",
			Status: "skip",
			Detail: "未检测到 ZTEPlus 安装、运行或插件注册项，将跳过",
		})
	} else {
		detail := "停止服务、清理 ZTEPLUS_* 防火墙规则、卸载 tmpfs、删除 /Plugin/zteplus 并移除 PluginInfo 行"
		if eval.insufficientInfo && eval.unknownReason != "" {
			detail = eval.unknownReason + "；执行前会重新检查并安全清理"
		} else if eval.pluginRowPresent && ins != nil && !ins.ZTEPlus.Installed && !ins.ZTEPlus.ConsoleOpen {
			detail = fmt.Sprintf("检测到残留 zteplus PluginInfo 注册项（行 %d），将校验归属后移除", ins.ZTEPlus.PluginInfoRow)
		} else if isQDUUInspect(ins) {
			detail = "停止服务、清理 ZTEPLUS_* 防火墙规则、卸载 tmpfs、删除 /Plugin/zteplus（保留 QDCfg 自启与 /Plugin/uuplugin）"
		}
		steps = append(steps, RestorePlanStep{
			Key:    "zteplus",
			Label:  "卸载 ZTEPlus 与清理防火墙链",
			Status: "run",
			Detail: detail,
		})
	}

	if tier == RestoreStandard {
		steps = append(steps, RestorePlanStep{
			Key:    "ssh",
			Label:  "保留持久化 SSH 救援通道",
			Status: "skip",
			Detail: "标准卸载不移除 /Plugin/ssh32，后续仍可直接通过 SSH 管理路由器",
		})
		if plan.Channel == "telnet_existing" || plan.Channel == "telnet_reboot" {
			steps = append(steps, RestorePlanStep{
				Key:    "telnet_close",
				Label:  "关闭临时 LAN Telnet",
				Status: "run",
				Detail: "卸载完成后自动关闭临时 Telnet 并停止 telnetd",
			})
		}
		plan.Steps = steps
		return plan
	}

	// 3. Full tier: restore original silent-upgrade switches.
	switch {
	case opts.RestoreConfigBin:
		steps = append(steps, RestorePlanStep{
			Key:    "upgrade_switches",
			Label:  "恢复原厂静默升级开关",
			Status: "run",
			Detail: "将随导入的原厂 config.bin 一并恢复为备份时的开关状态",
		})
	case plan.AlreadyClean:
		steps = append(steps, RestorePlanStep{
			Key:    "upgrade_switches",
			Label:  "恢复原厂静默升级开关",
			Status: "skip",
			Detail: "原厂升级开关未见锁定，无需恢复",
		})
	case inspected && len(ins.Switches) > 0 && lockedSwitches == 0:
		steps = append(steps, RestorePlanStep{
			Key:    "upgrade_switches",
			Label:  "恢复原厂静默升级开关",
			Status: "skip",
			Detail: "全部原厂升级开关已处于原厂开启状态，无需修改",
		})
	case lockedSwitches > 0:
		steps = append(steps, RestorePlanStep{
			Key:    "upgrade_switches",
			Label:  "恢复原厂静默升级开关",
			Status: "run",
			Detail: fmt.Sprintf("检测到 %d 项升级开关已关闭，将按安装前记录恢复原值", lockedSwitches),
		})
	default:
		steps = append(steps, RestorePlanStep{
			Key:    "upgrade_switches",
			Label:  "恢复原厂静默升级开关",
			Status: "run",
			Detail: "如存在安装前保存的开关记录，将自动恢复为原厂值",
		})
	}

	// 4. Full tier: SSH removal / retention.
	switch {
	case opts.KeepSSH:
		sshDetail := "已勾选保留 SSH，不移除 /Plugin/ssh32"
		if isQDUUInspect(ins) {
			sshDetail = "已勾选保留 SSH，不移除 /Plugin/ssh32 与 ZTEPlus UU 自启钩子"
		}
		steps = append(steps, RestorePlanStep{
			Key:    "ssh",
			Label:  "保留持久化 SSH",
			Status: "skip",
			Detail: sshDetail,
		})
	case inspected && !sshOpen:
		steps = append(steps, RestorePlanStep{
			Key:    "ssh",
			Label:  "移除持久化 SSH（ssh32）",
			Status: "skip",
			Detail: "未检测到运行中的 SSH，无需清理",
		})
	default:
		detail := "移除由本工具安装的 /Plugin/ssh32 并停止 dropbear（安装前已有的 SSH 将保守保留）"
		if isQDUUInspect(ins) {
			if ins != nil && ins.StockUUChained {
				detail = "移除 ZTEPlus 钩子与 /Plugin/ssh32、停止 dropbear，并原样恢复已备份的原厂 /Plugin/uuplugin（及 uu.conf）与 QDCfg.QdUUplugindEnable（不触碰 /Plugin/ybb）"
				if opts.DeletePreExistingSSH {
					detail = "移除 ZTEPlus 钩子与 /Plugin/ssh32、停止 dropbear，并原样恢复已备份的原厂 /Plugin/uuplugin（及 uu.conf）与 QDCfg.QdUUplugindEnable（含安装前已有的 SSH；不触碰 /Plugin/ybb）"
				}
			} else {
				detail = "清理 ZTEPlus /Plugin/uuplugin 与 /Plugin/uu.conf、恢复 QDCfg.QdUUplugindEnable，移除 /Plugin/ssh32 并停止 dropbear（不触碰 /Plugin/ybb）"
				if opts.DeletePreExistingSSH {
					detail = "清理 ZTEPlus /Plugin/uuplugin 与 /Plugin/uu.conf、恢复 QDCfg.QdUUplugindEnable，移除 /Plugin/ssh32 并停止 dropbear（含安装前已有的 SSH；不触碰 /Plugin/ybb）"
				}
			}
		} else if opts.DeletePreExistingSSH {
			detail = "移除 /Plugin/ssh32、PluginInfo 行并停止 dropbear（含安装前已有的 SSH）"
		}
		steps = append(steps, RestorePlanStep{
			Key:    "ssh",
			Label:  "移除持久化 SSH（ssh32）",
			Status: "run",
			Detail: detail,
		})
	}

	// 5. Full tier: optional stock config.bin import.
	if opts.RestoreConfigBin {
		switch {
		case !hasWebPassword:
			steps = append(steps, RestorePlanStep{
				Key:    "config_bin",
				Label:  "导入纯净原厂 config.bin（需重启）",
				Status: "prereq",
				Detail: "缺少原厂管理员密码，请先填写管理员密码后再执行导入",
			})
		case strings.TrimSpace(opts.ConfigBinPath) == "":
			steps = append(steps, RestorePlanStep{
				Key:    "config_bin",
				Label:  "导入纯净原厂 config.bin（需重启）",
				Status: "prereq",
				Detail: "尚未选择纯净原厂 config.bin 备份文件",
			})
		default:
			steps = append(steps, RestorePlanStep{
				Key:    "config_bin",
				Label:  "导入纯净原厂 config.bin（需重启）",
				Status: "run",
				Detail: "校验备份清单与容器后通过原厂 Web 导入配置并等待路由器重启",
			})
		}
	}

	// 6. Full tier: close plaintext Telnet.
	switch {
	case plan.AlreadyClean:
		steps = append(steps, RestorePlanStep{
			Key:    "telnet_close",
			Label:  "关闭明文 LAN Telnet",
			Status: "skip",
			Detail: "Telnet 当前未开启，无需操作",
		})
	case opts.RestoreConfigBin:
		steps = append(steps, RestorePlanStep{
			Key:    "telnet_close",
			Label:  "关闭明文 LAN Telnet",
			Status: "run",
			Detail: "导入纯净原厂 config.bin 重启后自动关闭 Telnet 并复检 :23 端口",
		})
	case plan.Channel == "telnet_existing" || plan.Channel == "telnet_reboot" || telnetOpen:
		steps = append(steps, RestorePlanStep{
			Key:    "telnet_close",
			Label:  "关闭明文 LAN Telnet",
			Status: "run",
			Detail: "通过 sendcmd 关闭 TelnetCfg 与 PortControl 并停止 telnetd",
		})
	case inspected && !telnetOpen:
		steps = append(steps, RestorePlanStep{
			Key:    "telnet_close",
			Label:  "关闭明文 LAN Telnet",
			Status: "skip",
			Detail: "Telnet 当前未开启（恢复末尾仍会确认保持关闭）",
		})
	default:
		steps = append(steps, RestorePlanStep{
			Key:    "telnet_close",
			Label:  "关闭明文 LAN Telnet",
			Status: "run",
			Detail: "确认关闭 TelnetCfg、PortControl 并停止 telnetd",
		})
	}

	if opts.RebootAfter && !opts.RestoreConfigBin && !plan.AlreadyClean && plan.Channel != "none" {
		steps = append(steps, RestorePlanStep{
			Key:    "reboot_after",
			Label:  "清理完成后自动重启路由器并等待上线",
			Status: "run",
			Detail: "彻底清空内存与临时挂载，期间 Wi-Fi 与网络会短暂断开约 1–2 分钟，工具箱全程显示安抚进度并自动复检",
		})
	}

	plan.Steps = steps
	return plan
}

func isQDUUInspect(ins *InspectResult) bool {
	if ins == nil {
		return false
	}
	if ins.ProfileID != "" && !isAutoProfileID(ins.ProfileID) {
		if prof, ok := ztecfg.ProfileByID(ins.ProfileID); ok {
			return prof.UsesQDUUAutostart()
		}
	}
	if ins.Model != "" {
		if prof, ok := ztecfg.ProfileByBoardOrModel(ins.Model, ""); ok {
			return prof.UsesQDUUAutostart()
		}
	}
	return false
}

func isLiteBetaInspect(ins *InspectResult) bool {
	if ins == nil {
		return false
	}
	if ins.SupportTier == "lite_beta" {
		return true
	}
	if ins.ProfileID != "" && !isAutoProfileID(ins.ProfileID) {
		if prof, ok := ztecfg.ProfileByID(ins.ProfileID); ok && prof.SupportsLitePlatform() {
			return true
		}
	}
	if ins.Model != "" {
		if prof, ok := ztecfg.ProfileByBoardOrModel(ins.Model, ""); ok && prof.SupportsLitePlatform() {
			return true
		}
	}
	return false
}

func liteLayoutForInspect(ins *InspectResult) liteLayout {
	if ins != nil {
		if ins.ProfileID != "" && !isAutoProfileID(ins.ProfileID) {
			if prof, ok := ztecfg.ProfileByID(ins.ProfileID); ok && prof.SupportsLitePlatform() {
				return liteLayoutFor(prof)
			}
		}
		if ins.Model != "" {
			if prof, ok := ztecfg.ProfileByBoardOrModel(ins.Model, ""); ok && prof.SupportsLitePlatform() {
				return liteLayoutFor(prof)
			}
		}
	}
	return liteLayoutFor(ztecfg.DeviceProfile{LitePlatform: true})
}

func planRestoreLiteBeta(ins *InspectResult, tier RestoreTier, opts RestoreOptions, hasWebPassword bool) RestorePlan {
	layout := liteLayoutForInspect(ins)
	hookLabel := layout.hookDisplayLabel()
	sshAuth := ins != nil && ins.SSH.Authenticated
	hostKeyChanged := ins != nil && ins.SSH.HostKeyChanged
	telnetOpen := ins != nil && ins.Telnet.Enabled

	eval := evaluateRestoreState(ins, tier, opts)
	plan := RestorePlan{Tier: tier}
	if eval.alreadyClean {
		plan.AlreadyClean = true
		plan.NothingToDoReason = eval.nothingReason
	}

	if plan.AlreadyClean {
		plan.Channel = "none"
		plan.WillReboot = false
		plan.EstimatedDuration = "无需执行"
		if tier == RestoreStandard {
			plan.Summary = "路由器未安装 ZTEPlus-Lite，当前无需执行卸载"
		} else {
			plan.Summary = "路由器当前已是纯净原厂状态，无需重启或修改任何配置"
		}
		plan.Steps = []RestorePlanStep{{
			Key:    "channel",
			Label:  "管理通道",
			Status: "skip",
			Detail: "当前已是目标状态，无需建立连接或重启",
		}}
		return plan
	}

	if tier == RestoreFull && opts.RestoreConfigBin && !sshAuth {
		return planRestoreTier1Config(tier, opts, hasWebPassword)
	}

	switch {
	case sshAuth:
		plan.Channel = "ssh"
	case hostKeyChanged:
		plan.Channel = "none"
	case opts.AllowTelnetFallback && hasWebPassword:
		if telnetOpen {
			plan.Channel = "telnet_existing"
		} else {
			plan.Channel = "telnet_reboot"
		}
	default:
		plan.Channel = "none"
	}

	configBinReboot := tier == RestoreFull && opts.RestoreConfigBin
	afterReboot := tier == RestoreFull && !opts.RestoreConfigBin && opts.RebootAfter
	plan.WillReboot = plan.Channel == "telnet_reboot" || (plan.Channel != "none" && (configBinReboot || afterReboot))

	switch plan.Channel {
	case "ssh":
		if configBinReboot {
			plan.EstimatedDuration = "约 1-2 分钟（导入配置需重启）"
			plan.Summary = fmt.Sprintf("导入纯净原厂 config.bin 并移除 %s 与 %s 后重启", layout.BaseDir, layout.HookPath)
		} else if afterReboot {
			plan.EstimatedDuration = "约 1-2 分钟（清理后自动重启）"
			plan.Summary = fmt.Sprintf("通过现有 SSH 彻底清理 ZTEPlus-Lite、Dropbear SSH 与 %s 挂钩并重启路由器", hookLabel)
		} else if tier == RestoreStandard {
			plan.EstimatedDuration = "约 5-15 秒"
			plan.Summary = fmt.Sprintf("卸载 ZTEPlus-Lite 并清理 DNS 防火墙链（免重启，保留 Lite SSH 与 %s 挂钩）", hookLabel)
		} else {
			plan.EstimatedDuration = "约 5-15 秒"
			plan.Summary = fmt.Sprintf("彻底清理 ZTEPlus-Lite、Dropbear SSH、%s 挂钩与临时 Telnet（免重启）", hookLabel)
		}
	case "telnet_existing":
		plan.EstimatedDuration = "约 5-15 秒"
		plan.Summary = "直连现有 LAN Telnet 执行 Lite 还原并在完成后关闭 Telnet"
	case "telnet_reboot":
		plan.EstimatedDuration = "约 2-4 分钟（含重启）"
		plan.Summary = "先通过原厂密码开启临时 Telnet 并重启，完成后清理 Lite 组件并关闭 Telnet"
	default:
		plan.EstimatedDuration = "需先满足前置条件"
		if hostKeyChanged {
			plan.Summary = "SSH 主机指纹已变更，拒绝自动回退到明文 Telnet，请先重新信任主机指纹"
		} else {
			plan.Summary = "当前无可用 SSH 通道，请先配置 SSH 或启用原厂密码自动回退并提供管理员密码"
		}
	}

	steps := []RestorePlanStep{}
	if tier == RestoreStandard {
		steps = append(steps,
			RestorePlanStep{
				Key:    "zteplus_lite",
				Label:  "卸载 ZTEPlus-Lite 与清理 DNS 防火墙链",
				Status: "run",
				Detail: fmt.Sprintf("停止 zteplus-lite、清理 ZTEPLUS_DNS_REDIR / ZTEPLUS_DNS6_GUARD 并移除 %s 等运行文件", layout.BinDir),
			},
			RestorePlanStep{
				Key:    "ssh",
				Label:  fmt.Sprintf("保留 Dropbear SSH 与 %s 挂钩", hookLabel),
				Status: "skip",
				Detail: fmt.Sprintf("标准卸载保留 %s 与 %s，后续仍可 SSH 登录", layout.SSHDir, layout.HookPath),
			},
		)
	} else {
		upgradeLabel := "恢复原厂升级开关与 UU 插件开关"
		upgradeDetail := "按记录恢复 4 项静默升级开关；若原厂 UU 被暂停则恢复启用（绝不删除 /UUPlugin/ 原厂文件）"
		sshDetail := fmt.Sprintf("设置 QDCfg.OwdptsplugindEnable=0 并清理 %s、%s、%s", layout.HookPath, layout.BaseDir, layout.RunDir)
		if layout.PluginDaemonMode {
			upgradeLabel = "恢复原厂升级开关"
			upgradeDetail = "按记录恢复原厂静默升级开关"
			sshDetail = fmt.Sprintf("恢复原厂 %s 软链并清理 %s、%s", layout.HookPath, layout.BaseDir, layout.RunDir)
		}
		steps = append(steps,
			RestorePlanStep{
				Key:    "zteplus_lite",
				Label:  "卸载 ZTEPlus-Lite 与清理 DNS 防火墙链",
				Status: "run",
				Detail: "停止 zteplus-lite 并清理 ZTEPLUS_DNS_REDIR / ZTEPLUS_DNS6_GUARD",
			},
			RestorePlanStep{
				Key:    "upgrade_switches",
				Label:  upgradeLabel,
				Status: "run",
				Detail: upgradeDetail,
			},
		)
		sshStep := RestorePlanStep{
			Key:    "ssh",
			Label:  fmt.Sprintf("移除 Dropbear SSH 与 %s", layout.HookPath),
			Status: "run",
			Detail: sshDetail,
		}
		if opts.KeepSSH {
			sshStep.Status = "skip"
			sshStep.Label = fmt.Sprintf("保留 Dropbear SSH 与 %s 挂钩", hookLabel)
			sshStep.Detail = "已勾选保留 SSH，仅移除 ZTEPlus-Lite 面板文件"
		}
		steps = append(steps, sshStep, RestorePlanStep{
			Key:    "telnet_close",
			Label:  "关闭明文 LAN Telnet",
			Status: "run",
			Detail: "确认关闭 TelnetCfg、PortControl 并停止 telnetd",
		})
	}
	plan.Steps = steps
	return plan
}

func isTier1ConfigInspect(ins *InspectResult) bool {
	if ins == nil {
		return false
	}
	if ins.SupportTier == "lite_beta" {
		return false
	}
	if ins.SupportTier == "tier1_config" {
		return true
	}
	if ins.ProfileID != "" && !isAutoProfileID(ins.ProfileID) {
		if prof, ok := ztecfg.ProfileByID(ins.ProfileID); ok && !prof.SupportsPluginPlatform() && !prof.SupportsLitePlatform() {
			return true
		}
	}
	if ins.Model != "" {
		if prof, ok := ztecfg.ProfileByBoardOrModel(ins.Model, ""); ok && !prof.SupportsPluginPlatform() && !prof.SupportsLitePlatform() {
			return true
		}
	}
	return false
}

func planRestoreTier1Config(tier RestoreTier, opts RestoreOptions, hasWebPassword bool) RestorePlan {
	plan := RestorePlan{
		Tier:         tier,
		AlreadyClean: false,
	}
	if tier != RestoreFull || !opts.RestoreConfigBin {
		plan.Channel = "none"
		plan.WillReboot = false
		plan.EstimatedDuration = "当前机型不支持"
		plan.Summary = "该机型无原厂 /Plugin 分区与持久 SSH，不支持卸载插件；如需还原原厂配置，请切换到「彻底恢复原厂」并选择纯净原厂 config.bin 备份，或直接关闭局域网 Telnet"
		plan.Steps = []RestorePlanStep{
			{
				Key:    "tier1_unsupported",
				Label:  "当前机型不支持 /Plugin 插件卸载与 SSH 清理",
				Status: "prereq",
				Detail: "该机型仅支持 Tier 1 基础工具箱能力（无 /Plugin 插件与持久 SSH）；请切换到「彻底恢复原厂」并勾选导入纯净原厂 config.bin 备份，或直接关闭局域网 Telnet",
			},
		}
		return plan
	}

	hasConfigPath := strings.TrimSpace(opts.ConfigBinPath) != ""
	plan.WillReboot = true
	if hasWebPassword && hasConfigPath {
		plan.Channel = "web"
		plan.EstimatedDuration = "约 1-2 分钟（导入配置需重启）"
		plan.Summary = "通过原厂 Web 直接导入纯净原厂 config.bin 并等待重启（无需 SSH 或临时 Telnet）"
	} else {
		plan.Channel = "none"
		plan.EstimatedDuration = "需先满足前置条件"
		if !hasConfigPath {
			plan.Summary = "请先选择纯净原厂 config.bin 备份文件，再通过原厂 Web 直接导入并重启"
		} else {
			plan.Summary = "请先填写原厂管理员密码，再通过原厂 Web 直接导入纯净 config.bin 并重启"
		}
	}

	verifyStep := RestorePlanStep{
		Key:    "verify_backup",
		Label:  "校验纯净原厂 config.bin 备份",
		Status: "run",
		Detail: "校验备份清单、容器密钥与 XML 完整性（确认非开启 Telnet 的快照）",
	}
	if !hasConfigPath {
		verifyStep.Status = "prereq"
		verifyStep.Detail = "尚未选择纯净原厂 config.bin 备份文件"
	}

	uploadStep := RestorePlanStep{
		Key:    "upload_config",
		Label:  "通过原厂 Web 导入纯净 config.bin",
		Status: "run",
		Detail: "直传原厂配置备份（无需开启临时 Telnet 或 SSH）",
	}
	if !hasWebPassword {
		uploadStep.Status = "prereq"
		uploadStep.Detail = "缺少原厂管理员密码，请先填写后再执行导入"
	}

	rebootStep := RestorePlanStep{
		Key:    "reboot",
		Label:  "等待路由器重启并复检 Telnet 端口关闭",
		Status: "run",
		Detail: "网络与 Wi-Fi 将短暂断开约 1–2 分钟，上线后复检 :23 端口处于关闭状态",
	}

	plan.Steps = []RestorePlanStep{verifyStep, uploadStep, rebootStep}
	return plan
}
