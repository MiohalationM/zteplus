package workflow

import (
	"fmt"
	"strings"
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
	Channel           string            `json:"channel"` // "ssh" | "telnet_existing" | "telnet_reboot" | "none"
	WillReboot        bool              `json:"will_reboot"`
	EstimatedDuration string            `json:"estimated_duration"`
	Summary           string            `json:"summary"`
	Steps             []RestorePlanStep `json:"steps"`
}

// PlanRestore inspects the latest read-only device snapshot and restore options
// to build an accurate, zero-side-effect execution plan for UI preflight.
func PlanRestore(ins *InspectResult, opts RestoreOptions, hasWebPassword bool) RestorePlan {
	tier := opts.Tier
	if tier == "" {
		tier = RestoreStandard
	}

	inspected := ins != nil && (ins.SSH.Authenticated || ins.WebOK)
	zteplusPresent := ins != nil && (ins.ZTEPlus.Installed || ins.ZTEPlus.ConsoleOpen)
	sshAuth := ins != nil && ins.SSH.Authenticated
	sshOpen := ins != nil && (ins.SSH.Open || ins.SSH.Authenticated)
	hostKeyChanged := ins != nil && ins.SSH.HostKeyChanged
	telnetOpen := ins != nil && ins.Telnet.Enabled

	lockedSwitches := 0
	if ins != nil {
		for _, sw := range ins.Switches {
			if !sw.Open {
				lockedSwitches++
			}
		}
	}

	plan := RestorePlan{
		Tier: tier,
	}

	switch tier {
	case RestoreStandard:
		if inspected && !zteplusPresent {
			plan.AlreadyClean = true
			plan.NothingToDoReason = "未检测到已安装或运行中的 ZTEPlus，当前无需卸载"
		}
	case RestoreFull:
		if !opts.RestoreConfigBin && inspected && !zteplusPresent && !sshOpen && !telnetOpen && lockedSwitches == 0 {
			plan.AlreadyClean = true
			plan.NothingToDoReason = "未检测到 ZTEPlus、SSH、Telnet 或已锁定的原厂升级开关，路由器当前已是纯净原厂状态"
		}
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
	if inspected && !zteplusPresent {
		steps = append(steps, RestorePlanStep{
			Key:    "zteplus",
			Label:  "卸载 ZTEPlus 与清理防火墙链",
			Status: "skip",
			Detail: "未检测到 ZTEPlus 安装或运行，将跳过",
		})
	} else {
		steps = append(steps, RestorePlanStep{
			Key:    "zteplus",
			Label:  "卸载 ZTEPlus 与清理防火墙链",
			Status: "run",
			Detail: "停止服务、清理 ZTEPLUS_* 防火墙规则、卸载 tmpfs、删除 /Plugin/zteplus 并移除 PluginInfo 行",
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
		steps = append(steps, RestorePlanStep{
			Key:    "ssh",
			Label:  "保留持久化 SSH",
			Status: "skip",
			Detail: "已勾选保留 SSH，不移除 /Plugin/ssh32",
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
		if opts.DeletePreExistingSSH {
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
