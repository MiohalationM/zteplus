package workflow

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"zteplus-companion/core/ztecfg"
)

// RestoreTier selects how much RestoreStock removes.
type RestoreTier string

// Restore tiers.
const (
	// RestoreStandard removes ZTEPlus and its ZTEPLUS_* chains but keeps SSH.
	RestoreStandard RestoreTier = "standard"
	// RestoreFull also removes ssh32 and closes Telnet. It is the last exit.
	RestoreFull RestoreTier = "full"
)

// RestoreOptions tunes RestoreStock.
type RestoreOptions struct {
	// Tier is standard (default) or full.
	Tier RestoreTier
	// RestoreConfigBin also uploads a selected config.bin through the stock web
	// UI after the plugin is gone.
	RestoreConfigBin bool
	// ConfigBinPath is the local config.bin to restore.
	ConfigBinPath string
	// ConfirmFull must be true for Tier == full.
	ConfirmFull bool
	// KeepSSH overrides the full tier's ssh32 removal (debugging escape hatch).
	KeepSSH bool `json:"keep_ssh,omitempty"`
	// DeletePreExistingSSH explicitly allows RestoreFull to remove an ssh32
	// installation that already existed on the router prior to companion install.
	DeletePreExistingSSH bool `json:"delete_pre_existing_ssh,omitempty"`
}

// RestoreResult reports what RestoreStock did.
type RestoreResult struct {
	Tier             RestoreTier `json:"tier"`
	Executed         []string    `json:"executed"`
	Residue          []string    `json:"residue,omitempty"`
	RestoredSwitches []string    `json:"restored_switches,omitempty"`
	Warnings         []string    `json:"warnings,omitempty"`
	ConfigBinPath    string      `json:"config_bin_path,omitempty"`
	Rebooted         bool        `json:"rebooted"`
	SSHKept          bool        `json:"ssh_kept"`
	TelnetClosed     bool        `json:"telnet_closed"`
	Partial          bool        `json:"partial,omitempty"`
	BackupDir        string      `json:"backup_dir,omitempty"`
}

// Firewall chains owned by ZTEPlus. Only these are ever touched.
var (
	captureChains = []struct{ tool, table, chain string }{
		{"iptables", "nat", "ZTEPLUS_DNS_REDIR"},
		{"iptables", "nat", "ZTEPLUS_TCP_REDIR"},
		{"iptables", "mangle", "ZTEPLUS_UDP_MARK"},
		{"iptables", "filter", "ZTEPLUS_FWD_GUARD"},
		{"iptables", "filter", "ZTEPLUS_SEC_GUARD"},
		{"iptables", "filter", "ZTEPLUS_PAUSED"},
		{"ip6tables", "filter", "ZTEPLUS_SEC_GUARD"},
		{"ip6tables", "filter", "ZTEPLUS_IPV6_ALLOW"},
		{"ip6tables", "filter", "ZTEPLUS_PAUSED"},
	}
	jumpParents = []struct{ tool, table, parent, target string }{
		{"iptables", "nat", "PREROUTING", "ZTEPLUS_DNS_REDIR"},
		{"iptables", "nat", "PREROUTING", "ZTEPLUS_TCP_REDIR"},
		{"iptables", "mangle", "PREROUTING", "ZTEPLUS_UDP_MARK"},
		{"iptables", "filter", "FORWARD", "ZTEPLUS_FWD_GUARD"},
		{"iptables", "filter", "INPUT", "ZTEPLUS_SEC_GUARD"},
		{"iptables", "filter", "INPUT", "ZTEPLUS_PAUSED"},
		{"iptables", "filter", "FORWARD", "ZTEPLUS_PAUSED"},
		{"ip6tables", "filter", "INPUT", "ZTEPLUS_SEC_GUARD"},
		{"ip6tables", "filter", "FORWARD", "ZTEPLUS_IPV6_ALLOW"},
		{"ip6tables", "filter", "INPUT", "ZTEPLUS_PAUSED"},
		{"ip6tables", "filter", "FORWARD", "ZTEPLUS_PAUSED"},
	}
)

// RestoreStock performs the two-tier recovery.
//
// standard: stop the daemon, purge the ZTEPLUS_* chains, remove the PluginInfo
// row, delete /Plugin/zteplus and /Plugin/apps/zteplus. SSH is preserved.
//
// full: everything above plus the ssh32 tree and its row, the silent-upgrade
// switches restored to their stock values, and optionally a selected config.bin
// restored through the stock web UI. Telnet is closed last.
func RestoreStock(ctx context.Context, req Request, deps Deps, opts RestoreOptions, emit ProgressFunc) (*RestoreResult, error) {
	if opts.Tier == "" {
		opts.Tier = RestoreStandard
	}
	if opts.Tier != RestoreStandard && opts.Tier != RestoreFull {
		return nil, fmt.Errorf("workflow: 未知的恢复档位 %q（standard | full）", opts.Tier)
	}
	if opts.Tier == RestoreFull && !opts.ConfirmFull {
		return nil, fmt.Errorf("workflow: 彻底还原会移除救援通道，必须显式确认")
	}

	// Pre-flight validation for optional config.bin restore BEFORE touching any
	// daemon, plugin directory, ssh32 tree, or Telnet switch.
	var (
		configBlob []byte
		webClient  WebAPI
	)
	if opts.Tier == RestoreFull && opts.RestoreConfigBin {
		if strings.TrimSpace(opts.ConfigBinPath) == "" {
			return nil, fmt.Errorf("workflow: 勾选了恢复 config.bin 但没有提供文件")
		}
		blob, readErr := os.ReadFile(opts.ConfigBinPath)
		if readErr != nil {
			return nil, fmt.Errorf("workflow: 无法读取 %s: %w", opts.ConfigBinPath, readErr)
		}
		container, decErr := ztecfg.DecodeAuto(blob)
		if decErr != nil {
			return nil, fmt.Errorf("workflow: %s 不是可解码的 config.bin: %w", opts.ConfigBinPath, decErr)
		}
		if xmlErr := ztecfg.ValidateWellFormed(container.XML); xmlErr != nil {
			return nil, fmt.Errorf("workflow: %s 解码后的 XML 无效: %w", opts.ConfigBinPath, xmlErr)
		}
		if req.WebPassword == "" {
			return nil, fmt.Errorf("workflow: 恢复 config.bin 需要原厂管理员密码")
		}
		web, webErr := deps.newWeb(req)
		if webErr != nil {
			return nil, webErr
		}
		defer web.CloseIdleConnections()
		if err := web.Login(ctx, req.WebPassword); err != nil {
			return nil, fmt.Errorf("workflow: 原厂 Web 登录失败（已中止，未改动路由器）: %w", err)
		}
		configBlob = blob
		webClient = web
	}

	tr, err := deps.openSSH(ctx, req)
	if err != nil || tr == nil {
		return nil, fmt.Errorf("workflow: 恢复需要可用的 SSH: %v", err)
	}
	defer func() { _ = tr.Close() }()

	res := &RestoreResult{Tier: opts.Tier, SSHKept: true}
	run := func(label, command string) error {
		if _, errOut, code, err := tr.Run(ctx, command); err != nil {
			return err
		} else if code != 0 {
			return fmt.Errorf("%s 失败（rc=%d）：%s", label, code, truncate(strings.TrimSpace(errOut), 160))
		}
		res.Executed = append(res.Executed, label)
		return nil
	}

	Emit(emit, StepPreflight, TotalSteps, "开始恢复", string(opts.Tier), LevelInfo, 10)

	// Read saved install-record.json (with local <workDir>/backups/*/install-record.json
	// fallback if /Plugin/zteplus was already removed by an earlier standard uninstall,
	// plus fallback ssh32 companion metadata) BEFORE deleting /Plugin/zteplus so
	// RestoreFull can restore original silent-upgrade switch values and respect
	// pre-existing SSH ownership.
	var (
		originalSwitches map[string]string
		preExistingSSH   bool
	)
	if rec, recErr := readRemoteInstallRecord(ctx, tr); recErr == nil && rec != nil {
		originalSwitches = cloneStringMap(rec.OriginalSwitches)
		preExistingSSH = rec.PreExistingSSH
	} else if localRec := readLocalInstallRecordFallback(req.WorkDirOrDefault(), req.HostOrDefault()); localRec != nil {
		originalSwitches = cloneStringMap(localRec.OriginalSwitches)
		preExistingSSH = localRec.PreExistingSSH
	}
	if sshMeta, metaErr := readSSHCompanionMeta(ctx, tr); metaErr == nil && sshMeta != nil {
		if len(originalSwitches) == 0 && len(sshMeta.OriginalSwitches) > 0 {
			originalSwitches = cloneStringMap(sshMeta.OriginalSwitches)
		}
		if sshMeta.PreExistingSSH {
			preExistingSSH = true
		}
	}

	// 1) Stop the daemon, launcher, and proxy core FIRST so the reconciler
	// cannot re-insert rules and /var/run/zteplus is not busy at umount.
	_ = run("执行 stop.sh", "/bin/sh "+AppDir+"/stop.sh 2>/dev/null || true")
	_ = run("结束残留进程",
		BusyBox+" pkill -f '/Plugin/apps/zteplus/[i]nit\\.sh' 2>/dev/null || true; "+
			BusyBox+" pkill -f '/var/run/zteplus/bin/[z]teplus' 2>/dev/null || true; "+
			BusyBox+" pkill -f '/var/run/zteplus/core/[m]eow-rs' 2>/dev/null || true; "+
			BusyBox+" pkill -f '/var/run/zteplus/core/[m]ihomo-lite' 2>/dev/null || true; "+
			BusyBox+" pkill -f '/var/run/zteplus/bin/[m]eow-rs' 2>/dev/null || true; "+
			BusyBox+" pkill -f '/var/run/zteplus/bin/[m]ihomo-lite' 2>/dev/null || true")
	if err := deps.sleep(ctx, time.Second); err != nil {
		return nil, err
	}
	_ = run("停止 zteplus 服务", "if [ -x "+AppDir+"/zteplus-watchdog-cleanup.sh ]; then ZTEPLUS_RUN_DIR=/var/run/zteplus /bin/sh "+AppDir+"/zteplus-watchdog-cleanup.sh; fi")
	Emit(emit, StepVerify, TotalSteps, "服务已停止", "", LevelInfo, 30)

	// 2) Remove only our firewall jumps, chains, and exact SideStore reflector rules.
	for _, j := range jumpParents {
		cmd := fmt.Sprintf(
			`n=0; while [ "$n" -lt 10 ]; do line=$(%s -t %s -S %s 2>/dev/null | %s grep -F -- "-j %s" | %s head -1); `+
				`[ -n "$line" ] || break; args=${line#-A %s }; %s -t %s -D %s $args 2>/dev/null || break; n=$((n+1)); done`,
			j.tool, j.table, j.parent, BusyBox, j.target, BusyBox, j.parent, j.tool, j.table, j.parent)
		_ = run("移除跳转 "+j.target, cmd)
	}
	for _, c := range captureChains {
		cmd := fmt.Sprintf(
			`n=0; while [ "$n" -lt 50 ]; do line=$(%s -t %s -S %s 2>/dev/null | %s grep -F -- "-A %s " | %s head -1); `+
				`[ -n "$line" ] || break; args=${line#-A %s }; %s -t %s -D %s $args 2>/dev/null || break; n=$((n+1)); done; `+
				`%s -t %s -F %s 2>/dev/null || true; %s -t %s -X %s 2>/dev/null || true`,
			c.tool, c.table, c.chain, BusyBox, c.chain, BusyBox, c.chain, c.tool, c.table, c.chain,
			c.tool, c.table, c.chain, c.tool, c.table, c.chain)
		_ = run("清理链 "+c.chain, cmd)
	}
	_ = run("清理 SideStore 规则与接口", sideStoreCleanupCommand())
	Emit(emit, StepVerify, TotalSteps, "防火墙链已清理", fmt.Sprintf("%d 条链", len(captureChains)), LevelInfo, 45)

	// 3) tmpfs / cgroup / package directories.
	_ = run("卸载 tmpfs", "umount /var/run/zteplus 2>/dev/null || true")
	_ = run("清理 cgroup", `for d in /sys/fs/cgroup/memory/zteplus-*; do [ -d "$d" ] && rmdir "$d" 2>/dev/null || true; done`)
	if rmErr := run("删除插件目录", "rm -rf "+PkgDir+" "+AppDir); rmErr != nil {
		res.Partial = true
		res.SSHKept = true
		res.Warnings = append(res.Warnings, "删除插件目录失败，已保留 SSH 救援通道："+safeErr(rmErr))
		return res, fmt.Errorf("workflow: %w（已保留 SSH 救援通道）", rmErr)
	}

	// 4) PluginInfo row.
	removed, err := deletePluginInfo(ctx, tr, "zteplus")
	if err != nil {
		res.Partial = true
		res.SSHKept = true
		return res, err
	}
	if removed {
		res.Executed = append(res.Executed, "删除 zteplus PluginInfo 行")
	}
	Emit(emit, StepPlugin, TotalSteps, "已卸载 ZTEPlus", "", LevelInfo, 65)

	// 5) Residue check while SSH is still alive (before full tier closes
	// dropbear or uploads config.bin + reboots). Never swallow errors or remove
	// rescue access when residue remains.
	residue, residueErr := checkResidue(ctx, tr)
	res.Residue = residue
	if residueErr != nil {
		res.Partial = true
		res.SSHKept = true
		res.TelnetClosed = false
		msg := "残留检查失败，为保护救援通道已保留 SSH 与 Telnet"
		res.Warnings = append(res.Warnings, msg+"："+safeErr(residueErr))
		Emit(emit, StepVerify, TotalSteps, msg, safeErr(residueErr), LevelWarn, 68)
		return res, fmt.Errorf("workflow: %s: %w", msg, residueErr)
	}
	if len(residue) > 0 {
		Emit(emit, StepVerify, TotalSteps, "仍有残留", strings.Join(residue, ", "), LevelWarn, 68)
		if opts.Tier == RestoreFull {
			res.Partial = true
			res.SSHKept = true
			res.TelnetClosed = false
			msg := fmt.Sprintf("清理存在残留（%s），为保护救援通道已保留 SSH 与 Telnet，未执行彻底清理", strings.Join(residue, ", "))
			res.Warnings = append(res.Warnings, msg)
			Emit(emit, StepSSH, TotalSteps, "检测到残留，已保留救援通道", strings.Join(residue, ", "), LevelWarn, 70)
			return res, fmt.Errorf("workflow: %s", msg)
		}
		res.Partial = true
	}

	if opts.Tier == RestoreFull {
		if opts.RestoreConfigBin {
			// When restoring a stock config.bin, the factory DB uploaded through
			// the stock web UI already removes zteplus/ssh32 PluginInfo rows and
			// disables Telnet before rebooting. Keep SSH & Telnet rescue channels
			// completely intact until UploadConfig is accepted so a rejected
			// upload never strands the router without rescue access.
			Emit(emit, StepUpload, TotalSteps, "回灌原厂 config.bin", opts.ConfigBinPath, LevelInfo, 80)
			if err := webClient.UploadConfig(ctx, configBlob); err != nil {
				res.Partial = true
				res.SSHKept = true
				res.TelnetClosed = false
				warn := "回灌原厂 config.bin 被拒绝，已保留 SSH 救援通道：" + safeErr(err)
				res.Warnings = append(res.Warnings, warn)
				Emit(emit, StepUpload, TotalSteps, "回灌被拒绝（已保留 SSH 救援通道）", safeErr(err), LevelWarn, 85)
				return res, fmt.Errorf("workflow: 回灌被拒绝（已保留 SSH 救援通道）: %w", err)
			}
			res.Executed = append(res.Executed, "回灌原厂 config.bin")

			keepSSH := opts.KeepSSH || (preExistingSSH && !opts.DeletePreExistingSSH)
			if opts.KeepSSH {
				Emit(emit, StepSSH, TotalSteps, "按要求保留 SSH", "", LevelWarn, 88)
			} else if preExistingSSH && !opts.DeletePreExistingSSH {
				warn := "检测到安装前设备已存在 SSH，未显式要求删除，已自动保留 ssh32"
				res.Warnings = append(res.Warnings, warn)
				Emit(emit, StepSSH, TotalSteps, "保留原有 SSH 固化", warn, LevelWarn, 88)
			} else {
				// Best-effort cleanup of ssh32 directories on flash now that
				// config.bin has been accepted (SSH may drop as reboot begins).
				_ = run("删除 ssh32 目录", "rm -rf "+SSH32Dir+" "+SSH32AppDir+" && sync")
				Emit(emit, StepSSH, TotalSteps, "已移除 SSH 固化", "", LevelInfo, 88)
			}
			res.SSHKept = keepSSH
			res.ConfigBinPath = opts.ConfigBinPath
			if err := webClient.WaitForReboot(ctx, WebPort, func(msg string) {
				Emit(emit, StepReboot, TotalSteps, "重启中", msg, LevelInfo, 92)
			}); err != nil {
				res.Partial = true
				return res, err
			}
			res.TelnetClosed = true
			res.Rebooted = true
		} else {
			// 6a) Restore saved original silent-upgrade switch values before
			// tearing down SSH.
			if len(originalSwitches) > 0 {
				restored, swErr := restoreUpgradeSwitches(ctx, tr, originalSwitches)
				if swErr != nil {
					res.Partial = true
					res.SSHKept = true
					res.TelnetClosed = false
					msg := "恢复原厂静默升级开关失败，已保留 SSH 救援通道"
					res.Warnings = append(res.Warnings, msg+"："+safeErr(swErr))
					Emit(emit, StepSSH, TotalSteps, msg, safeErr(swErr), LevelWarn, 70)
					return res, fmt.Errorf("workflow: %s: %w", msg, swErr)
				}
				res.RestoredSwitches = restored
				if len(restored) > 0 {
					res.Executed = append(res.Executed, "恢复原厂静默升级开关")
					Emit(emit, StepSSH, TotalSteps, "已恢复原厂静默升级开关", fmt.Sprintf("%d 项", len(restored)), LevelInfo, 71)
				}
			}

			stopDropbear := false
			// 6b) ssh32 tree and row (unless the operator kept it or SSH already
			// existed prior to companion install and removal wasn't explicitly requested).
			// Keep dropbear alive until all sendcmd / rm steps finish so an SSH-driven
			// restore never cuts its own branch mid-way.
			if opts.KeepSSH {
				res.SSHKept = true
				Emit(emit, StepSSH, TotalSteps, "按要求保留 SSH", "", LevelWarn, 72)
			} else if preExistingSSH && !opts.DeletePreExistingSSH {
				res.SSHKept = true
				warn := "检测到安装前设备已存在 SSH，未显式要求删除，已自动保留 ssh32"
				res.Warnings = append(res.Warnings, warn)
				Emit(emit, StepSSH, TotalSteps, "保留原有 SSH 固化", warn, LevelWarn, 72)
			} else {
				removedSSH, sshRowErr := deletePluginInfo(ctx, tr, "ssh32")
				if sshRowErr != nil {
					res.Partial = true
					res.SSHKept = true
					res.TelnetClosed = false
					return res, fmt.Errorf("workflow: 删除 ssh32 PluginInfo 行失败（已保留 SSH）: %w", sshRowErr)
				}
				if removedSSH {
					res.Executed = append(res.Executed, "删除 ssh32 PluginInfo 行")
				}
				if rmSSHErr := run("删除 ssh32 目录", "rm -rf "+SSH32Dir+" "+SSH32AppDir); rmSSHErr != nil {
					res.Partial = true
					res.SSHKept = true
					res.TelnetClosed = false
					return res, fmt.Errorf("workflow: %w（已保留 dropbear 进程）", rmSSHErr)
				}
				res.SSHKept = false
				stopDropbear = true
				Emit(emit, StepSSH, TotalSteps, "已移除 SSH 固化", "", LevelInfo, 75)
			}

			// 7) Close Telnet while the transport is still alive (matching telnet.go).
			// Only mark TelnetClosed=true when every sendcmd + DB save succeeds with rc=0.
			telnetSteps := []struct{ label, cmd string }{
				{"关闭 Telnet", "sendcmd 1 DB set TelnetCfg 0 TS_Enable 0"},
				{"关闭 WAN Telnet", "sendcmd 1 DB set TelnetCfg 0 Wan_Enable 0"},
				{"关闭 LAN Telnet", "sendcmd 1 DB set TelnetCfg 0 Lan_Enable 0"},
			}
			if rowIdx, ok := findPortControlTelnetRow(ctx, tr); ok {
				telnetSteps = append(telnetSteps, struct{ label, cmd string }{
					"关闭 PortControl Telnet",
					fmt.Sprintf("sendcmd 1 DB set PortControl %d ServIPMode 0", rowIdx),
				})
			}
			telnetSteps = append(telnetSteps, struct{ label, cmd string }{
				"保存数据库", "sendcmd 1 DB save && sync",
			})
			var telnetErr error
			for _, st := range telnetSteps {
				if err := run(st.label, st.cmd); err != nil {
					telnetErr = err
					break
				}
			}
			if telnetErr != nil {
				res.TelnetClosed = false
				res.Partial = true
				warn := "关闭 Telnet 失败：" + safeErr(telnetErr)
				res.Warnings = append(res.Warnings, warn)
				Emit(emit, StepTelnet, TotalSteps, "关闭 Telnet 失败", safeErr(telnetErr), LevelWarn, 80)
				return res, fmt.Errorf("workflow: %w", telnetErr)
			}
			_ = run("停止 telnetd", BusyBox+" killall telnetd 2>/dev/null || true")
			res.TelnetClosed = true

			// Stop dropbear last in a detached session so the final SSH reply returns cleanly.
			if stopDropbear {
				_ = run("停止 dropbear", "setsid /bin/sh -c 'sleep 1; "+BusyBox+" killall dropbear 2>/dev/null || true' </dev/null >/dev/null 2>&1 &")
			}
		}
	}

	Emit(emit, StepDone, TotalSteps, "恢复完成",
		fmt.Sprintf("%s 档 · 执行 %d 步", opts.Tier, len(res.Executed)), LevelDone, 100)
	return res, nil
}

// sideStoreCleanupCommand builds the exact-match FORWARD rule cleanup command
// mirroring zteplus-watchdog-cleanup.sh. Only rules strictly referencing BOTH
// br0 and sidestore together with 10.7.0.1/32 and -j ACCEPT (plus their
// conntrack/state RELATED,ESTABLISHED variants) are ever deleted.
func sideStoreCleanupCommand() string {
	specs := []string{
		"-d 10.7.0.1/32 -i br0 -o sidestore -j ACCEPT",
		"-s 10.7.0.1/32 -i sidestore -o br0 -j ACCEPT",
		"-i br0 -o sidestore -d 10.7.0.1/32 -j ACCEPT",
		"-i sidestore -o br0 -s 10.7.0.1/32 -j ACCEPT",
		"-d 10.7.0.1/32 -i br0 -o sidestore -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT",
		"-d 10.7.0.1/32 -i br0 -o sidestore -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT",
		"-s 10.7.0.1/32 -i sidestore -o br0 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT",
		"-s 10.7.0.1/32 -i sidestore -o br0 -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT",
		"-d 10.7.0.1/32 -i br0 -o sidestore -m state --state RELATED,ESTABLISHED -j ACCEPT",
		"-d 10.7.0.1/32 -i br0 -o sidestore -m state --state ESTABLISHED,RELATED -j ACCEPT",
		"-s 10.7.0.1/32 -i sidestore -o br0 -m state --state RELATED,ESTABLISHED -j ACCEPT",
		"-s 10.7.0.1/32 -i sidestore -o br0 -m state --state ESTABLISHED,RELATED -j ACCEPT",
	}
	var quoted []string
	for _, s := range specs {
		quoted = append(quoted, shellQuote(s))
	}
	return fmt.Sprintf(
		`for spec in %s; do `+
			`n=0; while [ "$n" -lt 10 ]; do line=$(iptables -t filter -S FORWARD 2>/dev/null | %s grep -Fx -- "-A FORWARD $spec" | %s head -1); `+
			`[ -n "$line" ] || break; args=${line#-A FORWARD }; iptables -t filter -D FORWARD $args 2>/dev/null || break; n=$((n+1)); done; `+
			`done; ip link del sidestore 2>/dev/null || true`,
		strings.Join(quoted, " "), BusyBox, BusyBox)
}

func isSafeSwitchValue(v string) bool {
	if v == "" || len(v) > 32 {
		return false
	}
	for _, r := range v {
		if !((r >= '0' && r <= '9') || (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z')) {
			return false
		}
	}
	return true
}

// restoreUpgradeSwitches writes back the saved pre-install values of the four
// stock silent-upgrade switches and persists the DB.
func restoreUpgradeSwitches(ctx context.Context, tr Transport, original map[string]string) ([]string, error) {
	var restored []string
	for _, sw := range UpgradeSwitches {
		table, row, field := sw[0], sw[1], sw[2]
		key := table + "." + field
		origVal, ok := original[key]
		if !ok {
			continue
		}
		origVal = strings.TrimSpace(origVal)
		if !isSafeSwitchValue(origVal) {
			return restored, fmt.Errorf("开关 %s 原始值 %q 非法", key, origVal)
		}
		cmd := fmt.Sprintf("sendcmd 1 DB set %s %s %s %s", table, row, field, origVal)
		if _, errOut, code, err := tr.Run(ctx, cmd); err != nil {
			return restored, err
		} else if code != 0 {
			return restored, fmt.Errorf("恢复 %s=%s 失败（rc=%d）：%s", key, origVal, code, truncate(strings.TrimSpace(errOut), 160))
		}
		restored = append(restored, key+"="+origVal)
	}
	if len(restored) == 0 {
		return nil, nil
	}
	if _, errOut, code, err := tr.Run(ctx, "sendcmd 1 DB save && sync"); err != nil {
		return restored, err
	} else if code != 0 {
		return restored, fmt.Errorf("保存恢复后的升级开关失败（rc=%d）：%s", code, truncate(strings.TrimSpace(errOut), 160))
	}
	return restored, nil
}

// checkResidue reports any remaining ZTEPLUS_* / SideStore rules or directories.
func checkResidue(ctx context.Context, tr Transport) ([]string, error) {
	cmd := fmt.Sprintf(
		`echo iptables=$( (iptables -t nat -S 2>/dev/null; iptables -t mangle -S 2>/dev/null; iptables -S 2>/dev/null) | %s grep -Ec "ZTEPLUS_|(sidestore.*10\.7\.0\.1|10\.7\.0\.1.*sidestore)" ); `+
			`echo ip6tables=$(ip6tables -S 2>/dev/null | %s grep -Ec "ZTEPLUS_|(sidestore.*10\.7\.0\.1|10\.7\.0\.1.*sidestore)"); `+
			"echo pkg=$([ -e %s ] && echo 1 || echo 0); "+
			"echo app=$([ -e %s ] && echo 1 || echo 0); "+
			`echo mount=$(mount 2>/dev/null | %s grep -c " /var/run/zteplus ")`,
		BusyBox, BusyBox, PkgDir, AppDir, BusyBox)
	out, _, code, err := tr.Run(ctx, cmd)
	if err != nil {
		return nil, err
	}
	if code != 0 {
		return nil, fmt.Errorf("residue check failed (rc=%d)", code)
	}
	var residue []string
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if !strings.Contains(line, "=") {
			continue
		}
		parts := strings.SplitN(line, "=", 2)
		if strings.TrimSpace(parts[1]) != "0" && strings.TrimSpace(parts[1]) != "" {
			residue = append(residue, parts[0])
		}
	}
	return residue, nil
}

// readLocalInstallRecordFallback scans <workDir>/backups/*/install-record.json
// and returns the most recent record matching host, so RestoreFull can still
// recover OriginalSwitches and PreExistingSSH after an earlier standard
// uninstall removed /Plugin/zteplus/install-record.json.
func readLocalInstallRecordFallback(workDir, host string) *installRecord {
	if strings.TrimSpace(workDir) == "" {
		return nil
	}
	backupsDir := filepath.Join(workDir, "backups")
	entries, err := os.ReadDir(backupsDir)
	if err != nil {
		return nil
	}
	wantHost := strings.TrimSpace(host)
	type candidate struct {
		rec     installRecord
		dirName string
		modTime time.Time
	}
	var matches []candidate
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		recPath := filepath.Join(backupsDir, e.Name(), RecordName)
		info, statErr := os.Stat(recPath)
		if statErr != nil || info.IsDir() {
			continue
		}
		raw, readErr := os.ReadFile(recPath)
		if readErr != nil || len(strings.TrimSpace(string(raw))) == 0 {
			continue
		}
		var rec installRecord
		if unmarshalErr := json.Unmarshal(raw, &rec); unmarshalErr != nil {
			continue
		}
		if wantHost != "" && !strings.EqualFold(strings.TrimSpace(rec.Host), wantHost) {
			continue
		}
		matches = append(matches, candidate{
			rec:     rec,
			dirName: e.Name(),
			modTime: info.ModTime(),
		})
	}
	if len(matches) == 0 {
		return nil
	}
	sort.Slice(matches, func(i, j int) bool {
		if matches[i].rec.CreatedAt != matches[j].rec.CreatedAt {
			return matches[i].rec.CreatedAt > matches[j].rec.CreatedAt
		}
		if !matches[i].modTime.Equal(matches[j].modTime) {
			return matches[i].modTime.After(matches[j].modTime)
		}
		return matches[i].dirName > matches[j].dirName
	})
	best := matches[0].rec
	return &best
}
