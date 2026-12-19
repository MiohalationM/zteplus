package workflow

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"zteplus-companion/core/sshclient"
	"zteplus-companion/core/ztecfg"
)

// sshOwnership classifies whether /Plugin/ssh32 was installed by this tool,
// already existed prior to companion use, or has no verifiable ownership record.
type sshOwnership string

const (
	sshOwnershipOwned       sshOwnership = "owned"
	sshOwnershipPreExisting sshOwnership = "pre_existing"
	sshOwnershipUnknown     sshOwnership = "unknown"
)

// resolveSSHOwnership determines SSH ownership from all available metadata
// sources. Any valid record asserting PreExistingSSH=true wins (conservative on
// conflict); if no valid record exists at all, ownership is unknown.
func resolveSSHOwnership(remoteRec, localRec *installRecord, sshMeta *sshCompanionMeta) sshOwnership {
	valid := 0
	if remoteRec != nil {
		valid++
		if remoteRec.PreExistingSSH {
			return sshOwnershipPreExisting
		}
	}
	if localRec != nil {
		valid++
		if localRec.PreExistingSSH {
			return sshOwnershipPreExisting
		}
	}
	if sshMeta != nil {
		valid++
		if sshMeta.PreExistingSSH {
			return sshOwnershipPreExisting
		}
	}
	if valid == 0 {
		return sshOwnershipUnknown
	}
	return sshOwnershipOwned
}

// shouldKeepSSH is the single SSH retention policy shared by both the
// config.bin restore path and the in-place full restore path.
func shouldKeepSSH(opts RestoreOptions, ownership sshOwnership) (keep bool, title string, warning string) {
	if opts.KeepSSH {
		return true, "按要求保留 SSH", ""
	}
	if opts.DeletePreExistingSSH {
		return false, "", ""
	}
	switch ownership {
	case sshOwnershipPreExisting:
		return true, "保留原有 SSH 固化", "检测到安装前设备已存在 SSH，未显式要求删除，已自动保留 ssh32"
	case sshOwnershipUnknown:
		return true, "保留未知归属 SSH 固化", "未找到安装归属记录，无法确认 ssh32 是否由本工具创建，已自动保留原有 SSH；如需一并移除请勾选删除已有 SSH"
	default:
		return false, "", ""
	}
}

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
	// AllowTelnetFallback lets RestoreStock automatically unlock temporary LAN
	// Telnet using the stock Web admin password when the local device does not
	// have a working SSH private key (e.g. a second computer or after losing keys).
	// Temporary Telnet is always closed again before returning.
	AllowTelnetFallback bool `json:"allow_telnet_fallback,omitempty"`
	// RebootAfter reboots the router cleanly after full in-place restore finishes
	// and waits for it to come back online so all in-memory processes and /dev
	// mounts return to a pristine factory state.
	RebootAfter bool `json:"reboot_after,omitempty"`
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
	profile, err := resolveProfile(req.ProfileID)
	if err != nil {
		return nil, err
	}

	// Pre-flight validation for optional config.bin restore BEFORE touching any
	// daemon, plugin directory, ssh32 tree, or Telnet switch.
	var (
		configBlob        []byte
		webClient         WebAPI
		preflightWarnings []string
		configHasSSH32Row bool
		backupProfileID   string
		targetProfileID   string
	)
	if opts.Tier == RestoreFull && opts.RestoreConfigBin {
		if strings.TrimSpace(opts.ConfigBinPath) == "" {
			return nil, fmt.Errorf("workflow: 勾选了恢复 config.bin 但没有提供文件")
		}
		cfgDir := filepath.Dir(opts.ConfigBinPath)
		manifestShaPath := filepath.Join(cfgDir, "manifest.sha256")
		manifestJSONPath := filepath.Join(cfgDir, "manifest.json")
		hasManifest := false
		for _, p := range []string{manifestShaPath, manifestJSONPath} {
			if _, statErr := os.Stat(p); statErr == nil {
				hasManifest = true
			} else if !errors.Is(statErr, os.ErrNotExist) {
				return nil, fmt.Errorf("workflow: 无法检查备份校验清单 %s: %w", p, statErr)
			}
		}
		var manifestProfileID string
		if hasManifest {
			if err := VerifyManifest(cfgDir); err != nil {
				return nil, fmt.Errorf("workflow: 备份目录校验清单验证失败，已取消导入配置备份: %w", err)
			}
			baseName := filepath.Base(opts.ConfigBinPath)
			listedInManifest := false
			if rawManifest, readErr := os.ReadFile(manifestJSONPath); readErr == nil {
				var m Manifest
				if unmErr := json.Unmarshal(rawManifest, &m); unmErr == nil {
					for _, entry := range m.Files {
						if filepath.Clean(entry.Path) == baseName {
							listedInManifest = true
							break
						}
					}
					if listedInManifest {
						manifestProfileID = strings.TrimSpace(m.ProfileID)
						if mh := strings.TrimSpace(m.Host); mh != "" && !strings.EqualFold(mh, req.HostOrDefault()) {
							return nil, fmt.Errorf("workflow: 备份清单记录的主机为 %s，与当前目标路由器 %s 不一致，已取消导入配置备份", mh, req.HostOrDefault())
						}
					}
				}
			}
			if !listedInManifest {
				preflightWarnings = append(preflightWarnings,
					fmt.Sprintf("所选文件 %s 未登记在同目录校验清单（manifest.json）中，已跳过该文件清单哈希校验按外部救砖文件继续", baseName))
			}
		} else {
			preflightWarnings = append(preflightWarnings, "所选 config.bin 不含校验清单（manifest.sha256），已跳过清单校验按外部救砖文件继续")
		}

		blob, readErr := os.ReadFile(opts.ConfigBinPath)
		if readErr != nil {
			return nil, fmt.Errorf("workflow: 无法读取 %s: %w", opts.ConfigBinPath, readErr)
		}
		container, decErr := ztecfg.DecodeAuto(blob)
		if decErr != nil {
			return nil, fmt.Errorf("workflow: %s 不是可解码的 config.bin: %w", opts.ConfigBinPath, decErr)
		}
		if matched, ok := ztecfg.ProfileByKey(container.Key); ok {
			backupProfileID = matched.ID
		} else if !isAutoProfileID(manifestProfileID) {
			backupProfileID = manifestProfileID
		}
		backupProfile := profile
		if backupProfileID != "" {
			if matched, ok := ztecfg.ProfileByID(backupProfileID); ok {
				backupProfile = matched
				if isAutoProfileID(req.ProfileID) {
					profile = matched
				}
			}
		}
		if xmlErr := ztecfg.ValidateWellFormed(container.XML); xmlErr != nil {
			return nil, fmt.Errorf("workflow: %s 解码后的 XML 无效: %w", opts.ConfigBinPath, xmlErr)
		}
		if telErr := checkConfigBinTelnetClosed(container.XML, backupProfile); telErr != nil {
			return nil, fmt.Errorf("workflow: %s 为开启 Telnet 后导出的备份（%v），非纯净原厂备份；如需保留当前网络设置，请留空不选文件直接执行彻底恢复原厂", opts.ConfigBinPath, telErr)
		}
		hasZTEPlus, hasSSH32, plugErr := inspectConfigBinPlugins(container.XML)
		if plugErr != nil {
			return nil, fmt.Errorf("workflow: 解析 %s 中的 PluginInfo 失败: %w", opts.ConfigBinPath, plugErr)
		}
		if hasZTEPlus {
			return nil, fmt.Errorf("workflow: %s 为安装 ZTEPlus 后的配置快照（含 zteplus 插件行，非纯净原厂备份）；无需选文件即可直接彻底恢复原厂并保留当前网络设置", opts.ConfigBinPath)
		}
		configHasSSH32Row = hasSSH32
		if configHasSSH32Row && !opts.KeepSSH && opts.DeletePreExistingSSH {
			return nil, fmt.Errorf("workflow: %s 包含 ssh32 插件行（非纯净原厂备份），已取消导入配置备份；如需移除全部 SSH 请留空不选文件直接彻底恢复原厂", opts.ConfigBinPath)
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
		if !isAutoProfileID(req.ProfileID) {
			targetProfileID = profile.ID
		}
		if info, infoErr := web.DeviceInfo(ctx); infoErr == nil {
			if matched, ok := ztecfg.ProfileByBoardOrModel(info.Model, ""); ok {
				if isAutoProfileID(req.ProfileID) {
					profile = matched
					targetProfileID = matched.ID
				} else if !strings.EqualFold(matched.ID, targetProfileID) {
					return nil, fmt.Errorf("workflow: 已固定机型档案 %s，但路由器原厂页面报告机型为 %s（档案 %s），已中止导入配置备份（未改动路由器）", targetProfileID, info.Model, matched.ID)
				}
			}
		}
		if targetProfileID != "" && backupProfileID != "" && !strings.EqualFold(targetProfileID, backupProfileID) {
			return nil, fmt.Errorf("workflow: 所选 config.bin 属于机型档案 %s，与当前目标路由器档案 %s 不一致，已中止导入配置备份（未改动路由器）", backupProfileID, targetProfileID)
		}
		configBlob = blob
		webClient = web
	}

	var (
		tr                 Transport
		telnetBootstrapped bool
	)
	tr, err = deps.openSSH(ctx, req)
	if err == nil && tr != nil && opts.Tier == RestoreFull && opts.RestoreConfigBin && backupProfileID != "" {
		if btOut, _, btCode, btErr := tr.Run(ctx, "cat /proc/capability/boardtype 2>/dev/null"); btErr == nil && btCode == 0 {
			bt := strings.TrimSpace(btOut)
			if matched, ok := ztecfg.ProfileByBoardOrModel("", bt); ok {
				if targetProfileID != "" && !strings.EqualFold(matched.ID, targetProfileID) {
					_ = tr.Close()
					return nil, fmt.Errorf("workflow: 已固定机型档案 %s，但路由器 boardtype=%s 属于机型档案 %s，已中止导入配置备份（未改动路由器）", targetProfileID, bt, matched.ID)
				}
				if !strings.EqualFold(matched.ID, backupProfileID) {
					_ = tr.Close()
					return nil, fmt.Errorf("workflow: 所选 config.bin 属于机型档案 %s，但路由器 boardtype=%s 属于机型档案 %s，已中止导入配置备份（未改动路由器）", backupProfileID, bt, matched.ID)
				}
				if isAutoProfileID(req.ProfileID) {
					profile = matched
				}
			}
		}
	}
	if err != nil || tr == nil {
		if errors.Is(err, sshclient.ErrHostKeyChanged) {
			return nil, fmt.Errorf("workflow: SSH 主机指纹已变更，拒绝自动回退到明文 Telnet: %w", err)
		}
		if opts.AllowTelnetFallback && (req.WebPassword != "" || req.TelnetPassword != "") {
			if opts.Tier == RestoreFull && !opts.RestoreConfigBin && req.WebPassword != "" {
				if preflightStockCleanOverWeb(ctx, req, deps, profile, emit) {
					res := &RestoreResult{
						Tier:         opts.Tier,
						Executed:     []string{"预检确认路由器当前已是纯净原厂状态（跳过重启与写入）"},
						Warnings:     preflightWarnings,
						Rebooted:     false,
						SSHKept:      false,
						TelnetClosed: true,
					}
					Emit(emit, StepDone, TotalSteps, "恢复完成", "预检确认路由器当前已是纯净原厂状态（跳过重启与写入）", LevelDone, 100)
					return res, nil
				}
			}
			Emit(emit, StepTelnet, TotalSteps, "本机暂无可用 SSH 私钥，自动走原厂密码开启临时通道执行恢复",
				"恢复完成后会自动关闭临时 Telnet", LevelInfo, 8)
			var openErr error
			tr, telnetBootstrapped, openErr = openWriteTransport(ctx, req, deps, nil, emit)
			if openErr != nil || tr == nil {
				return nil, fmt.Errorf("workflow: 无法建立恢复通道（SSH 不可用且自动开启临时 Telnet 失败）: %v", openErr)
			}
		} else {
			return nil, fmt.Errorf("workflow: 恢复需要可用的 SSH: %v", err)
		}
	}
	defer func() { _ = tr.Close() }()

	res := &RestoreResult{Tier: opts.Tier, SSHKept: true, Warnings: preflightWarnings}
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

	// Read all ownership and original switch records BEFORE stopping services or
	// deleting /Plugin/zteplus (S1 + S5).
	remoteRec, _ := readRemoteInstallRecord(ctx, tr)
	localRec := readLocalInstallRecordFallback(req.WorkDirOrDefault(), req.HostOrDefault())
	sshMeta, _ := readSSHCompanionMeta(ctx, tr)
	ownership := resolveSSHOwnership(remoteRec, localRec, sshMeta)
	keepSSH, keepTitle, keepWarn := shouldKeepSSH(opts, ownership)

	var originalSwitches map[string]string
	for _, cand := range []map[string]string{
		func() map[string]string {
			if remoteRec != nil {
				return remoteRec.OriginalSwitches
			}
			return nil
		}(),
		func() map[string]string {
			if localRec != nil {
				return localRec.OriginalSwitches
			}
			return nil
		}(),
		func() map[string]string {
			if sshMeta != nil {
				return sshMeta.OriginalSwitches
			}
			return nil
		}(),
		readLocalUpgradeSwitchesFallback(req.WorkDirOrDefault(), req.HostOrDefault()),
	} {
		if len(cand) > 0 {
			originalSwitches = cloneStringMap(cand)
			break
		}
	}

	// Reject config.bin containing ssh32 when we are not keeping SSH, BEFORE
	// executing any stop/flush/delete commands.
	if opts.Tier == RestoreFull && opts.RestoreConfigBin && configHasSSH32Row && !keepSSH {
		return nil, fmt.Errorf("workflow: %s 包含 ssh32 插件行（非纯净原厂备份），已取消导入配置备份；如需彻底恢复原厂请留空不选文件直接执行", opts.ConfigBinPath)
	}

	// Pre-check PluginInfo StartCMD ownership BEFORE stopping daemons, purging
	// firewall chains, or deleting directories (S2).
	rowsBefore, err := readPluginInfoRows(ctx, tr)
	if err != nil {
		return nil, fmt.Errorf("workflow: 无法读取 PluginInfo，已中止恢复（未改动路由器）: %w", err)
	}
	if _, err := resolvePluginRow(rowsBefore, "zteplus"); err != nil {
		return nil, err
	}
	if opts.Tier == RestoreFull && !opts.RestoreConfigBin && !keepSSH {
		if _, err := resolvePluginRow(rowsBefore, "ssh32"); err != nil {
			return nil, err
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
		res.Warnings = append(res.Warnings,
			fmt.Sprintf("卸载后仍检测到残留项：%s（已保留 SSH 救援通道以便手动排查）", strings.Join(residue, ", ")))
	}

	if opts.Tier == RestoreFull {
		if opts.RestoreConfigBin {
			// When restoring a stock config.bin, the factory DB uploaded through
			// the stock web UI already removes zteplus/ssh32 PluginInfo rows and
			// disables Telnet before rebooting. Keep SSH & Telnet rescue channels
			// completely intact until UploadConfig is accepted so a rejected
			// upload never strands the router without rescue access.
			Emit(emit, StepUpload, TotalSteps, "导入原厂配置备份", opts.ConfigBinPath, LevelInfo, 80)
			if err := webClient.UploadConfig(ctx, configBlob); err != nil {
				res.Partial = true
				res.SSHKept = true
				res.TelnetClosed = false
				warn := "导入原厂配置备份被拒绝，已保留 SSH 救援通道：" + safeErr(err)
				res.Warnings = append(res.Warnings, warn)
				Emit(emit, StepUpload, TotalSteps, "导入配置备份被拒绝（已保留 SSH 救援通道）", safeErr(err), LevelWarn, 85)
				return res, fmt.Errorf("workflow: 导入配置备份被拒绝（已保留 SSH 救援通道）: %w", err)
			}
			res.Executed = append(res.Executed, "导入原厂配置备份")

			if keepSSH {
				if keepWarn != "" {
					res.Warnings = append(res.Warnings, keepWarn)
				}
				if !configHasSSH32Row {
					res.Warnings = append(res.Warnings, "导入的原厂 config.bin 不含 ssh32 自启行，重启后仅保留 /Plugin/ssh32 目录文件，SSH 不会自启")
				}
				Emit(emit, StepSSH, TotalSteps, keepTitle, keepWarn, LevelWarn, 88)
			} else {
				// Clean up ssh32 directories on flash now that config.bin has been
				// accepted; surface any failure as a partial warning (SSH may drop as reboot begins).
				if rmSSHErr := run("删除 ssh32 目录", "rm -rf "+SSH32Dir+" "+SSH32AppDir+" && sync"); rmSSHErr != nil {
					res.Partial = true
					warn := "导入配置后清理 ssh32 目录失败（路由器可能已开始重启，若重启后仍有残留请按需复查）：" + safeErr(rmSSHErr)
					res.Warnings = append(res.Warnings, warn)
					Emit(emit, StepSSH, TotalSteps, "清理 ssh32 目录未确认完成", safeErr(rmSSHErr), LevelWarn, 88)
				} else {
					Emit(emit, StepSSH, TotalSteps, "已移除 SSH 固化", "", LevelInfo, 88)
				}
			}
			res.SSHKept = keepSSH
			res.ConfigBinPath = opts.ConfigBinPath
			if err := webClient.WaitForReboot(ctx, WebPort, emitRebootWaitProgress(emit, 88, 95)); err != nil {
				res.Partial = true
				return res, err
			}
			res.Rebooted = true
			if verifyTelnetPort(ctx, req.HostOrDefault(), false, deps) {
				res.TelnetClosed = true
				Emit(emit, StepTelnet, TotalSteps, "已确认 Telnet 端口关闭", fmt.Sprintf(":%d", TelnetPort), LevelInfo, 96)
			} else {
				res.TelnetClosed = false
				res.Partial = true
				warn := fmt.Sprintf("路由器重启后实测 Telnet 端口（:%d）仍处于开放状态，请检查导入的配置备份并手动关闭 Telnet", TelnetPort)
				res.Warnings = append(res.Warnings, warn)
				Emit(emit, StepTelnet, TotalSteps, "重启后 Telnet 端口仍开放", warn, LevelWarn, 96)
			}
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
			// 6b) ssh32 tree and row (shared policy with config.bin branch).
			// Keep dropbear alive until all sendcmd / rm steps finish so an SSH-driven
			// restore never cuts its own branch mid-way.
			if keepSSH {
				res.SSHKept = true
				if keepWarn != "" {
					res.Warnings = append(res.Warnings, keepWarn)
				}
				Emit(emit, StepSSH, TotalSteps, keepTitle, keepWarn, LevelWarn, 72)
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
			telnetTbl := profile.TelnetTableName()
			pcTbl := profile.PortControlTableName()
			telnetSteps := []struct{ label, cmd string }{
				{"关闭 Telnet", fmt.Sprintf("sendcmd 1 DB set %s 0 TS_Enable 0", telnetTbl)},
				{"关闭 WAN Telnet", fmt.Sprintf("sendcmd 1 DB set %s 0 Wan_Enable 0", telnetTbl)},
				{"关闭 LAN Telnet", fmt.Sprintf("sendcmd 1 DB set %s 0 Lan_Enable 0", telnetTbl)},
			}
			if rowIdx, ok := findPortControlTelnetRowProfile(ctx, tr, profile); ok {
				telnetSteps = append(telnetSteps, struct{ label, cmd string }{
					"关闭 PortControl Telnet",
					fmt.Sprintf("sendcmd 1 DB set %s %d ServIPMode 0", pcTbl, rowIdx),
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
			if opts.RebootAfter {
				// Cleanly reboot the router right after DB save & flash cleanup
				// so every in-RAM process and /dev mount returns to factory state,
				// then wait with a smooth calming progress bar until back online.
				Emit(emit, StepReboot, TotalSteps, "正在重启路由器（请勿断电）", "网络与 Wi-Fi 将短暂中断约 1–2 分钟，重启后自动复检上线", LevelInfo, 78)
				_ = run("重启路由器", "("+BusyBox+" setsid /bin/sh -c 'sleep 1; sync; /sbin/reboot 2>/dev/null || reboot 2>/dev/null || "+BusyBox+" reboot' </dev/null >/dev/null 2>&1 &)")
				_ = tr.Close()
				res.TelnetClosed = true
				if web, webErr := deps.newWeb(req); webErr == nil {
					defer web.CloseIdleConnections()
					if wErr := web.WaitForReboot(ctx, WebPort, emitRebootWaitProgress(emit, 80, 95)); wErr != nil {
						res.Partial = true
						res.Warnings = append(res.Warnings, "等待路由器重启超时："+safeErr(wErr))
						Emit(emit, StepReboot, TotalSteps, "等待重启超时", safeErr(wErr), LevelWarn, 95)
					} else {
						res.Rebooted = true
					}
				} else {
					_ = deps.sleep(ctx, 3*time.Second)
				}
				host := req.HostOrDefault()
				if stopDropbear && !verifyPortClosed(ctx, host, SSHPort, deps) {
					res.Partial = true
					warn := fmt.Sprintf("重启后仍检测到 SSH 端口（:%d）开放，请检查设备状态", SSHPort)
					res.Warnings = append(res.Warnings, warn)
					Emit(emit, StepSSH, TotalSteps, "重启后 SSH 端口仍开放", warn, LevelWarn, 96)
				}
				if !verifyTelnetPort(ctx, host, false, deps) {
					res.TelnetClosed = false
					res.Partial = true
					warn := fmt.Sprintf("重启后仍检测到 Telnet 端口（:%d）开放，请检查设备状态", TelnetPort)
					res.Warnings = append(res.Warnings, warn)
					Emit(emit, StepTelnet, TotalSteps, "重启后 Telnet 端口仍开放", warn, LevelWarn, 97)
				}
			} else {
				if telnetBootstrapped {
					// Running over Telnet itself: stop dropbear synchronously first
					// (using PID file + /proc cmdline matching because BE5100 launches
					// dropbear via /lib/ld-linux.so.3 so /proc/<pid>/comm is ld-linux.so.3),
					// then detach killall telnetd so the final reply returns cleanly.
					if stopDropbear {
						_ = run("停止 dropbear", stopDropbearCmd(false))
					}
					_ = run("停止 telnetd", stopTelnetdCmd(true))
					res.TelnetClosed = true
				} else {
					_ = run("停止 telnetd", stopTelnetdCmd(false))
					res.TelnetClosed = true

					// Stop dropbear last in a detached session so the final SSH reply returns cleanly.
					if stopDropbear {
						_ = run("停止 dropbear", stopDropbearCmd(true))
					}
				}

				// Close the management transport before probing so our own TCP
				// session does not keep dropbear/telnetd sockets alive, then verify
				// the live port states honestly.
				_ = tr.Close()
				if stopDropbear || telnetBootstrapped {
					_ = deps.sleep(ctx, 1500*time.Millisecond)
				}
				host := req.HostOrDefault()
				if stopDropbear && !verifyPortClosed(ctx, host, SSHPort, deps) {
					res.Partial = true
					warn := fmt.Sprintf("已清理闪存中的 SSH 自启与文件，但内存中 SSH 进程仍在监听 :%d（重启路由器一次即可彻底关闭）", SSHPort)
					res.Warnings = append(res.Warnings, warn)
					Emit(emit, StepSSH, TotalSteps, "SSH 端口仍在内存监听（重启后彻底关闭）", warn, LevelWarn, 92)
				}
				if !verifyTelnetPort(ctx, host, false, deps) {
					res.TelnetClosed = false
					res.Partial = true
					warn := fmt.Sprintf("已将原厂配置数据库中的 Telnet 设为关闭，但内存中 telnetd 仍监听 :%d（重启路由器一次即可彻底关闭）", TelnetPort)
					res.Warnings = append(res.Warnings, warn)
					Emit(emit, StepTelnet, TotalSteps, "Telnet 端口仍在内存监听（重启后彻底关闭）", warn, LevelWarn, 96)
				}
			}
		}
	} else if telnetBootstrapped {
		// Standard uninstall triggered temporary LAN Telnet because this machine
		// lacked an SSH key; always close the temporary Telnet before returning.
		Emit(emit, StepTelnet, TotalSteps, "关闭临时 Telnet 通道", "", LevelInfo, 90)
		telnetTbl := profile.TelnetTableName()
		pcTbl := profile.PortControlTableName()
		telnetSteps := []struct{ label, cmd string }{
			{"关闭 Telnet", fmt.Sprintf("sendcmd 1 DB set %s 0 TS_Enable 0", telnetTbl)},
			{"关闭 WAN Telnet", fmt.Sprintf("sendcmd 1 DB set %s 0 Wan_Enable 0", telnetTbl)},
			{"关闭 LAN Telnet", fmt.Sprintf("sendcmd 1 DB set %s 0 Lan_Enable 0", telnetTbl)},
		}
		if rowIdx, ok := findPortControlTelnetRowProfile(ctx, tr, profile); ok {
			telnetSteps = append(telnetSteps, struct{ label, cmd string }{
				"关闭 PortControl Telnet",
				fmt.Sprintf("sendcmd 1 DB set %s %d ServIPMode 0", pcTbl, rowIdx),
			})
		}
		telnetSteps = append(telnetSteps, struct{ label, cmd string }{
			"保存数据库", "sendcmd 1 DB save && sync",
		})
		closedOK := true
		for _, st := range telnetSteps {
			if err := run(st.label, st.cmd); err != nil {
				closedOK = false
				res.Warnings = append(res.Warnings, "关闭临时 Telnet 失败："+safeErr(err))
				Emit(emit, StepTelnet, TotalSteps, "关闭临时 Telnet 失败", safeErr(err), LevelWarn, 92)
				break
			}
		}
		if closedOK {
			_ = run("停止 telnetd", stopTelnetdCmd(true))
			_ = tr.Close()
			_ = deps.sleep(ctx, 1500*time.Millisecond)
			if verifyTelnetPort(ctx, req.HostOrDefault(), false, deps) {
				res.TelnetClosed = true
			} else {
				res.TelnetClosed = false
				res.Partial = true
				warn := fmt.Sprintf("已将原厂数据库中的临时 Telnet 设为关闭，但 :%d 端口仍在监听（重启路由器即可彻底关闭）", TelnetPort)
				res.Warnings = append(res.Warnings, warn)
				Emit(emit, StepTelnet, TotalSteps, "临时 Telnet 端口仍在监听", warn, LevelWarn, 96)
			}
		}
	}

	if res.Partial {
		detail := fmt.Sprintf("%s 档 · 执行 %d 步", opts.Tier, len(res.Executed))
		title := "卸载部分完成（存在残留）"
		if len(res.Residue) > 0 {
			detail += " · 残留：" + strings.Join(res.Residue, ", ")
		} else if opts.Tier == RestoreFull {
			title = "恢复部分完成（存在告警）"
		}
		Emit(emit, StepDone, TotalSteps, title, detail, LevelWarn, 100)
		return res, nil
	}

	Emit(emit, StepDone, TotalSteps, "恢复完成",
		fmt.Sprintf("%s 档 · 执行 %d 步", opts.Tier, len(res.Executed)), LevelDone, 100)
	return res, nil
}

// InspectConfigBinState classifies whether a decoded config.bin XML represents
// a clean stock backup (no zteplus/ssh32 PluginInfo rows and Telnet disabled)
// or a post-install/dirty snapshot, returning human-friendly flag tags.
func InspectConfigBinState(xmlDoc []byte, profile ztecfg.DeviceProfile) (cleanStock bool, flags []string) {
	if hasZTEPlus, hasSSH32, err := inspectConfigBinPlugins(xmlDoc); err == nil {
		if hasZTEPlus {
			flags = append(flags, "zteplus")
		}
		if hasSSH32 {
			flags = append(flags, "ssh32")
		}
	}
	if checkConfigBinTelnetClosed(xmlDoc, profile) != nil {
		flags = append(flags, "telnet_open")
	}
	return len(flags) == 0, flags
}

// preflightStockCleanOverWeb checks whether a router without SSH is already in
// a clean factory state (SSH/Telnet/Console ports all closed, clean config.bin
// with no zteplus/ssh32/open Telnet, and no silent-upgrade switches locked to 0)
// so RestoreFull can return cleanly without rebooting to open temporary Telnet.
func preflightStockCleanOverWeb(ctx context.Context, req Request, deps Deps, profile ztecfg.DeviceProfile, emit ProgressFunc) bool {
	if deps.NewWeb == nil || req.WebPassword == "" {
		return false
	}
	host := req.HostOrDefault()
	if deps.probe(ctx, host, SSHPort, 800*time.Millisecond) ||
		deps.probe(ctx, host, TelnetPort, 800*time.Millisecond) ||
		deps.probe(ctx, host, ConsolePort, 800*time.Millisecond) {
		return false
	}
	web, webErr := deps.newWeb(req)
	if webErr != nil {
		return false
	}
	defer web.CloseIdleConnections()
	if err := web.Login(ctx, req.WebPassword); err != nil {
		return false
	}
	blob, err := web.DownloadConfig(ctx)
	if err != nil || len(blob) == 0 {
		return false
	}
	container, err := ztecfg.DecodeAuto(blob)
	if err != nil || len(container.XML) == 0 {
		return false
	}
	if isAutoProfileID(req.ProfileID) {
		if matched, ok := ztecfg.ProfileByKey(container.Key); ok {
			profile = matched
		}
	}
	if ztecfg.ValidateWellFormed(container.XML) != nil {
		return false
	}
	if _, _, plugErr := inspectConfigBinPlugins(container.XML); plugErr != nil {
		return false
	}
	cleanStock, _ := InspectConfigBinState(container.XML, profile)
	if !cleanStock {
		return false
	}
	if hasLockedUpgradeSwitchInXML(container.XML) {
		return false
	}
	Emit(emit, StepPreflight, TotalSteps, "预检确认路由器当前已是纯净原厂状态",
		"SSH/Telnet/控制台端口均已关闭且配置无插件或改动，跳过重启与写入", LevelInfo, 50)
	return true
}

func hasLockedUpgradeSwitchInXML(xmlDoc []byte) bool {
	for _, sw := range UpgradeSwitches {
		tbl := extractXMLTable(xmlDoc, sw[0])
		if tbl == "" {
			continue
		}
		fields := parseDMFields(tbl)
		val, ok := fields[sw[2]]
		if !ok {
			continue
		}
		if strings.TrimSpace(val) == sw[3] {
			return true
		}
	}
	return false
}

func extractXMLTable(xmlDoc []byte, tableName string) string {
	re := regexp.MustCompile(`(?s)<Tbl\s+name="` + regexp.QuoteMeta(tableName) + `"[^>]*>.*?</Tbl>`)
	return string(re.Find(xmlDoc))
}

func checkConfigBinTelnetClosed(xmlDoc []byte, profile ztecfg.DeviceProfile) error {
	st, err := ztecfg.InspectTelnetProfile(xmlDoc, profile)
	if err != nil {
		return err
	}
	if st.Enabled || st.LanEnabled || st.WanEnabled {
		return errors.New("TelnetCfg 处于开启状态")
	}
	if st.ServIPModeKnown && st.ServIPMode != 0 {
		return fmt.Errorf("PortControl[%s].ServIPMode=%d 未关闭", profile.TelnetServerName(), st.ServIPMode)
	}
	if tbl := extractXMLTable(xmlDoc, profile.TelnetTableName()); tbl != "" {
		fields := parseDMFields(tbl)
		for _, k := range []string{"TS_Enable", "Lan_Enable", "Wan_Enable"} {
			if v, ok := fields[k]; ok {
				trimmed := strings.TrimSpace(v)
				if trimmed != "" && trimmed != "0" {
					return fmt.Errorf("%s.%s=%q 未关闭", profile.TelnetTableName(), k, trimmed)
				}
			}
		}
	}
	return nil
}

func inspectConfigBinPlugins(xmlDoc []byte) (hasZTEPlus, hasSSH32 bool, err error) {
	tbl := extractXMLTable(xmlDoc, "PluginInfo")
	if tbl == "" {
		return false, false, nil
	}
	rows, err := parsePluginInfo(tbl)
	if err != nil {
		return false, false, err
	}
	for _, row := range rows {
		if row.ID == "zteplus" || row.Name == "zteplus" {
			hasZTEPlus = true
		}
		if row.ID == "ssh32" || row.Name == "ssh32" {
			hasSSH32 = true
		}
	}
	return hasZTEPlus, hasSSH32, nil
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

var requiredResidueKeys = []string{"iptables", "ip6tables", "pkg", "app", "mount"}

// residueCheckCommand builds the POSIX sh probe that checks each subsystem's
// real exit code (never masking iptables/ip6tables/mount failures via echo or
// pipelines) and emits key=<non-negative-int> (or key=ERR on failure).
func residueCheckCommand() string {
	return fmt.Sprintf(
		`rc=0; `+
			`if n=$(iptables -t nat -S 2>/dev/null) && m=$(iptables -t mangle -S 2>/dev/null) && f=$(iptables -S 2>/dev/null); then `+
			`c=$(printf '%%s\n%%s\n%%s\n' "$n" "$m" "$f" | %s grep -Ec 'ZTEPLUS_|(sidestore.*10\.7\.0\.1|10\.7\.0\.1.*sidestore)'); echo "iptables=$c"; `+
			`else echo "iptables=ERR"; rc=1; fi; `+
			`if v6=$(ip6tables -S 2>/dev/null); then `+
			`c=$(printf '%%s\n' "$v6" | %s grep -Ec 'ZTEPLUS_|(sidestore.*10\.7\.0\.1|10\.7\.0\.1.*sidestore)'); echo "ip6tables=$c"; `+
			`else echo "ip6tables=ERR"; rc=1; fi; `+
			`if [ -e %s ]; then echo "pkg=1"; else echo "pkg=0"; fi; `+
			`if [ -e %s ]; then echo "app=1"; else echo "app=0"; fi; `+
			`if mt=$(mount 2>/dev/null); then `+
			`c=$(printf '%%s\n' "$mt" | %s grep -c ' /var/run/zteplus '); echo "mount=$c"; `+
			`else echo "mount=ERR"; rc=1; fi; `+
			`[ "$rc" -eq 0 ]`,
		BusyBox, BusyBox, PkgDir, AppDir, BusyBox)
}

// checkResidue reports any remaining ZTEPLUS_* / SideStore rules or directories.
// It fails closed if the probe exits non-zero, omits any of the 5 required
// fields, or emits a non-integer/empty count.
func checkResidue(ctx context.Context, tr Transport) ([]string, error) {
	out, _, code, err := tr.Run(ctx, residueCheckCommand())
	if err != nil {
		return nil, err
	}
	if code != 0 {
		return nil, fmt.Errorf("residue check failed (rc=%d): %s", code, truncate(strings.TrimSpace(out), 160))
	}
	counts := map[string]int{}
	for _, line := range strings.Split(strings.ReplaceAll(out, "\r\n", "\n"), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if !strings.Contains(line, "=") {
			continue
		}
		parts := strings.SplitN(line, "=", 2)
		key := strings.TrimSpace(parts[0])
		val := strings.TrimSpace(parts[1])
		if val == "" {
			return nil, fmt.Errorf("residue check returned empty value for %q", key)
		}
		n, convErr := strconv.Atoi(val)
		if convErr != nil || n < 0 {
			return nil, fmt.Errorf("residue check returned invalid value %q for %q", val, key)
		}
		counts[key] = n
	}
	var residue []string
	for _, key := range requiredResidueKeys {
		n, ok := counts[key]
		if !ok {
			return nil, fmt.Errorf("residue check missing required field %q", key)
		}
		if n > 0 {
			residue = append(residue, key)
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
		if rec.SchemaVersion <= 0 && strings.TrimSpace(rec.Product) == "" {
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

// stopDropbearBody stops BE5100's dropbear daemon regardless of whether it was
// launched directly or via /lib/ld-linux.so.3 (where /proc/<pid>/comm is
// "ld-linux.so.3" so bare `killall dropbear` misses it).
// Uses double quotes only so it can be embedded safely inside `sh -c '...'`.
func stopDropbearBody() string {
	return `if [ -r /var/run/dropbear.pid ]; then kill $(cat /var/run/dropbear.pid 2>/dev/null) 2>/dev/null || true; fi; ` +
		`for p in /proc/[0-9]*; do pid=${p#/proc/}; ` +
		BusyBox + ` tr "\000" "\n" < "$p/cmdline" 2>/dev/null | ` + BusyBox + ` grep -Eq "(^|/)dropbear$" && kill "$pid" 2>/dev/null || true; done; ` +
		BusyBox + ` killall dropbear 2>/dev/null || true; ` +
		`sleep 1; ` +
		`if [ -r /var/run/dropbear.pid ]; then kill -9 $(cat /var/run/dropbear.pid 2>/dev/null) 2>/dev/null || true; fi; ` +
		`for p in /proc/[0-9]*; do pid=${p#/proc/}; ` +
		BusyBox + ` tr "\000" "\n" < "$p/cmdline" 2>/dev/null | ` + BusyBox + ` grep -Eq "(^|/)dropbear$" && kill -9 "$pid" 2>/dev/null || true; done; ` +
		BusyBox + ` killall -9 dropbear 2>/dev/null || true; ` +
		`rm -f /var/run/dropbear.pid`
}

// stopDropbearCmd returns a command that stops dropbear synchronously or in a
// detached BusyBox setsid subshell (for SSH-driven restore).
func stopDropbearCmd(detached bool) string {
	if !detached {
		return stopDropbearBody()
	}
	return "(" + BusyBox + " setsid /bin/sh -c 'sleep 1; " + stopDropbearBody() + "' </dev/null >/dev/null 2>&1 &)"
}

// verifyPortClosed probes host:port up to 5 times and returns true once closed.
func verifyPortClosed(ctx context.Context, host string, port int, deps Deps) bool {
	for attempt := 0; attempt < 5; attempt++ {
		if !deps.probe(ctx, host, port, 1200*time.Millisecond) {
			return true
		}
		if err := deps.sleep(ctx, 400*time.Millisecond); err != nil {
			return false
		}
	}
	return false
}
