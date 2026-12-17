package workflow

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"zteplus-companion/core/sshclient"
)

// InstallOptions tunes the optional ZTEPlus install.
type InstallOptions struct {
	// ZteplusXZPath is a local zteplus.xz.
	ZteplusXZPath string `json:"zteplus_xz_path,omitempty"`
	// CoreXZPath is a local meow-rs.xz (or another core).
	CoreXZPath string `json:"core_xz_path,omitempty"`
	// CoreName is the core driver name (default meow-rs).
	CoreName string `json:"core_name,omitempty"`
	// Mode is the proxy mode (default hybrid).
	Mode string `json:"mode,omitempty"`
	// ConfigMode controls config.json / ads.txt handling when ZTEPlus is already
	// installed: "" / "auto" preserves existing config if present and writes
	// fresh config if absent; "preserve" explicitly keeps existing config;
	// "reset" overwrites config.json & ads.txt with fresh defaults and tokens.
	ConfigMode string `json:"config_mode,omitempty"`
	// SetupSSHIfNeeded runs SetupSSH first when SSH is not ready.
	SetupSSHIfNeeded bool `json:"setup_ssh_if_needed,omitempty"`
	// SSHOptions are forwarded to SetupSSH.
	SSHOptions SetupSSHOptions `json:"ssh_options,omitempty"`
	// ManifestURL is a GitHub Releases manifest.json for online installs.
	ManifestURL string `json:"manifest_url,omitempty"`
	// ReleasePublicKeys overrides BuiltinReleasePublicKey when verifying
	// manifest_signature (intended for fork builds and tests).
	ReleasePublicKeys []string `json:"release_public_keys,omitempty"`
	// RequireManifestSignature requires a valid manifest_signature even for
	// custom ManifestURL feeds.
	RequireManifestSignature bool `json:"require_manifest_signature,omitempty"`
	// AllowUnsignedManifest skips manifest_signature verification for custom
	// (non-official) ManifestURL feeds that include a signature.
	AllowUnsignedManifest bool `json:"allow_unsigned_manifest,omitempty"`
	// TrustedCPKKeys are base64 Ed25519 public keys trusted for .cpk packages.
	TrustedCPKKeys []string `json:"trusted_cpk_keys,omitempty"`
	// PanelBytes overrides the measured panel size for the budget.
	PanelBytes int64 `json:"panel_bytes,omitempty"`
}

// DefaultManifestURL is the official GitHub Releases manifest used when neither
// local packages nor a custom manifest URL are specified.
const DefaultManifestURL = "https://github.com/MiohalationM/zteplus/releases/latest/download/manifest.json"

// InstallResult reports what InstallZTEPlus did.
type InstallResult struct {
	// Installed is true when the console answered on :9099.
	Installed bool `json:"installed"`
	// Version is the installed daemon version.
	Version string `json:"version"`
	// ConfigPreserved is true when existing router config.json & ads.txt were
	// preserved instead of overwritten.
	ConfigPreserved bool `json:"config_preserved,omitempty"`
	// PluginInfoRow is the registered row.
	PluginInfoRow int `json:"plugininfo_row"`
	// FreeBefore / FreeAfter are /Plugin bytes around the install.
	FreeBefore int64 `json:"free_before"`
	FreeAfter  int64 `json:"free_after"`
	// BudgetBytes is the planned/actual peak on-flash cost.
	BudgetBytes int64 `json:"budget_bytes"`
	// Uploaded lists the remote paths written.
	Uploaded []string `json:"uploaded"`
	// ConsoleURL is the console address.
	ConsoleURL string `json:"console_url"`
	// BackupDir is the cold backup taken first.
	BackupDir string `json:"backup_dir"`
	// KeyPath is the SSH private key generated or reused when SSH was set up.
	KeyPath string `json:"key_path,omitempty"`
	// KeyReused reports whether an existing local SSH key was reused.
	KeyReused bool `json:"key_reused,omitempty"`
	// SSHHostKeyFingerprint is the verified router Dropbear host key fingerprint.
	SSHHostKeyFingerprint string `json:"ssh_host_key_fingerprint,omitempty"`
	// UpgradeSwitches lists the vendor auto-upgrade switches confirmed closed.
	UpgradeSwitches []string `json:"upgrade_switches,omitempty"`
	// OriginalSwitches records the pre-lock silent-upgrade switch values.
	OriginalSwitches map[string]string `json:"original_switches,omitempty"`
	// PreExistingSSH records whether SSH was already present before companion install.
	PreExistingSSH bool `json:"pre_existing_ssh,omitempty"`
	// HAToken is the generated console token. Returned once for the UI; never
	// written to a log or an event.
	HAToken string `json:"ha_token,omitempty"`
	// Firmware is the detected firmware.
	Firmware string `json:"firmware,omitempty"`
	// BadBlocks is the detected NAND bad-block count.
	BadBlocks int `json:"bad_blocks"`
}

// coreSizes are the documented on-flash sizes of the proxy cores (from
// docs/ARCHITECTURE-DESIGN.md §4.5, mirrored from tools/zteplus_setup.py).
var coreSizes = map[string]int64{
	"meow-rs":     int64(5085593), // 4.85 MiB
	"mihomo-lite": int64(8566874), // 8.17 MiB
}

// budgetItems are the default line items for a meow-rs install.
// The web console SPA is embedded inside zteplus.xz, so panel defaults to 0
// unless an optional external panel bundle is explicitly sized via PanelBytes.
var budgetItems = map[string]int64{
	"daemon": int64(3565158), // ~3.4 MiB
	"panel":  int64(0),
	"rules":  int64(262144), // ~0.25 MiB (china-ip.mrs + starter ads.txt)
	"config": int64(262144), // ~0.25 MiB (config.json + ca-certificates.crt)
}

// BudgetPlan is the flash budget verdict.
type BudgetPlan struct {
	Core       string           `json:"core"`
	Items      map[string]int64 `json:"items"`
	Total      int64            `json:"total"`
	FreeBefore int64            `json:"free_before"`
	FreeAfter  int64            `json:"free_after"`
	Floor      int64            `json:"floor"`
	OK         bool             `json:"ok"`
}

// PlanBudget computes the on-flash cost and applies the 2.5 MiB GC floor.
// An empty core name budgets for standalone mode (no proxy core on flash).
func PlanBudget(core string, freeBefore, panelBytes int64) BudgetPlan {
	items := map[string]int64{}
	for k, v := range budgetItems {
		items[k] = v
	}
	if core == "" {
		items["core"] = 0
	} else if size, ok := coreSizes[core]; ok {
		items["core"] = size
	} else {
		items["core"] = coreSizes["meow-rs"]
	}
	if panelBytes > 0 {
		items["panel"] = panelBytes
	}
	var total int64
	for _, v := range items {
		total += v
	}
	after := freeBefore - total
	return BudgetPlan{
		Core:       core,
		Items:      items,
		Total:      total,
		FreeBefore: freeBefore,
		FreeAfter:  after,
		Floor:      FlashFloorBytes,
		OK:         after >= FlashFloorBytes,
	}
}

// actualFlashPeak computes the strict peak flash cost of the actual downloaded
// binaries plus embedded assets and staging/config/script headroom.
func actualFlashPeak(daemonBytes, coreBytes, panelBytes int64) int64 {
	peak := daemonBytes + coreBytes + int64(len(CACertBundle())) + int64(len(ChinaIPRules())) + 262144
	if panelBytes > 0 {
		peak += panelBytes
	}
	return peak
}

// InstallZTEPlus installs the optional ZTEPlus plugin.
//
// Gates, in order:
//  1. cold backup (red line 1);
//  2. SSH must work (optionally bootstrapped automatically);
//  3. firmware >= V1.0.0.4B8.8000;
//  4. NAND bad blocks == 0;
//  5. free - planned >= 2.5 MiB before download AND free - actualPeak >= 2.5 MiB
//     after download/read before touching /Plugin (red line 4).
func InstallZTEPlus(ctx context.Context, req Request, deps Deps, opts InstallOptions, emit ProgressFunc) (*InstallResult, error) {
	configMode := strings.ToLower(strings.TrimSpace(opts.ConfigMode))
	switch configMode {
	case "", "auto", "preserve", "reset":
	default:
		return nil, fmt.Errorf("workflow: 未知的配置模式 %q（auto | preserve | reset）", opts.ConfigMode)
	}

	host := req.HostOrDefault()
	res := &InstallResult{PluginInfoRow: -1, ConsoleURL: fmt.Sprintf("http://%s:%d/", host, ConsolePort)}
	if opts.CoreName == "" {
		opts.CoreName = "meow-rs"
	}
	if opts.Mode == "" {
		opts.Mode = "hybrid"
	}

	// 1) Cold backup.
	backup, err := BackupStock(ctx, req, deps, emit)
	if err != nil {
		return nil, fmt.Errorf("%w: 冷备失败，已中止: %w", ErrBackupRequired, err)
	}
	res.BackupDir = backup.Dir

	// 2) SSH (reusing the verified backup taken above if SSH/Telnet bootstrap is needed).
	tr, sshErr := deps.openSSH(ctx, req)
	if errors.Is(sshErr, sshclient.ErrHostKeyChanged) {
		return nil, fmt.Errorf("workflow: SSH 主机指纹已变更，已中止安装（拒绝回退到明文 Telnet）: %w", sshErr)
	}
	sshBootstrapped := false
	var (
		preExistingSSH    bool
		preExistingSSHDir bool
		preExistingSSHRow bool
		originalSwitches  map[string]string
	)
	if sshErr != nil || tr == nil {
		if !opts.SetupSSHIfNeeded {
			return nil, fmt.Errorf("workflow: 安装 ZTEPlus 需要可用的 SSH（勾选“自动固化 SSH”即可一键完成）: %v", sshErr)
		}
		Emit(emit, StepSSH, TotalSteps, "SSH 尚不可用，先自动固化", "", LevelInfo, 20)
		sshRes, setupErr := setupSSH(ctx, req, deps, opts.SSHOptions, backup, emit)
		if setupErr != nil {
			return nil, fmt.Errorf("workflow: 自动固化 SSH 失败: %w", setupErr)
		}
		sshBootstrapped = true
		if sshRes != nil {
			res.KeyPath = sshRes.KeyPath
			res.KeyReused = sshRes.KeyReused
			res.UpgradeSwitches = sshRes.UpgradeSwitches
			res.SSHHostKeyFingerprint = sshRes.HostKeyFingerprint
			preExistingSSHDir = sshRes.PreExistingDir
			preExistingSSHRow = sshRes.PreExistingRow
			preExistingSSH = sshRes.PreExistingDir || sshRes.PreExistingRow
			originalSwitches = cloneStringMap(sshRes.OriginalSwitches)
			if sshRes.KeyPath != "" {
				req.SSHKeyPath = sshRes.KeyPath
			}
			if sshRes.HostKeyFingerprint != "" {
				req.SSHHostKey = sshRes.HostKeyFingerprint
			}
		}
		tr, sshErr = deps.openSSH(ctx, req)
		if sshErr != nil || tr == nil {
			return nil, fmt.Errorf("workflow: 固化后仍无法登录 SSH: %v", sshErr)
		}
	}
	defer func() { _ = tr.Close() }()
	if res.SSHHostKeyFingerprint == "" {
		if hk, ok := tr.(interface{ HostKeyFingerprint() string }); ok {
			res.SSHHostKeyFingerprint = strings.TrimSpace(hk.HostKeyFingerprint())
		}
	}

	// Load any prior install record or SSH ownership metadata before mutating switches.
	priorRec, _ := readRemoteInstallRecord(ctx, tr)
	priorSSHMeta, _ := readSSHCompanionMeta(ctx, tr)
	if priorRec != nil {
		preExistingSSH = priorRec.PreExistingSSH
		preExistingSSHDir = priorRec.PreExistingSSHDir
		preExistingSSHRow = priorRec.PreExistingSSHRow
		if len(priorRec.OriginalSwitches) > 0 {
			originalSwitches = cloneStringMap(priorRec.OriginalSwitches)
		}
	} else if !sshBootstrapped {
		if priorSSHMeta != nil {
			preExistingSSH = priorSSHMeta.PreExistingSSH
			preExistingSSHDir = priorSSHMeta.PreExistingDir
			preExistingSSHRow = priorSSHMeta.PreExistingRow
			if len(priorSSHMeta.OriginalSwitches) > 0 && len(originalSwitches) == 0 {
				originalSwitches = cloneStringMap(priorSSHMeta.OriginalSwitches)
			}
		} else {
			preExistingSSH = true
			if dirOut, _, dirCode, _ := tr.Run(ctx, "test -d "+SSH32Dir+" && echo yes || echo no"); dirCode == 0 && strings.TrimSpace(dirOut) == "yes" {
				preExistingSSHDir = true
			}
			if rows, rowErr := readPluginInfoRows(ctx, tr); rowErr == nil && findPluginRow(rows, "ssh32") != nil {
				preExistingSSHRow = true
			}
		}
	}

	// 3) Firmware gate (read-only preflight; do not mutate router switches yet).
	firmware := ""
	if out, _, code, err := tr.Run(ctx, "cat /proc/zte/verinfo/softVersion 2>/dev/null"); err == nil && code == 0 {
		firmware = strings.TrimSpace(out)
	}
	res.Firmware = firmware
	if firmware == "" {
		return nil, fmt.Errorf("workflow: 无法读取固件版本，拒绝安装")
	}
	profile, _ := resolveProfile(req.ProfileID)
	minimum := firstNonEmpty(profile.FirmwareMin, FirmwareMin)
	if !firmwareAtLeast(firmware, minimum) {
		return nil, fmt.Errorf("workflow: 固件 %s 低于支持的基线 %s，拒绝安装", firmware, minimum)
	}
	Emit(emit, StepPreflight, TotalSteps, "固件检查通过", firmware, LevelInfo, 30)

	// 4) Bad blocks (honest sysfs check: refuse when zero MTD counters were readable).
	bad, badVerified, err := readNANDBadBlocks(ctx, tr)
	if err != nil {
		return nil, fmt.Errorf("workflow: 无法读取 NAND 坏块计数: %w", err)
	}
	if !badVerified {
		return nil, fmt.Errorf("workflow: 未能读取任何 MTD NAND 坏块计数（/sys/class/mtd 不可读），拒绝按 0 坏块安装")
	}
	res.BadBlocks = bad
	if bad != 0 {
		return nil, fmt.Errorf("workflow: 检测到 %d 个 NAND 坏块，拒绝安装", bad)
	}
	Emit(emit, StepPreflight, TotalSteps, "NAND 坏块检查通过", "0", LevelInfo, 35)

	// 4b) Strict 3-state config.json & ads.txt detection before writing anything.
	cfgState, cfgProbeErr := probeRemoteFileState(ctx, tr, ConfigPath)
	if cfgProbeErr != nil {
		if configMode != "reset" {
			return nil, fmt.Errorf("workflow: 无法确认路由器现有配置状态，已中止安装以防误覆盖: %w", cfgProbeErr)
		}
		Emit(emit, StepPreflight, TotalSteps, "无法探测现有配置状态，按重置模式继续", safeErr(cfgProbeErr), LevelWarn, 36)
		if existingCfg, dlErr := tr.DownloadBytes(ctx, ConfigPath); dlErr == nil && len(existingCfg) > 0 {
			if wErr := writeFileAtomic(filepath.Join(backup.Dir, "zteplus-config.json.bak"), existingCfg, 0o600); wErr != nil {
				return nil, fmt.Errorf("workflow: 重置模式保存现有 config.json 备份失败，已中止: %w", wErr)
			}
		}
	} else if configMode == "preserve" {
		if cfgState == "absent" {
			return nil, fmt.Errorf("workflow: 未检测到现有 ZTEPlus 配置，无法按保留配置模式修复，请改用首次安装或重置模式")
		}
		if cfgState == "empty" {
			return nil, fmt.Errorf("workflow: 检测到路由器 config.json 为空，无法按保留配置模式修复，请改用重置模式")
		}
	}
	adsState, adsProbeErr := probeRemoteFileState(ctx, tr, RulesDir+"/ads.txt")
	if adsProbeErr != nil && configMode != "reset" {
		return nil, fmt.Errorf("workflow: 无法确认路由器现有配置状态，已中止安装以防误覆盖: %w", adsProbeErr)
	}
	hasExistingConfig := cfgState == "exists"
	hasExistingAds := adsState == "exists" || adsState == "empty"
	preserveConfig := hasExistingConfig && configMode != "reset"
	if hasExistingConfig {
		existingCfg, dlErr := tr.DownloadBytes(ctx, ConfigPath)
		if dlErr != nil || len(existingCfg) == 0 {
			if configMode == "reset" {
				if dlErr == nil {
					dlErr = errors.New("读取到的 config.json 为空")
				}
				return nil, fmt.Errorf("workflow: 重置模式需先备份现有 config.json，但备份读取失败，已中止: %w", dlErr)
			}
			Emit(emit, StepPreflight, TotalSteps, "备份现有 config.json 失败（保留模式不会改写原文件）", safeErr(dlErr), LevelWarn, 36)
		} else if wErr := writeFileAtomic(filepath.Join(backup.Dir, "zteplus-config.json.bak"), existingCfg, 0o600); wErr != nil {
			if configMode == "reset" {
				return nil, fmt.Errorf("workflow: 重置模式保存现有 config.json 备份失败，已中止: %w", wErr)
			}
			Emit(emit, StepPreflight, TotalSteps, "保存现有 config.json 备份失败", safeErr(wErr), LevelWarn, 36)
		}
	}
	if preserveConfig {
		res.ConfigPreserved = true
		Emit(emit, StepPreflight, TotalSteps, "检测到已有配置，按保留模式修复（原密码、订阅、DNS 与 HA 令牌保持不变）", ConfigPath, LevelInfo, 36)
	}

	// 5) Resolve manifest / local artifacts so the budget reflects whether a
	// proxy core is actually being installed.
	free, err := dfBytes(ctx, tr, PluginRoot)
	if err != nil {
		return nil, fmt.Errorf("workflow: 无法读取 /Plugin 剩余空间: %w", err)
	}
	res.FreeBefore = free

	var (
		manifest        *releaseManifest
		daemon          []byte
		daemonEntry     *releaseEntry
		core            []byte
		coreEntry       *releaseEntry
		hasCore         bool
		manifestVersion string
	)
	if opts.ZteplusXZPath != "" {
		daemon, err = os.ReadFile(opts.ZteplusXZPath)
		if err != nil {
			return nil, fmt.Errorf("workflow: 无法读取 %s: %w", opts.ZteplusXZPath, err)
		}
	} else if opts.ManifestURL != "" && deps.DownloadArtifact != nil {
		m, fetchErr := fetchManifest(ctx, deps, opts.ManifestURL, opts)
		if fetchErr != nil {
			return nil, fetchErr
		}
		manifest = &m
		entry, ok := m.pick("zteplus")
		if !ok {
			return nil, fmt.Errorf("workflow: 发布清单中没有 zteplus 产物")
		}
		if !isValidSHA256Hex(entry.SHA256) {
			return nil, fmt.Errorf("workflow: 发布清单中 zteplus 缺少有效的 64 位 SHA-256 校验值")
		}
		entry.SHA256 = strings.ToLower(strings.TrimSpace(entry.SHA256))
		daemonEntry = &entry
		if v := strings.TrimSpace(m.Version); v != "" && !strings.ContainsAny(v, "\r\n") {
			manifestVersion = v
		}
	} else {
		return nil, fmt.Errorf(
			"workflow: 缺少 zteplus 产物。请选择本地文件，或配置 GitHub Releases 清单地址。")
	}

	if opts.CoreXZPath != "" {
		core, err = os.ReadFile(opts.CoreXZPath)
		if err != nil {
			return nil, fmt.Errorf("workflow: 无法读取 %s: %w", opts.CoreXZPath, err)
		}
		hasCore = true
	} else {
		if manifest == nil && opts.ManifestURL != "" && deps.DownloadArtifact != nil {
			m, fetchErr := fetchManifest(ctx, deps, opts.ManifestURL, opts)
			if fetchErr != nil {
				if errors.Is(fetchErr, ErrManifestSignature) {
					return nil, fetchErr
				}
			} else {
				manifest = &m
			}
		}
		if manifest != nil {
			if entry, ok := manifest.pick("core"); ok {
				if !isValidSHA256Hex(entry.SHA256) {
					return nil, fmt.Errorf("workflow: 发布清单中代理核心 %s 缺少有效的 64 位 SHA-256 校验值", entry.Name)
				}
				entry.SHA256 = strings.ToLower(strings.TrimSpace(entry.SHA256))
				coreEntry = &entry
				hasCore = true
			}
		}
	}

	budgetCore := opts.CoreName
	if !hasCore {
		budgetCore = ""
		if !preserveConfig {
			opts.Mode = "bypass"
		}
		Emit(emit, StepPreflight, TotalSteps, "未提供代理核心，将以独立模式安装",
			"仅启用 DNS/广告拦截/Hosts、Web 控制台与 MCP（可稍后在控制台导入核心）", LevelInfo, 38)
	}

	// 6) Estimated budget gate (checked before downloading large binaries or
	// stopping any running daemon).
	plan := PlanBudget(budgetCore, free, opts.PanelBytes)
	res.BudgetBytes = plan.Total
	if !plan.OK {
		return nil, fmt.Errorf("%w: 剩余 %s，计划占用 %s，安装后仅剩 %s（底线 %s）",
			ErrFlashFloor, humanBytes(free), humanBytes(plan.Total), humanBytes(plan.FreeAfter), humanBytes(FlashFloorBytes))
	}
	Emit(emit, StepPreflight, TotalSteps, "闪存预算通过",
		fmt.Sprintf("剩余 %s → 安装后 %s", humanBytes(free), humanBytes(plan.FreeAfter)), LevelInfo, 40)

	// 7) Download any remote artifacts resolved from the manifest.
	if daemon == nil && daemonEntry != nil {
		if !isValidSHA256Hex(daemonEntry.SHA256) {
			return nil, fmt.Errorf("workflow: %s 缺少有效的 SHA-256 校验值，拒绝下载", daemonEntry.Name)
		}
		Emit(emit, StepUpload, TotalSteps, "下载发布产物", daemonEntry.Name, LevelInfo, 45)
		daemon, err = deps.DownloadArtifact(ctx, daemonEntry.URL, daemonEntry.SHA256)
		if err != nil {
			return nil, fmt.Errorf("workflow: 下载 %s 失败: %w", daemonEntry.Name, err)
		}
	}
	if hasCore && core == nil && coreEntry != nil {
		if !isValidSHA256Hex(coreEntry.SHA256) {
			return nil, fmt.Errorf("workflow: %s 缺少有效的 SHA-256 校验值，拒绝下载", coreEntry.Name)
		}
		Emit(emit, StepUpload, TotalSteps, "下载发布产物", coreEntry.Name, LevelInfo, 48)
		core, err = deps.DownloadArtifact(ctx, coreEntry.URL, coreEntry.SHA256)
		if err != nil {
			return nil, fmt.Errorf("workflow: 下载 %s 失败: %w", coreEntry.Name, err)
		}
	}

	// 7b) Strict actual-byte peak flash budget check BEFORE mutating router
	// switches, stopping any daemon, or writing anything to /Plugin.
	actualPeak := actualFlashPeak(int64(len(daemon)), int64(len(core)), opts.PanelBytes)
	if actualPeak > res.BudgetBytes {
		res.BudgetBytes = actualPeak
	}
	if free-actualPeak < FlashFloorBytes {
		return nil, fmt.Errorf("%w: 实际安装包峰值占用 %s，/Plugin 剩余 %s，安装后仅剩 %s（底线 %s）",
			ErrFlashFloor, humanBytes(actualPeak), humanBytes(free), humanBytes(free-actualPeak), humanBytes(FlashFloorBytes))
	}

	version := "1.0.0"
	if manifestVersion != "" {
		version = manifestVersion
	}

	// Prepare transactional rollback for swapped binaries (.install-bak-<txID>)
	// and upgrade switches. Registered after `defer tr.Close()` so LIFO runs
	// rollback while the SSH transport is still open.
	txID, err := randomHex(4)
	if err != nil {
		return nil, fmt.Errorf("workflow: 无法生成安装事务编号: %w", err)
	}
	var (
		swappedBinaries   []swappedBinary
		switchesModified  bool
		switchesToRestore map[string]string
		installCommitted  bool
	)
	defer func() {
		if installCommitted {
			return
		}
		rbCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer cancel()
		rollbackSwappedBinaries(rbCtx, tr, swappedBinaries)
		if switchesModified && len(switchesToRestore) > 0 {
			_, _ = restoreUpgradeSwitches(rbCtx, tr, switchesToRestore)
		}
	}()

	// 7c) All read-only preflight gates passed. For existing-SSH installs, read
	// original switches and persist install-record.json locally BEFORE mutating
	// the router's silent-upgrade switches.
	if !sshBootstrapped && opts.SSHOptions.LockUpgrade {
		if len(originalSwitches) == 0 {
			if curSw, readSwErr := readUpgradeSwitches(ctx, tr); readSwErr == nil && len(curSw) > 0 {
				originalSwitches = extractUpgradeSwitches(curSw)
			}
		}
		res.OriginalSwitches = cloneStringMap(originalSwitches)
		res.PreExistingSSH = preExistingSSH
		preRec := buildInstallRecord(req, res, opts, version, preExistingSSH, preExistingSSHDir, preExistingSSHRow)
		if err := writeInstallRecordFile(backup.Dir, preRec); err != nil {
			Emit(emit, StepSSH, TotalSteps, "预写本地安装记录失败", safeErr(err), LevelWarn, 50)
		}

		locked, origSw, lockErr := lockUpgradeSwitches(ctx, tr)
		if len(originalSwitches) == 0 && len(origSw) > 0 {
			originalSwitches = cloneStringMap(origSw)
			res.OriginalSwitches = cloneStringMap(originalSwitches)
			preRec = buildInstallRecord(req, res, opts, version, preExistingSSH, preExistingSSHDir, preExistingSSHRow)
			_ = writeInstallRecordFile(backup.Dir, preRec)
		}
		for _, sw := range UpgradeSwitches {
			key, want := sw[0]+"."+sw[2], sw[3]
			if cur, ok := origSw[key]; ok && cur != want {
				switchesModified = true
				switchesToRestore = cloneStringMap(origSw)
				break
			}
		}
		if lockErr != nil {
			Emit(emit, StepSSH, TotalSteps, "锁定原厂自动升级开关失败", safeErr(lockErr), LevelWarn, 51)
		} else {
			res.UpgradeSwitches = locked
			Emit(emit, StepSSH, TotalSteps, "已确认关闭原厂自动升级", fmt.Sprintf("%d 项", len(locked)), LevelInfo, 51)
		}
	} else {
		res.OriginalSwitches = cloneStringMap(originalSwitches)
		res.PreExistingSSH = preExistingSSH
		preRec := buildInstallRecord(req, res, opts, version, preExistingSSH, preExistingSSHDir, preExistingSSHRow)
		_ = writeInstallRecordFile(backup.Dir, preRec)
	}

	// 8) Stop any running ZTEPlus instance before overwriting binaries so the
	// post-install :9099 readiness check probes the newly uploaded daemon.
	Emit(emit, StepUpload, TotalSteps, "停止旧版 ZTEPlus（如正在运行）", "", LevelInfo, 52)
	_, _, _, _ = tr.Run(ctx, "/bin/sh "+AppDir+"/stop.sh 2>/dev/null || true")
	_, _, _, _ = tr.Run(ctx, BusyBox+" pkill -f '/Plugin/apps/zteplus/[i]nit\\.sh' 2>/dev/null || true; "+
		BusyBox+" pkill -f '/var/run/zteplus/bin/[z]teplus' 2>/dev/null || true")
	stopped := false
	for attempt := 0; attempt < 6; attempt++ {
		if !deps.probe(ctx, host, ConsolePort, 500*time.Millisecond) {
			stopped = true
			break
		}
		if err := deps.sleep(ctx, 500*time.Millisecond); err != nil {
			return nil, err
		}
	}
	if !stopped && !deps.probe(ctx, host, ConsolePort, 500*time.Millisecond) {
		stopped = true
	}
	if !stopped {
		return nil, fmt.Errorf("workflow: 旧版 ZTEPlus 控制台（:%d）未能停止，已中止安装", ConsolePort)
	}

	// 9) Create the layout and upload binaries via atomic staged swap (.new -> verify -> mv)
	// with isolated .install-bak-<txID> rollback backups (never touching self-update .prev).
	dirs := []string{PkgDir, BinDir, CoreDir, PanelDir, ConfigDir, RulesDir, AppDir,
		PkgDir + "/plugins", PkgDir + "/plugin-config"}
	for _, dir := range dirs {
		if _, _, code, err := tr.Run(ctx, "mkdir -p "+dir); err != nil {
			return nil, err
		} else if code != 0 {
			return nil, fmt.Errorf("workflow: 无法创建 %s（rc=%d）", dir, code)
		}
	}

	// Stage, verify on-router SHA-256, and atomically swap zteplus.xz + .sha256.
	daemonSHA := AssetDigest(daemon)
	daemonSwap, err := uploadStagedBinary(ctx, tr, DaemonXZ, DaemonSHA, ZteplusXZ, daemon, daemonSHA, txID)
	if err != nil {
		return nil, err
	}
	swappedBinaries = append(swappedBinaries, daemonSwap)
	res.Uploaded = append(res.Uploaded, DaemonXZ, DaemonSHA)

	if hasCore {
		coreSHA := AssetDigest(core)
		coreTarget := CoreDir + "/" + opts.CoreName + ".xz"
		coreSHATarget := coreTarget + ".sha256"
		coreSwap, err := uploadStagedBinary(ctx, tr, coreTarget, coreSHATarget, opts.CoreName+".xz", core, coreSHA, txID)
		if err != nil {
			return nil, err
		}
		swappedBinaries = append(swappedBinaries, coreSwap)
		res.Uploaded = append(res.Uploaded, coreTarget, coreSHATarget)
	}

	type upload struct {
		path string
		data []byte
		perm uint32
	}
	var uploads []upload
	if !preserveConfig {
		haToken, err := randomHex(24)
		if err != nil {
			return nil, err
		}
		apiSecret, err := randomHex(16)
		if err != nil {
			return nil, err
		}
		res.HAToken = haToken
		configJSON, err := buildConfigJSON(opts, host, apiSecret, haToken, firmware)
		if err != nil {
			return nil, err
		}
		uploads = append(uploads, upload{ConfigPath, configJSON, 0o600})
	}
	uploads = append(uploads, upload{ConfigDir + "/ca-certificates.crt", CACertBundle(), 0o644})
	if !preserveConfig || !hasExistingAds {
		uploads = append(uploads, upload{RulesDir + "/ads.txt", []byte(starterAdsTxt), 0o644})
	}
	uploads = append(uploads,
		upload{RulesDir + "/china-ip.mrs", ChinaIPRules(), 0o644},
		upload{AppDir + "/init.sh", InitScript(), 0o755},
		upload{AppDir + "/zteplus-watchdog-cleanup.sh", WatchdogScript(), 0o755},
		upload{AppDir + "/control", controlFile("zteplus", version, "zteplus"), 0o644},
		upload{AppDir + "/start.sh", startWrapper("zteplus"), 0o755},
		upload{AppDir + "/stop.sh", stopWrapper("zteplus"), 0o755},
	)
	for _, u := range uploads {
		if err := tr.UploadBytes(ctx, u.path, u.data, u.perm); err != nil {
			return nil, fmt.Errorf("workflow: 上传 %s 失败: %w", u.path, err)
		}
		res.Uploaded = append(res.Uploaded, u.path)
	}
	Emit(emit, StepUpload, TotalSteps, "已上传插件文件", fmt.Sprintf("%d 个文件", len(res.Uploaded)), LevelInfo, 65)

	// 10) PluginInfo row.
	row, err := registerPluginInfo(ctx, tr, "zteplus")
	if err != nil {
		return nil, err
	}
	res.PluginInfoRow = row
	Emit(emit, StepPlugin, TotalSteps, "已注册 zteplus PluginInfo", fmt.Sprintf("行 %d", row), LevelInfo, 75)

	// Persist install-record.json on the router before starting the daemon so
	// RestoreStock can always restore original switches and SSH ownership even
	// if startup fails later.
	rec := buildInstallRecord(req, res, opts, version, preExistingSSH, preExistingSSHDir, preExistingSSHRow)
	if err := writeRemoteInstallRecord(ctx, tr, rec); err != nil {
		Emit(emit, StepPlugin, TotalSteps, "写入路由器安装记录失败", safeErr(err), LevelWarn, 78)
	}

	// 11) Start and verify the console.
	if _, _, code, err := tr.Run(ctx, fmt.Sprintf("%s nohup /bin/sh %s/start.sh </dev/null >/dev/null 2>&1 &", BusyBox, AppDir)); err != nil {
		return nil, err
	} else if code != 0 {
		Emit(emit, StepPlugin, TotalSteps, "启动脚本返回非零", "继续等待控制台", LevelWarn, 80)
	}
	Emit(emit, StepPlugin, TotalSteps, "等待控制台就绪", fmt.Sprintf(":%d", ConsolePort), LevelInfo, 85)
	ready := false
	var lastHTTPErr error
	for attempt := 0; attempt < 30; attempt++ {
		if deps.probe(ctx, host, ConsolePort, 1500*time.Millisecond) {
			if deps.ProbeConsoleHTTP == nil {
				ready = true
				break
			}
			if httpErr := deps.ProbeConsoleHTTP(ctx, host, ConsolePort, 2*time.Second); httpErr == nil {
				ready = true
				break
			} else {
				lastHTTPErr = httpErr
			}
		}
		if err := deps.sleep(ctx, time.Second); err != nil {
			return nil, err
		}
	}
	if !ready {
		if lastHTTPErr != nil {
			return nil, fmt.Errorf("workflow: zteplus 控制台 HTTP 就绪校验失败（%s），请查看 /var/run/zteplus/logs/init.log", safeErr(lastHTTPErr))
		}
		return nil, fmt.Errorf("workflow: zteplus 控制台未在 30 秒内就绪，请查看 /var/run/zteplus/logs/init.log")
	}

	// All uploads, PluginInfo registration, daemon launch, and health checks
	// succeeded: clean up isolated .install-bak-<txID> backups (never touching
	// router self-update .prev files) and commit the transaction.
	cleanupSwappedBackups(ctx, tr, swappedBinaries)
	installCommitted = true

	res.Installed = true
	res.Version = version

	// 12) Report the post-install free space.
	if after, err := dfBytes(ctx, tr, PluginRoot); err == nil {
		res.FreeAfter = after
		if after < FlashFloorBytes {
			Emit(emit, StepVerify, TotalSteps, "安装后闪存低于底线", humanBytes(after), LevelWarn, 95)
		}
	}

	// 13) Write the install record next to the backup (and refresh on router).
	rec = buildInstallRecord(req, res, opts, version, preExistingSSH, preExistingSSHDir, preExistingSSHRow)
	if err := writeInstallRecordFile(backup.Dir, rec); err != nil {
		Emit(emit, StepVerify, TotalSteps, "写安装记录失败", safeErr(err), LevelWarn, 96)
	}

	Emit(emit, StepDone, TotalSteps, "ZTEPlus 安装完成", res.ConsoleURL, LevelDone, 100)
	return res, nil
}

// probeRemoteFileState distinguishes non-empty ("exists"), zero-byte ("empty"),
// and missing ("absent") remote files, failing closed on transport/shell errors
// or unexpected output.
func probeRemoteFileState(ctx context.Context, tr Transport, remotePath string) (string, error) {
	q := shellQuote(remotePath)
	cmd := fmt.Sprintf("if [ -s %s ]; then echo exists; elif [ -e %s ]; then echo empty; else echo absent; fi", q, q)
	out, _, code, err := tr.Run(ctx, cmd)
	if err != nil {
		return "", err
	}
	if code != 0 {
		return "", fmt.Errorf("probe %s failed (rc=%d)", remotePath, code)
	}
	state := strings.TrimSpace(out)
	switch state {
	case "exists", "empty", "absent":
		return state, nil
	default:
		return "", fmt.Errorf("unexpected probe state %q for %s", truncate(state, 80), remotePath)
	}
}

// extractUpgradeSwitches filters a raw switch table to the four known
// silent-upgrade switch keys.
func extractUpgradeSwitches(all map[string]string) map[string]string {
	if len(all) == 0 {
		return nil
	}
	out := make(map[string]string, len(UpgradeSwitches))
	for _, sw := range UpgradeSwitches {
		key := sw[0] + "." + sw[2]
		if v, ok := all[key]; ok {
			out[key] = v
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// swappedBinary records one atomically swapped binary pair and its isolated
// per-install backup paths so failed installs can roll back cleanly without
// ever colliding with router self-update .prev backups.
type swappedBinary struct {
	targetXZ  string
	targetSHA string
	bakXZ     string
	bakSHA    string
}

func rollbackSwappedBinaries(ctx context.Context, tr Transport, swapped []swappedBinary) {
	for i := len(swapped) - 1; i >= 0; i-- {
		sb := swapped[i]
		cmd := fmt.Sprintf(
			`p=%s; s=%s; bx=%s; bs=%s; `+
				`if [ -f "$bx" ]; then mv -f "$bx" "$p" 2>/dev/null || true; fi; `+
				`if [ -f "$bs" ]; then mv -f "$bs" "$s" 2>/dev/null || true; fi; `+
				`rm -f "$bx" "$bs"; sync`,
			shellQuote(sb.targetXZ), shellQuote(sb.targetSHA),
			shellQuote(sb.bakXZ), shellQuote(sb.bakSHA),
		)
		_, _, _, _ = tr.Run(ctx, cmd)
	}
}

func cleanupSwappedBackups(ctx context.Context, tr Transport, swapped []swappedBinary) {
	if len(swapped) == 0 {
		return
	}
	args := make([]string, 0, len(swapped)*2)
	for _, sb := range swapped {
		args = append(args, shellQuote(sb.bakXZ), shellQuote(sb.bakSHA))
	}
	_, _, _, _ = tr.Run(ctx, "rm -f "+strings.Join(args, " ")+" && sync")
}

// uploadStagedBinary uploads binary + sidecar to .new paths, verifies the
// on-router BusyBox SHA-256 of the staged binary BEFORE swapping, and then
// atomically moves both into place in a single shell command while preserving
// any previous active files in isolated .install-bak-<txID> backups (never
// touching router self-update .prev / .prev.sha256 files).
func uploadStagedBinary(ctx context.Context, tr Transport, targetXZ, targetSHA, fileName string, data []byte, expectedSHA, txID string) (swappedBinary, error) {
	stagedXZ := targetXZ + ".new"
	stagedSHA := targetSHA + ".new"
	bakXZ := targetXZ + ".install-bak-" + txID
	bakSHA := targetSHA + ".install-bak-" + txID
	swapped := swappedBinary{
		targetXZ:  targetXZ,
		targetSHA: targetSHA,
		bakXZ:     bakXZ,
		bakSHA:    bakSHA,
	}
	shaLine := []byte(fmt.Sprintf("%s  %s\n", strings.ToLower(expectedSHA), fileName))
	cleanupNew := func() {
		_, _, _, _ = tr.Run(ctx, fmt.Sprintf("rm -f %s %s", shellQuote(stagedXZ), shellQuote(stagedSHA)))
	}

	if err := tr.UploadBytes(ctx, stagedXZ, data, 0o644); err != nil {
		cleanupNew()
		return swappedBinary{}, fmt.Errorf("workflow: 暂存上传 %s 失败: %w", stagedXZ, err)
	}
	if err := tr.UploadBytes(ctx, stagedSHA, shaLine, 0o644); err != nil {
		cleanupNew()
		return swappedBinary{}, fmt.Errorf("workflow: 暂存上传 %s 失败: %w", stagedSHA, err)
	}

	// Verify on-router SHA-256 of the staged binary BEFORE replacing the active pair.
	verifyCmd := fmt.Sprintf("%s sha256sum %s 2>/dev/null || sha256sum %s 2>/dev/null",
		BusyBox, shellQuote(stagedXZ), shellQuote(stagedXZ))
	out, _, code, err := tr.Run(ctx, verifyCmd)
	if err != nil {
		cleanupNew()
		return swappedBinary{}, fmt.Errorf("workflow: 校验暂存包 %s 失败: %w", stagedXZ, err)
	}
	if code != 0 {
		cleanupNew()
		return swappedBinary{}, fmt.Errorf("workflow: 校验暂存包 %s 失败（rc=%d）", stagedXZ, code)
	}
	gotSHA := ""
	lines := nonEmptyLines(out)
	if len(lines) > 0 {
		if fields := strings.Fields(lines[len(lines)-1]); len(fields) > 0 {
			gotSHA = strings.ToLower(fields[0])
		}
	}
	if gotSHA == "" || !strings.EqualFold(gotSHA, expectedSHA) {
		cleanupNew()
		return swappedBinary{}, fmt.Errorf("workflow: 暂存包 %s SHA-256 校验不匹配（got %s, want %s），已中止替换",
			stagedXZ, truncate(gotSHA, 12), truncate(expectedSHA, 12))
	}

	// Atomically swap .xz.new -> .xz and .sha256.new -> .sha256 in one shell
	// command, keeping previous active files in isolated .install-bak-<txID>
	// until the full install & health check succeed (or restoring on failure).
	swapCmd := fmt.Sprintf(
		`p=%s; s=%s; pn=%s; sn=%s; bx=%s; bs=%s; `+
			`rm -f "$bx" "$bs"; `+
			`if [ -f "$p" ]; then ln -f "$p" "$bx" 2>/dev/null || cp "$p" "$bx" || { rm -f "$pn" "$sn" "$bx"; exit 1; }; fi; `+
			`if [ -f "$s" ]; then ln -f "$s" "$bs" 2>/dev/null || cp "$s" "$bs" || { rm -f "$pn" "$sn" "$bx" "$bs"; exit 1; }; fi; `+
			`if mv -f "$pn" "$p" && mv -f "$sn" "$s"; then sync; `+
			`else [ -f "$bx" ] && mv -f "$bx" "$p" 2>/dev/null || true; [ -f "$bs" ] && mv -f "$bs" "$s" 2>/dev/null || true; rm -f "$pn" "$sn"; exit 1; fi`,
		shellQuote(targetXZ), shellQuote(targetSHA),
		shellQuote(stagedXZ), shellQuote(stagedSHA),
		shellQuote(bakXZ), shellQuote(bakSHA),
	)
	if _, errOut, swapCode, swapErr := tr.Run(ctx, swapCmd); swapErr != nil {
		cleanupNew()
		return swappedBinary{}, fmt.Errorf("workflow: 原子替换 %s 失败: %w", targetXZ, swapErr)
	} else if swapCode != 0 {
		cleanupNew()
		return swappedBinary{}, fmt.Errorf("workflow: 原子替换 %s 失败（rc=%d）: %s", targetXZ, swapCode, truncate(strings.TrimSpace(errOut), 160))
	}
	return swapped, nil
}

func firmwareAtLeast(current, minimum string) bool {
	return compareFirmwareString(current, minimum) >= 0
}

// lanAddressAndCIDR derives the proxy bind_address and /24 LAN CIDR from host
// when host parses as an IPv4 address, falling back to BE5100's stock 192.168.5.1.
func lanAddressAndCIDR(host string) (string, string) {
	if ip := net.ParseIP(strings.TrimSpace(host)); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			return ip4.String(), fmt.Sprintf("%d.%d.%d.0/24", ip4[0], ip4[1], ip4[2])
		}
	}
	return "192.168.5.1", "192.168.5.0/24"
}

// releaseManifest supports both the flat GitHub Releases manifest.json
// generated by .github/workflows/release.yml (top-level url/sha256 for
// zteplus.xz) and an extended multi-file manifest with a files[] array.
type releaseManifest struct {
	Version           string         `json:"version"`
	Build             string         `json:"build,omitempty"`
	PublishedAt       string         `json:"published_at,omitempty"`
	URL               string         `json:"url"`
	SHA256            string         `json:"sha256"`
	Size              int64          `json:"size,omitempty"`
	ManifestSignature string         `json:"manifest_signature,omitempty"`
	Files             []releaseEntry `json:"files"`
}

type releaseEntry struct {
	Name   string `json:"name"`
	URL    string `json:"url"`
	SHA256 string `json:"sha256"`
	Kind   string `json:"kind"`
}

func (m releaseManifest) pick(kind string) (releaseEntry, bool) {
	for _, e := range m.Files {
		if e.Kind == kind {
			return e, true
		}
	}
	// Fall back to a file-name match so an older manifest still works.
	for _, e := range m.Files {
		switch kind {
		case "zteplus":
			if strings.HasSuffix(e.Name, "zteplus.xz") {
				return e, true
			}
		case "core":
			if strings.HasSuffix(e.Name, "meow-rs.xz") {
				return e, true
			}
		}
	}
	if kind == "zteplus" && strings.TrimSpace(m.URL) != "" {
		return releaseEntry{
			Name:   ZteplusXZ,
			URL:    strings.TrimSpace(m.URL),
			SHA256: strings.TrimSpace(m.SHA256),
			Kind:   "zteplus",
		}, true
	}
	return releaseEntry{}, false
}

func fetchManifest(ctx context.Context, deps Deps, url string, opts InstallOptions) (releaseManifest, error) {
	data, err := deps.DownloadArtifact(ctx, url, "")
	if err != nil {
		return releaseManifest{}, fmt.Errorf("workflow: 下载发布清单失败: %w", err)
	}
	var m releaseManifest
	if err := json.Unmarshal(data, &m); err != nil {
		return releaseManifest{}, fmt.Errorf("workflow: 发布清单格式错误: %w", err)
	}
	if err := validateReleaseManifest(m, url, opts); err != nil {
		return releaseManifest{}, err
	}
	return m, nil
}

// buildConfigJSON renders the initial /Plugin/zteplus/config/config.json.
func buildConfigJSON(opts InstallOptions, host, apiSecret, haToken, firmware string) ([]byte, error) {
	bindAddr, lanCIDR := lanAddressAndCIDR(host)
	corePath := CoreDir + "/" + opts.CoreName + ".xz"
	cfg := map[string]any{
		"schema_version": 1,
		"listen":         fmt.Sprintf("0.0.0.0:%d", ConsolePort),
		"runtime_dir":    "/var/run/zteplus",
		"panel_dir":      PanelDir,
		"model_name":     "BE5100 / ZXSLC SR7100",
		"core": map[string]any{
			"driver":                      opts.CoreName,
			"xz_path":                     corePath,
			"china_ip_rules_path":         RulesDir + "/china-ip.mrs",
			"api_secret":                  apiSecret,
			"subscription_interval_hours": 12,
			"subscription_max_bytes":      2 * MiB,
			"log_level":                   "warning",
			"memory_limit_mb":             128,
			"pin_cpu":                     1,
		},
		"proxy": map[string]any{
			"daily":              true,
			"mode":               opts.Mode,
			"mixed_port":         7890,
			"redir_port":         7892,
			"fake_dns_port":      1053,
			"real_dns_port":      1054,
			"api_port":           9090,
			"dns_upstream":       "127.0.0.1:53",
			"dns_response_rules": true,
			"tun_name":           "tun0",
			"tun_stack":          "system",
			"bind_address":       bindAddr,
			"allow_lan":          true,
			"fake_ip_cidr":       "198.18.0.0/16",
			"ads_enabled":        true,
		},
		"dataplane": map[string]any{
			"br_iface":     "br0",
			"lan_cidr":     lanCIDR,
			"fwmark":       "0x00100000",
			"route_table":  1000,
			"rule_pref":    100,
			"anti_dot":     false,
			"quic_reject":  true,
			"uu_ports":     []int{14554, 16363},
			"default_role": "smart",
		},
		"adblock": map[string]any{
			"enabled":       true,
			"block_mode":    "nxdomain",
			"pause_minutes": 5,
			"lists":         []string{RulesDir + "/ads.txt"},
			"ring_size":     500,
		},
		"auth": map[string]any{
			"setup_complete":        false,
			"ha_token":              haToken,
			"session_ttl_hours":     12,
			"login_max_failures":    5,
			"login_window_seconds":  60,
			"login_lockout_seconds": 300,
			"require_signature":     true,
		},
		"notifications": map[string]any{
			"cooldown_minutes": 10,
			"preferences": map[string]any{
				"pcdn_ratio":       true,
				"safe_mode":        true,
				"core_crash":       true,
				"plugin_low_space": true,
			},
		},
		"pcdn": map[string]any{
			"enabled":         false,
			"ratio_threshold": 0.80,
			"min_upload_mib":  512,
			"window_minutes":  60,
		},
		"plugins": map[string]any{
			"dir":               PkgDir + "/plugins",
			"config_dir":        PkgDir + "/plugin-config",
			"flash_floor_bytes": FlashFloorBytes,
			"memory_cap_mb":     32,
			"current_firmware":  firmware,
		},
		"devices": map[string]any{},
	}
	if len(opts.TrustedCPKKeys) > 0 {
		auth := cfg["auth"].(map[string]any)
		auth["trusted_ed25519_keys"] = opts.TrustedCPKKeys
	}
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("workflow: 无法序列化 config.json: %w", err)
	}
	return append(data, '\n'), nil
}

// installRecord is the on-disk record RestoreStock reads from the router and backup dir.
type installRecord struct {
	SchemaVersion     int               `json:"schema_version"`
	Product           string            `json:"product"`
	Version           string            `json:"version"`
	CreatedAt         string            `json:"created_at"`
	Host              string            `json:"host"`
	ProfileID         string            `json:"profile_id"`
	Firmware          string            `json:"firmware"`
	Core              string            `json:"core"`
	Mode              string            `json:"mode"`
	BackupDir         string            `json:"backup_dir"`
	PluginInfoRow     int               `json:"plugininfo_row"`
	CreatedPaths      []string          `json:"created_paths"`
	HATokenSet        bool              `json:"ha_token_set"`
	ConfigPreserved   bool              `json:"config_preserved,omitempty"`
	OriginalSwitches  map[string]string `json:"original_switches,omitempty"`
	PreExistingSSH    bool              `json:"pre_existing_ssh,omitempty"`
	PreExistingSSHDir bool              `json:"pre_existing_ssh_dir,omitempty"`
	PreExistingSSHRow bool              `json:"pre_existing_ssh_row,omitempty"`
}

func buildInstallRecord(req Request, res *InstallResult, opts InstallOptions, version string, preExistingSSH, preExistingSSHDir, preExistingSSHRow bool) installRecord {
	return installRecord{
		SchemaVersion:     1,
		Product:           "zteplus",
		Version:           firstNonEmpty(res.Version, version),
		CreatedAt:         timestamp(),
		Host:              req.HostOrDefault(),
		ProfileID:         firstNonEmpty(req.ProfileID, "be5100"),
		Firmware:          res.Firmware,
		Core:              opts.CoreName,
		Mode:              opts.Mode,
		BackupDir:         res.BackupDir,
		PluginInfoRow:     res.PluginInfoRow,
		CreatedPaths:      []string{PkgDir, AppDir},
		HATokenSet:        res.HAToken != "",
		ConfigPreserved:   res.ConfigPreserved,
		OriginalSwitches:  cloneStringMap(res.OriginalSwitches),
		PreExistingSSH:    preExistingSSH,
		PreExistingSSHDir: preExistingSSHDir,
		PreExistingSSHRow: preExistingSSHRow,
	}
}

func writeInstallRecordFile(dir string, rec installRecord) error {
	data, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(filepath.Join(dir, RecordName), append(data, '\n'), 0o600)
}

func writeRemoteInstallRecord(ctx context.Context, tr Transport, rec installRecord) error {
	data, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return err
	}
	return tr.UploadBytes(ctx, RemoteRecordPath, append(data, '\n'), 0o600)
}

func readRemoteInstallRecord(ctx context.Context, tr Transport) (*installRecord, error) {
	raw, err := tr.DownloadBytes(ctx, RemoteRecordPath)
	if err != nil || len(bytes.TrimSpace(raw)) == 0 {
		return nil, err
	}
	var rec installRecord
	if err := json.Unmarshal(raw, &rec); err != nil {
		return nil, err
	}
	return &rec, nil
}
