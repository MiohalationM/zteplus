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
	"zteplus-companion/core/ztecfg"
)

// MaxAllowedNANDBadBlocks is the upper bound of non-overlapping SPI-NAND bad
// blocks tolerated during installation. Retail 128–256 MiB SPI-NAND chips
// commonly ship with 1–10 factory-marked bad blocks handled transparently by
// MTD/JFFS2; counts above this threshold indicate abnormal flash degradation
// and abort installation fail-closed.
const MaxAllowedNANDBadBlocks = 20

// ErrLocalPackageValidation marks pre-write local package or option validation
// failures where the router has not been touched yet.
var ErrLocalPackageValidation = errors.New("workflow: 本地安装包预校验失败")

// InstallOptions tunes the optional ZTEPlus install.
type InstallOptions struct {
	RequireLocalReview  bool   `json:"-"`
	ReviewedSHA256      string `json:"-"`
	AcceptCustomPackage bool   `json:"-"`
	// ZteplusXZPath is a local zteplus.xz.
	ZteplusXZPath string `json:"zteplus_xz_path,omitempty"`
	// Mode is kept for backwards compatibility (defaults to bypass).
	Mode string `json:"mode,omitempty"`
	// ConfigMode controls config.json / ads.txt handling when ZTEPlus is already
	// installed: "" / "auto" preserves existing configuration and rules
	// independently; "preserve" additionally requires a nonempty config;
	// "reset" overwrites config.json & ads.txt with fresh defaults and tokens.
	ConfigMode string `json:"config_mode,omitempty"`
	// SetupSSHIfNeeded runs SetupSSH first when SSH is not ready.
	SetupSSHIfNeeded bool `json:"setup_ssh_if_needed,omitempty"`
	// SSHOptions are forwarded to SetupSSH.
	SSHOptions SetupSSHOptions `json:"ssh_options,omitempty"`
	// ChainStockUU opts in to Beta lossless backup & chain-load coexistence
	// with a pre-existing stock NetEase UU Accelerator on QDUU models (SR7011).
	ChainStockUU bool `json:"chain_stock_uu,omitempty"`
	// ManifestURL is a GitHub Releases manifest.json for online installs.
	ManifestURL string `json:"manifest_url,omitempty"`
	// MirrorMode controls GitHub Releases download acceleration:
	// "" / "auto" tries GitHub direct first and falls back to built-in mirrors;
	// "mirror" tries built-in mirrors first and falls back to GitHub direct;
	// "direct" uses GitHub direct only without mirror fallback.
	MirrorMode string `json:"mirror_mode,omitempty"`
	// MirrorPrefix is an optional custom HTTPS acceleration prefix (e.g.,
	// "https://gh-proxy.org/"). When set in ""/"auto" mode it is tried first.
	MirrorPrefix string `json:"mirror_prefix,omitempty"`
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
	// ConfigPreserved indicates that config.json was retained. In auto mode
	// existing rules are retained even when config.json needs to be created.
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
	// Warnings holds non-fatal post-install warnings (such as low free space).
	Warnings []string `json:"warnings,omitempty"`
}

// budgetItems are the default line items for a zteplus-only install.
// The web console SPA is embedded inside zteplus.xz, so panel defaults to 0
// unless an optional external panel bundle is explicitly sized via PanelBytes.
var budgetItems = map[string]int64{
	"daemon": int64(3565158), // ~3.4 MiB
	"panel":  int64(0),
	"rules":  int64(131072), // ~0.125 MiB (starter ads.txt + metadata headroom)
	"config": int64(262144), // ~0.25 MiB (config.json + ca-certificates.crt)
}

// BudgetPlan is the flash budget verdict.
type BudgetPlan struct {
	Items      map[string]int64 `json:"items"`
	Total      int64            `json:"total"`
	FreeBefore int64            `json:"free_before"`
	FreeAfter  int64            `json:"free_after"`
	Floor      int64            `json:"floor"`
	OK         bool             `json:"ok"`
}

// PlanBudget computes the on-flash cost for a zteplus-only install and applies
// the mandatory 2.5 MiB GC floor.
func PlanBudget(freeBefore, panelBytes int64) BudgetPlan {
	items := map[string]int64{}
	for k, v := range budgetItems {
		items[k] = v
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
		Items:      items,
		Total:      total,
		FreeBefore: freeBefore,
		FreeAfter:  after,
		Floor:      FlashFloorBytes,
		OK:         after >= FlashFloorBytes,
	}
}

// actualFlashPeak computes the strict peak flash cost of the actual downloaded
// zteplus daemon plus embedded assets, lifecycle scripts, and staging/config headroom.
func actualFlashPeak(daemonBytes, panelBytes int64) int64 {
	peak := daemonBytes +
		int64(len(CACertBundle())) +
		int64(len(InitScript())) +
		int64(len(WatchdogScript())) +
		int64(len(starterAdsTxt)) +
		262144
	if panelBytes > 0 {
		peak += panelBytes
	}
	return peak
}

type installPreflightState struct {
	profile           ztecfg.DeviceProfile
	firmware          string
	badBlocks         int
	existingPluginRow *PluginInfoRow
	origQDUUEnable    string
	freeBefore        int64
	budgetBytes       int64
	actualPeak        int64
	daemon            []byte
	manifestVersion   string
	hasExistingConfig bool
	hasExistingAds    bool
	preserveConfig    bool
}

type stagedInstallArtifacts struct {
	daemon          []byte
	manifestVersion string
}

// stageInstallArtifacts loads local zteplus.xz or downloads manifest + remote
// daemon artifact into memory without requiring a router shell session.
func stageInstallArtifacts(ctx context.Context, deps Deps, opts InstallOptions, emit ProgressFunc) (*stagedInstallArtifacts, error) {
	out := &stagedInstallArtifacts{}
	var (
		daemonEntry     *releaseEntry
		preferredMirror string
		err             error
	)
	if opts.ZteplusXZPath != "" {
		out.daemon, err = readInstallPackage(opts, false)
		if err != nil {
			return nil, fmt.Errorf("%w: 无法读取 %s: %v", ErrLocalPackageValidation, opts.ZteplusXZPath, err)
		}
	} else if opts.ManifestURL != "" && deps.DownloadArtifact != nil {
		m, usedMirror, fetchErr := fetchManifestWithMirror(ctx, deps, opts.ManifestURL, opts, emit)
		if fetchErr != nil {
			return nil, fetchErr
		}
		preferredMirror = usedMirror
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
			out.manifestVersion = v
		}
	} else {
		return nil, fmt.Errorf(
			"%w: 缺少 zteplus 产物。请选择本地文件，或配置 GitHub Releases 清单地址。", ErrLocalPackageValidation)
	}

	if out.daemon == nil && daemonEntry != nil {
		Emit(emit, StepUpload, TotalSteps, "下载发布产物", daemonEntry.Name, LevelInfo, 18)
		out.daemon, _, err = downloadArtifactWithMirror(ctx, deps, daemonEntry.URL, daemonEntry.SHA256, opts, preferredMirror, emit)
		if err != nil {
			return nil, fmt.Errorf("workflow: 下载 %s 失败: %w", daemonEntry.Name, err)
		}
	}
	return out, nil
}

// runInstallPreflight performs all read-only ZTEPlus install gates (firmware,
// NAND bad blocks, PluginInfo ownership, config preservation probe, artifact
// resolution, and flash budget including optional reservedBytes for ssh32)
// BEFORE any router mutation occurs.
func runInstallPreflight(
	ctx context.Context,
	req Request,
	deps Deps,
	opts *InstallOptions,
	tr Transport,
	backupDir string,
	backupProfileID string,
	configMode string,
	reservedBytes int64,
	preStaged *stagedInstallArtifacts,
	emit ProgressFunc,
) (*installPreflightState, error) {
	pf := &installPreflightState{}

	// 1) Firmware gate.
	firmware := ""
	if out, _, code, err := tr.Run(ctx, "cat /proc/zte/verinfo/softVersion 2>/dev/null"); err == nil && code == 0 {
		firmware = strings.TrimSpace(out)
	}
	if firmware == "" {
		return nil, fmt.Errorf("workflow: 无法读取固件版本，拒绝安装")
	}
	profile, err := resolveProfile(req.ProfileID)
	if err != nil {
		return nil, err
	}
	if isAutoProfileID(req.ProfileID) {
		matchedBoard := false
		if out, _, code, err := tr.Run(ctx, "cat /proc/capability/boardtype 2>/dev/null"); err == nil && code == 0 {
			if matched, ok := ztecfg.ProfileByBoardOrModel("", strings.TrimSpace(out)); ok {
				profile = matched
				matchedBoard = true
			}
		}
		if !matchedBoard && backupProfileID != "" {
			if matched, ok := ztecfg.ProfileByID(backupProfileID); ok {
				profile = matched
			}
		}
	}
	pf.profile = profile
	if !profile.SupportsPluginPlatform() {
		return nil, pluginPlatformUnsupportedErr(profile, "安装 ZTEPlus 控制台")
	}
	minimum := firstNonEmpty(profile.FirmwareMin, FirmwareMin)
	if !firmwareAtLeast(firmware, minimum) {
		return nil, fmt.Errorf("workflow: 固件 %s 低于支持的基线 %s，拒绝安装", firmware, minimum)
	}
	pf.firmware = firmware
	Emit(emit, StepPreflight, TotalSteps, "固件检查通过", firmware, LevelInfo, 30)

	// 2) Bad blocks (honest sysfs check: refuse when zero MTD counters were readable).
	bad, badVerified, err := readNANDBadBlocks(ctx, tr)
	if err != nil {
		return nil, fmt.Errorf("workflow: 无法读取 NAND 坏块计数: %w", err)
	}
	if !badVerified {
		return nil, fmt.Errorf("workflow: 未能读取任何 MTD NAND 坏块计数（/sys/class/mtd 不可读），拒绝按 0 坏块安装")
	}
	pf.badBlocks = bad
	if bad > MaxAllowedNANDBadBlocks {
		return nil, fmt.Errorf("workflow: 检测到 %d 个 NAND 坏块（超过安全阈值 %d），闪存健康状况异常，拒绝安装", bad, MaxAllowedNANDBadBlocks)
	}
	if bad > 0 {
		Emit(emit, StepPreflight, TotalSteps, "NAND 坏块检查通过（含少量出厂坏块）",
			fmt.Sprintf("检测到 %d 个坏块（在 SPI-NAND 正常容差 ≤%d 内，JFFS2 会自动跳过）", bad, MaxAllowedNANDBadBlocks),
			LevelWarn, 35)
	} else {
		Emit(emit, StepPreflight, TotalSteps, "NAND 坏块检查通过", "0", LevelInfo, 35)
	}

	// 3) PluginInfo ownership gate (S2), or QDCfg + /Plugin/uuplugin safety
	// gate for QDUU autostart models (such as ZXSLC SR7011).
	if profile.UsesQDUUAutostart() {
		if _, _, err := inspectQDUUHookWithOptions(ctx, tr, opts.ChainStockUU); err != nil {
			return nil, err
		}
		origQDUU, err := readQDUUEnable(ctx, tr)
		if err != nil {
			return nil, fmt.Errorf("workflow: 无法读取 %s，拒绝安装: %w", QDUUTable, err)
		}
		pf.origQDUUEnable = origQDUU
		if isBridge, detail := probeQDUUBridgeMode(ctx, tr); isBridge {
			Emit(emit, StepPreflight, TotalSteps, "警告：检测到 AP/桥接/Slave 模式",
				fmt.Sprintf("%s — 原厂 uuplugind 在桥接模式下会跳过开机自启，冷重启后 ZTEPlus 不会自动拉起", detail), LevelWarn, 35)
		}
	} else {
		rows, err := readPluginInfoRows(ctx, tr)
		if err != nil {
			return nil, fmt.Errorf("workflow: 无法读取 PluginInfo，拒绝安装: %w", err)
		}
		existingRow, err := resolvePluginRow(rows, "zteplus")
		if err != nil {
			return nil, err
		}
		pf.existingPluginRow = existingRow
	}

	// 4) Strict 3-state config.json & ads.txt detection before writing anything.
	readRemoteCfg := tr.DownloadBytes
	if pf.profile.UsesQDUUAutostart() {
		readRemoteCfg = func(ctx context.Context, remotePath string) ([]byte, error) {
			return downloadFileLiteWithBusyBox(ctx, tr, remotePath, "")
		}
	}
	cfgState, cfgProbeErr := probeRemoteFileState(ctx, tr, ConfigPath)
	if cfgProbeErr != nil {
		if configMode != "reset" {
			return nil, fmt.Errorf("workflow: 无法确认路由器现有配置状态，已中止安装以防误覆盖: %w", cfgProbeErr)
		}
		Emit(emit, StepPreflight, TotalSteps, "无法探测现有配置状态，按重置模式继续", safeErr(cfgProbeErr), LevelWarn, 36)
		if existingCfg, dlErr := readRemoteCfg(ctx, ConfigPath); dlErr == nil && len(existingCfg) > 0 {
			if wErr := writeFileAtomic(filepath.Join(backupDir, "zteplus-config.json.bak"), existingCfg, 0o600); wErr != nil {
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
	pf.hasExistingConfig = cfgState == "exists"
	pf.hasExistingAds = adsState == "exists" || adsState == "empty"
	pf.preserveConfig = pf.hasExistingConfig && configMode != "reset"
	if pf.hasExistingConfig {
		existingCfg, dlErr := readRemoteCfg(ctx, ConfigPath)
		if dlErr != nil || len(existingCfg) == 0 {
			if configMode == "reset" {
				if dlErr == nil {
					dlErr = errors.New("读取到的 config.json 为空")
				}
				return nil, fmt.Errorf("workflow: 重置模式需先备份现有 config.json，但备份读取失败，已中止: %w", dlErr)
			}
			Emit(emit, StepPreflight, TotalSteps, "备份现有 config.json 失败（保留模式不会改写原文件）", safeErr(dlErr), LevelWarn, 36)
		} else if wErr := writeFileAtomic(filepath.Join(backupDir, "zteplus-config.json.bak"), existingCfg, 0o600); wErr != nil {
			if configMode == "reset" {
				return nil, fmt.Errorf("workflow: 重置模式保存现有 config.json 备份失败，已中止: %w", wErr)
			}
			Emit(emit, StepPreflight, TotalSteps, "保存现有 config.json 备份失败", safeErr(wErr), LevelWarn, 36)
		}
	}
	if pf.preserveConfig {
		Emit(emit, StepPreflight, TotalSteps, "检测到已有配置，按保留模式修复（原密码、订阅、DNS 与 HA 令牌保持不变）", ConfigPath, LevelInfo, 36)
	}

	// 5) Read /Plugin free space and resolve manifest / local artifacts.
	free, err := dfBytes(ctx, tr, PluginRoot)
	if err != nil {
		return nil, fmt.Errorf("workflow: 无法读取 /Plugin 剩余空间: %w", err)
	}
	pf.freeBefore = free

	var (
		daemonEntry     *releaseEntry
		preferredMirror string
	)
	if preStaged != nil {
		pf.daemon = preStaged.daemon
		pf.manifestVersion = preStaged.manifestVersion
	} else {
		if opts.ZteplusXZPath != "" {
			pf.daemon, err = readInstallPackage(*opts, false)
			if err != nil {
				return nil, fmt.Errorf("%w: 无法读取 %s: %v", ErrLocalPackageValidation, opts.ZteplusXZPath, err)
			}
		} else if opts.ManifestURL != "" && deps.DownloadArtifact != nil {
			m, usedMirror, fetchErr := fetchManifestWithMirror(ctx, deps, opts.ManifestURL, *opts, emit)
			if fetchErr != nil {
				return nil, fetchErr
			}
			preferredMirror = usedMirror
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
				pf.manifestVersion = v
			}
		} else {
			return nil, fmt.Errorf(
				"workflow: 缺少 zteplus 产物。请选择本地文件，或配置 GitHub Releases 清单地址。")
		}
	}

	if !pf.preserveConfig {
		opts.Mode = "bypass"
	}

	// 6) Estimated budget gate (including any reservedBytes for pending ssh32 install).
	effectiveFree := free - reservedBytes
	plan := PlanBudget(effectiveFree, opts.PanelBytes)
	if pf.profile.DirectFlashELF {
		// Layout 2 stores raw zteplus ELF directly on JFFS2 (~56% zlib compression:
		// ~6.5 MiB zteplus vs ~3.4 MiB .xz baseline).
		plan.Total += int64(3 * MiB)
		plan.FreeAfter = effectiveFree - plan.Total
		plan.OK = plan.FreeAfter >= FlashFloorBytes
	}
	pf.budgetBytes = plan.Total
	if !plan.OK {
		if reservedBytes > 0 {
			return nil, fmt.Errorf("%w: 剩余 %s，扣除 ssh32（%s）与 ZTEPlus 计划占用（%s）后仅剩 %s（底线 %s）",
				ErrFlashFloor, humanBytes(free), humanBytes(reservedBytes), humanBytes(plan.Total),
				humanBytes(plan.FreeAfter), humanBytes(FlashFloorBytes))
		}
		return nil, fmt.Errorf("%w: 剩余 %s，计划占用 %s，安装后仅剩 %s（底线 %s）",
			ErrFlashFloor, humanBytes(free), humanBytes(plan.Total), humanBytes(plan.FreeAfter), humanBytes(FlashFloorBytes))
	}
	Emit(emit, StepPreflight, TotalSteps, "闪存初步估算通过",
		fmt.Sprintf("剩余 %s → 预计余量 %s，仍需按实际安装包复核", humanBytes(free), humanBytes(plan.FreeAfter)), LevelInfo, 40)

	// 7) Download any remote artifacts resolved from the manifest.
	if pf.daemon == nil && daemonEntry != nil {
		if !isValidSHA256Hex(daemonEntry.SHA256) {
			return nil, fmt.Errorf("workflow: %s 缺少有效的 SHA-256 校验值，拒绝下载", daemonEntry.Name)
		}
		Emit(emit, StepUpload, TotalSteps, "下载发布产物", daemonEntry.Name, LevelInfo, 45)
		pf.daemon, _, err = downloadArtifactWithMirror(ctx, deps, daemonEntry.URL, daemonEntry.SHA256, *opts, preferredMirror, emit)
		if err != nil {
			return nil, fmt.Errorf("workflow: 下载 %s 失败: %w", daemonEntry.Name, err)
		}
	}

	// 8) Strict actual-byte peak flash budget check BEFORE any router write.
	pf.actualPeak = actualFlashPeak(int64(len(pf.daemon)), opts.PanelBytes)
	if pf.actualPeak > pf.budgetBytes {
		pf.budgetBytes = pf.actualPeak
	}
	if effectiveFree-pf.actualPeak < FlashFloorBytes {
		if reservedBytes > 0 {
			return nil, fmt.Errorf("%w: 实际安装包峰值占用 %s，另需预留 ssh32 %s，/Plugin 剩余 %s，安装后仅剩 %s（底线 %s）",
				ErrFlashFloor, humanBytes(pf.actualPeak), humanBytes(reservedBytes), humanBytes(free),
				humanBytes(effectiveFree-pf.actualPeak), humanBytes(FlashFloorBytes))
		}
		return nil, fmt.Errorf("%w: 实际安装包峰值占用 %s，/Plugin 剩余 %s，安装后仅剩 %s（底线 %s）",
			ErrFlashFloor, humanBytes(pf.actualPeak), humanBytes(free), humanBytes(free-pf.actualPeak), humanBytes(FlashFloorBytes))
	}
	return pf, nil
}

// InstallZTEPlus installs the optional ZTEPlus plugin.
//
// Gates, in order:
//  1. cold backup (red line 1);
//  2. read-only preflight (firmware >= V1.0.0.4B8.8000, NAND bad blocks == 0,
//     PluginInfo ownership, combined flash budget >= 2.5 MiB) BEFORE writing
//     ssh32 (when auto-bootstrapping SSH) or touching /Plugin;
//  3. SSH transport ready (optionally bootstrapped automatically after preflight);
//  4. transactional upload, PluginInfo registration, startup & health probe,
//     with full rollback on failure.
func InstallZTEPlus(ctx context.Context, req Request, deps Deps, opts InstallOptions, emit ProgressFunc) (_ *InstallResult, retErr error) {
	configMode := strings.ToLower(strings.TrimSpace(opts.ConfigMode))
	switch configMode {
	case "", "auto", "preserve", "reset":
	default:
		return nil, fmt.Errorf("%w: 未知的配置模式 %q（auto | preserve | reset）", ErrLocalPackageValidation, opts.ConfigMode)
	}
	if _, _, err := validateMirrorConfig(opts.MirrorMode, opts.MirrorPrefix); err != nil {
		return nil, err
	}
	explicitProfile, err := resolveProfile(req.ProfileID)
	if err != nil {
		return nil, err
	}
	if !isAutoProfileID(req.ProfileID) && !explicitProfile.SupportsLitePlatform() && !explicitProfile.SupportsPluginPlatform() {
		return nil, pluginPlatformUnsupportedErr(explicitProfile, "安装 ZTEPlus 控制台")
	}

	host := req.HostOrDefault()
	res := &InstallResult{PluginInfoRow: -1, ConsoleURL: fmt.Sprintf("http://%s:%d/", host, ConsolePort)}
	if opts.Mode == "" {
		opts.Mode = "bypass"
	}
	chainStockUU := opts.ChainStockUU || opts.SSHOptions.ChainStockUU
	opts.ChainStockUU = chainStockUU
	opts.SSHOptions.ChainStockUU = chainStockUU

	// 1) Cold backup.
	backup, err := BackupStock(ctx, req, deps, emit)
	if err != nil {
		return nil, fmt.Errorf("%w: 冷备失败，已中止: %w", ErrBackupRequired, err)
	}
	res.BackupDir = backup.Dir
	if !isAutoProfileID(req.ProfileID) && explicitProfile.SupportsLitePlatform() {
		return installZTEPlusLite(ctx, req, deps, opts, explicitProfile, backup, emit)
	}
	if backup.ProfileID != "" {
		if detected, ok := ztecfg.ProfileByID(backup.ProfileID); ok {
			if detected.SupportsLitePlatform() {
				return installZTEPlusLite(ctx, req, deps, opts, detected, backup, emit)
			}
			if !detected.SupportsPluginPlatform() {
				return nil, pluginPlatformUnsupportedErr(detected, "安装 ZTEPlus 控制台")
			}
		}
	}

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
		pf                *installPreflightState
	)
	if sshErr != nil || tr == nil {
		if !opts.SetupSSHIfNeeded {
			return nil, fmt.Errorf("workflow: 安装 ZTEPlus 需要可用的 SSH（勾选“自动固化 SSH”即可一键完成）: %v", sshErr)
		}
		Emit(emit, StepSSH, TotalSteps, "SSH 尚不可用，先自动固化", "", LevelInfo, 20)
		// Stage local/remote ZTEPlus artifacts BEFORE opening Telnet so slow
		// network downloads never keep an idle Telnet session open (or reboot
		// the router unnecessarily when artifacts cannot be fetched).
		preStaged, stageErr := stageInstallArtifacts(ctx, deps, opts, emit)
		if stageErr != nil {
			return nil, stageErr
		}
		var preflightErr error
		sshRes, setupErr := setupSSH(ctx, req, deps, opts.SSHOptions, backup, func(ctx context.Context, write Transport, sshPeak int64) error {
			var err error
			pf, err = runInstallPreflight(ctx, req, deps, &opts, write, backup.Dir, backup.ProfileID, configMode, sshPeak, preStaged, emit)
			if err != nil {
				preflightErr = err
				return err
			}
			return nil
		}, emit)
		if preflightErr != nil {
			return nil, preflightErr
		}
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
	release, lockErr := acquireMaintenance(ctx, tr)
	if lockErr != nil {
		return nil, lockErr
	}
	defer release()
	if res.SSHHostKeyFingerprint == "" {
		if hk, ok := tr.(interface{ HostKeyFingerprint() string }); ok {
			res.SSHHostKeyFingerprint = strings.TrimSpace(hk.HostKeyFingerprint())
		}
	}

	// Load any prior install record or SSH ownership metadata before mutating switches.
	priorRec, _ := readRemoteInstallRecord(ctx, tr)
	priorSSHMeta, _ := readSSHCompanionMeta(ctx, tr)
	isBackupQDUU := false
	if backup.ProfileID != "" {
		if bp, ok := ztecfg.ProfileByID(backup.ProfileID); ok && bp.UsesQDUUAutostart() {
			isBackupQDUU = true
		}
	}
	priorQDUU := ""
	if priorRec != nil {
		preExistingSSH = priorRec.PreExistingSSH
		preExistingSSHDir = priorRec.PreExistingSSHDir
		preExistingSSHRow = priorRec.PreExistingSSHRow
		priorQDUU = strings.TrimSpace(priorRec.OriginalQDUUEnable)
		if len(priorRec.OriginalSwitches) > 0 {
			originalSwitches = cloneStringMap(priorRec.OriginalSwitches)
		}
	} else if !sshBootstrapped {
		if priorSSHMeta != nil {
			preExistingSSH = priorSSHMeta.PreExistingSSH
			preExistingSSHDir = priorSSHMeta.PreExistingDir
			preExistingSSHRow = priorSSHMeta.PreExistingRow
			priorQDUU = strings.TrimSpace(priorSSHMeta.OriginalQDUUEnable)
			if len(priorSSHMeta.OriginalSwitches) > 0 && len(originalSwitches) == 0 {
				originalSwitches = cloneStringMap(priorSSHMeta.OriginalSwitches)
			}
		} else {
			preExistingSSH = true
			if dirOut, _, dirCode, _ := tr.Run(ctx, "test -d "+SSH32Dir+" && echo yes || echo no"); dirCode == 0 && strings.TrimSpace(dirOut) == "yes" {
				preExistingSSHDir = true
			}
			if !explicitProfile.UsesQDUUAutostart() && !isBackupQDUU {
				if rows, rowErr := readPluginInfoRows(ctx, tr); rowErr == nil && findPluginRow(rows, "ssh32") != nil {
					preExistingSSHRow = true
				}
			}
		}
	}
	if priorQDUU == "" && priorSSHMeta != nil {
		priorQDUU = strings.TrimSpace(priorSSHMeta.OriginalQDUUEnable)
	}
	// Preserve original switch snapshot recorded by an earlier install or
	// standalone LockUpgradeSwitches (S5) before falling back to live switches.
	liveInstProfile := explicitProfile.ID
	if isAutoProfileID(req.ProfileID) {
		liveInstProfile = backup.ProfileID
	}
	if len(originalSwitches) == 0 {
		if localRec := readLocalInstallRecordFallbackForIdentity(req.WorkDirOrDefault(), host, res.SSHHostKeyFingerprint, liveInstProfile, backup.Firmware, true); localRec != nil && len(localRec.OriginalSwitches) > 0 {
			originalSwitches = cloneStringMap(localRec.OriginalSwitches)
		}
	}
	if len(originalSwitches) == 0 {
		if localSw := readLocalUpgradeSwitchesFallbackForIdentity(req.WorkDirOrDefault(), host, res.SSHHostKeyFingerprint, liveInstProfile, backup.Firmware); len(localSw) > 0 {
			originalSwitches = cloneStringMap(localSw)
		}
	}

	// 3-7) Run read-only preflight on the existing-SSH path, or re-check live
	// /Plugin free space after ssh32 landed on the auto-SSH path.
	if pf == nil {
		pf, err = runInstallPreflight(ctx, req, deps, &opts, tr, backup.Dir, backup.ProfileID, configMode, 0, nil, emit)
		if err != nil {
			return nil, err
		}
	} else {
		free, dfErr := dfBytes(ctx, tr, PluginRoot)
		if dfErr != nil {
			return nil, fmt.Errorf("workflow: 无法读取 /Plugin 剩余空间: %w", dfErr)
		}
		pf.freeBefore = free
		if free-pf.actualPeak < FlashFloorBytes {
			return nil, fmt.Errorf("%w: 实际安装包峰值占用 %s，/Plugin 剩余 %s，安装后仅剩 %s（底线 %s）",
				ErrFlashFloor, humanBytes(pf.actualPeak), humanBytes(free), humanBytes(free-pf.actualPeak), humanBytes(FlashFloorBytes))
		}
	}

	res.Firmware = pf.firmware
	res.BadBlocks = pf.badBlocks
	res.FreeBefore = pf.freeBefore
	res.BudgetBytes = pf.budgetBytes
	res.ConfigPreserved = pf.preserveConfig
	if pf.profile.UsesQDUUAutostart() {
		if isBridge, detail := probeQDUUBridgeMode(ctx, tr); isBridge {
			res.Warnings = append(res.Warnings, fmt.Sprintf("检测到当前处于 AP/桥接/Slave 模式（%s）：原厂 uuplugind 在该模式下会跳过开机自启，冷重启后 SSH 与 ZTEPlus 不会自动拉起，建议切回路由模式", detail))
		}
	}
	if isAutoProfileID(req.ProfileID) && pf.profile.ID != "" {
		req.ProfileID = pf.profile.ID
	}

	version := "unknown"
	if pf.manifestVersion != "" {
		version = pf.manifestVersion
	}

	// Fail closed when inspecting pre-existing directories so a transient SSH
	// error can never make rollback misclassify an upgrade as a fresh install.
	existedPkgDir, err := remoteDirExists(ctx, tr, PkgDir)
	if err != nil {
		return nil, fmt.Errorf("workflow: 无法确认 %s 目录状态，已中止安装: %w", PkgDir, err)
	}
	existedAppDir, err := remoteDirExists(ctx, tr, AppDir)
	if err != nil {
		return nil, fmt.Errorf("workflow: 无法确认 %s 目录状态，已中止安装: %w", AppDir, err)
	}
	existedPkgDir = existedPkgDir || pf.hasExistingConfig || pf.hasExistingAds

	// Prepare lightweight transactional rollback for binaries, scripts/configs,
	// newly created directories, newly registered PluginInfo row, upgrade
	// switches, and restarting a previously running service on upgrade failure.
	// Registered after `defer tr.Close()` so LIFO runs rollback while SSH is open.
	txID, err := randomHex(4)
	if err != nil {
		return nil, fmt.Errorf("workflow: 无法生成安装事务编号: %w", err)
	}
	tx := installTx{
		txID:             txID,
		profile:          pf.profile,
		wasRunning:       deps.probe(ctx, host, ConsolePort, 500*time.Millisecond),
		existedPkgDir:    existedPkgDir,
		existedAppDir:    existedAppDir,
		existedPluginRow: pf.existingPluginRow != nil,
	}
	installCommitted := false
	defer func() {
		if installCommitted {
			return
		}
		rbCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
		defer cancel()
		if rbErr := rollbackInstallTx(rbCtx, tr, deps, host, &tx); rbErr != nil {
			retErr = errors.Join(retErr, rbErr)
		}
	}()

	recordPreRec := func(rec installRecord) error {
		recPath := filepath.Join(backup.Dir, RecordName)
		_, statErr := os.Stat(recPath)
		existed := statErr == nil
		if err := writeInstallRecordFile(backup.Dir, rec); err != nil {
			return err
		}
		if !existed && tx.preRecPath == "" {
			tx.preRecPath = recPath
		}
		return nil
	}

	// 7c) All read-only preflight gates passed. For existing-SSH installs, read
	// original switches and persist install-record.json locally BEFORE mutating
	// the router's silent-upgrade switches.
	if !sshBootstrapped && opts.SSHOptions.LockUpgrade {
		before, err := readUpgradeSwitches(ctx, tr)
		if err != nil {
			return nil, fmt.Errorf("workflow: 读取原厂升级开关失败: %w", err)
		}
		if len(originalSwitches) == 0 {
			originalSwitches = cloneStringMap(before)
		}
		res.OriginalSwitches = cloneStringMap(originalSwitches)
		res.PreExistingSSH = preExistingSSH
		preRec := buildInstallRecord(req, res, opts, version, preExistingSSH, preExistingSSHDir, preExistingSSHRow)
		if err := recordPreRec(preRec); err != nil {
			Emit(emit, StepSSH, TotalSteps, "预写本地安装记录失败", safeErr(err), LevelWarn, 50)
		}

		locked, origSw, lockErr := lockReadSwitches(ctx, tr, before)
		for _, sw := range allUpgradeSwitches() {
			key, want := sw[0]+"."+sw[2], sw[3]
			if cur, ok := origSw[key]; ok && cur != want {
				tx.switchesModified = true
				tx.switchesToRestore = cloneStringMap(origSw)
				break
			}
		}
		if lockErr != nil {
			return nil, fmt.Errorf("workflow: 锁定原厂自动升级开关失败: %w", lockErr)
		} else {
			res.UpgradeSwitches = locked
			Emit(emit, StepSSH, TotalSteps, "已确认关闭原厂自动升级", fmt.Sprintf("%d 项", len(locked)), LevelInfo, 51)
		}
	} else {
		res.OriginalSwitches = cloneStringMap(originalSwitches)
		res.PreExistingSSH = preExistingSSH
		preRec := buildInstallRecord(req, res, opts, version, preExistingSSH, preExistingSSHDir, preExistingSSHRow)
		_ = recordPreRec(preRec)
	}

	// 8) Stop any running ZTEPlus instance before overwriting binaries so the
	// post-install :9099 readiness check probes the newly uploaded daemon.
	Emit(emit, StepUpload, TotalSteps, "停止旧版 ZTEPlus（如正在运行）", "", LevelInfo, 52)
	_, _, _, _ = tr.Run(ctx, "/bin/sh "+AppDir+"/stop.sh 2>/dev/null || true")
	_, _, _, _ = tr.Run(ctx, stopZTEPlusProcessCmd(pf.profile))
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
	if err := verifyMainStopped(ctx, tr); err != nil {
		return nil, err
	}
	tx.stoppedOldDaemon = true
	// Recheck after the last daemon write. The first budget was a preview.
	freeNow, spaceErr := dfBytes(ctx, tr, PluginRoot)
	if spaceErr != nil || freeNow-pf.actualPeak < FlashFloorBytes {
		return nil, fmt.Errorf("%w: 停服后复核空间不足，未切换主程序", ErrFlashFloor)
	}

	// 9) Create the layout and upload binaries via atomic staged swap (.new -> verify -> mv)
	// with isolated .install-bak-<txID> rollback backups (never touching self-update .prev).
	tx.createdDirs = true
	dirs := []string{PkgDir, BinDir, PanelDir, ConfigDir, RulesDir, AppDir,
		PkgDir + "/plugins", PkgDir + "/plugin-config"}
	for _, dir := range dirs {
		if _, _, code, err := tr.Run(ctx, "mkdir -p "+dir); err != nil {
			return nil, err
		} else if code != 0 {
			return nil, fmt.Errorf("workflow: 无法创建 %s（rc=%d）", dir, code)
		}
	}

	// Install the boot interlock before touching the first payload. An
	// interrupted transaction stays on stock networking until explicit repair.
	if err := markInstalling(ctx, tr, txID); err != nil {
		return nil, err
	}
	tx.guarded = true
	initFile, initErr := uploadTransactionalFile(ctx, tr, AppDir+"/init.sh", InitScript(), 0755, txID)
	if initFile.path != "" {
		tx.uploadedFiles = append(tx.uploadedFiles, initFile)
	}
	if initErr != nil {
		return nil, initErr
	}
	if _, _, rc, e := tr.Run(ctx, "sync"); rc != 0 || e != nil {
		return nil, errors.New("启动保护未能同步")
	}
	// Stage and install zteplus daemon (Direct-ELF on /Plugin JFFS2 for 256 MiB
	// RAM models such as SR7011; compressed .xz + .sha256 for standard models).
	if pf.profile.DirectFlashELF {
		extraAssets := actualFlashPeak(0, opts.PanelBytes)
		directUploaded, directSwapped, dErr := installDirectFlashELFs(ctx, tr, pf, extraAssets, txID, emit)
		tx.swappedBinaries = append(tx.swappedBinaries, directSwapped...)
		if dErr != nil {
			return nil, dErr
		}
		res.Uploaded = append(res.Uploaded, directUploaded...)
		res.BudgetBytes = pf.budgetBytes
	} else {
		daemonSHA := AssetDigest(pf.daemon)
		daemonSwap, err := uploadStagedBinary(ctx, tr, DaemonXZ, DaemonSHA, ZteplusXZ, pf.daemon, daemonSHA, txID)
		if err != nil {
			return nil, err
		}
		tx.swappedBinaries = append(tx.swappedBinaries, daemonSwap)
		res.Uploaded = append(res.Uploaded, DaemonXZ, DaemonSHA)
	}

	type upload struct {
		path string
		data []byte
		perm uint32
	}
	// Do not carry an unrelated pending OTA target over a manual repair.
	// Include this file in the same rollback set as the binary and sidecars.
	uploads := []upload{{BinDir + "/update-state.json", []byte(`{"pending":false}`), 0600}}
	if !pf.preserveConfig {
		bindAddr, lanCIDR, lanDetected, lanErr := detectLANBridgeCIDR(ctx, tr, host)
		if lanErr != nil {
			return nil, lanErr
		}
		if !lanDetected {
			Emit(emit, StepUpload, TotalSteps, "未读取到 br0 前缀，暂按 IPv4 /24 生成初始配置", bindAddr+" -> "+lanCIDR, LevelWarn, 60)
		}
		haToken, err := randomHex(24)
		if err != nil {
			return nil, err
		}
		apiSecret, err := randomHex(16)
		if err != nil {
			return nil, err
		}
		res.HAToken = haToken
		configJSON, err := buildConfigJSONWithLAN(opts, bindAddr, lanCIDR, apiSecret, haToken, pf.firmware, pf.profile.Model)
		if err != nil {
			return nil, err
		}
		uploads = append(uploads, upload{ConfigPath, configJSON, 0o600})
	}
	uploads = append(uploads, upload{ConfigDir + "/ca-certificates.crt", CACertBundle(), 0o644})
	if configMode == "reset" || !pf.hasExistingAds {
		uploads = append(uploads, upload{RulesDir + "/ads.txt", []byte(starterAdsTxt), 0o644})
	}
	uploads = append(uploads,

		upload{AppDir + "/zteplus-watchdog-cleanup.sh", WatchdogScript(), 0o755},
		upload{AppDir + "/control", controlFile("zteplus", version, "zteplus"), 0o644},
		upload{AppDir + "/start.sh", startWrapperForProfile(pf.profile), 0o755},
		upload{AppDir + "/stop.sh", stopWrapperForProfile(pf.profile), 0o755},
	)
	for _, u := range uploads {
		uf, upErr := uploadTransactionalFile(ctx, tr, u.path, u.data, u.perm, txID)
		if uf.path != "" {
			tx.uploadedFiles = append(tx.uploadedFiles, uf)
		}
		if upErr != nil {
			return nil, fmt.Errorf("workflow: 上传 %s 失败: %w", u.path, upErr)
		}
		res.Uploaded = append(res.Uploaded, u.path)
	}
	Emit(emit, StepUpload, TotalSteps, "已上传插件文件", fmt.Sprintf("%d 个文件", len(res.Uploaded)), LevelInfo, 65)

	// 10) Autostart registration: PluginInfo row on standard models, or
	// QDCfg.QdUUplugindEnable + /Plugin/uuplugin + /Plugin/uu.conf on QDUU models.
	origQDUU := firstNonEmpty(priorQDUU, pf.origQDUUEnable)
	if pf.profile.UsesQDUUAutostart() {
		if err := tx.qduu.enableWithOptions(ctx, tr, host, opts.ChainStockUU); err != nil {
			return nil, err
		}
		res.PluginInfoRow = -1
		Emit(emit, StepPlugin, TotalSteps, "已配置 QDCfg UU 自启钩子", QDUUPluginPath, LevelInfo, 75)
	} else {
		row, err := registerPluginInfo(ctx, tr, "zteplus")
		if err != nil {
			return nil, err
		}
		res.PluginInfoRow = row
		if !tx.existedPluginRow {
			tx.registeredNewPluginRow = true
		}
		Emit(emit, StepPlugin, TotalSteps, "已注册 zteplus PluginInfo", fmt.Sprintf("行 %d", row), LevelInfo, 75)
	}

	// Persist install-record.json on the router transactionally before starting
	// the daemon so RestoreStock can recover original switches and SSH ownership,
	// while failed first installs still clean it up on rollback.
	rec := buildInstallRecord(req, res, opts, version, preExistingSSH, preExistingSSHDir, preExistingSSHRow)
	if pf.profile.UsesQDUUAutostart() && origQDUU != "" {
		rec.OriginalQDUUEnable = origQDUU
	}
	if recData, mErr := json.MarshalIndent(rec, "", "  "); mErr != nil {
		Emit(emit, StepPlugin, TotalSteps, "序列化路由器安装记录失败", safeErr(mErr), LevelWarn, 78)
	} else {
		uf, wErr := uploadTransactionalFile(ctx, tr, RemoteRecordPath, append(recData, '\n'), 0o600, txID)
		if uf.path != "" {
			tx.uploadedFiles = append(tx.uploadedFiles, uf)
		}
		if wErr != nil {
			Emit(emit, StepPlugin, TotalSteps, "写入路由器安装记录失败", safeErr(wErr), LevelWarn, 78)
		}
	}

	// 11) Start and verify the console.
	if err := finishInstall(ctx, tr, true); err != nil {
		return nil, err
	}
	tx.startedNewDaemon = true
	if _, _, code, err := tr.Run(ctx, startZTEPlusDetachedCmd(pf.profile)); err != nil {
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

	// 12) Verify the post-install /Plugin flash floor BEFORE deleting rollback
	// backups and committing the transaction. Fail closed on df errors or when
	// free space falls below the mandatory 2.50 MiB GC floor so defer rolls back.
	afterPreCommit, dfErr := dfBytes(ctx, tr, PluginRoot)
	if dfErr != nil {
		return nil, fmt.Errorf("%w: 安装后无法读取 /Plugin 剩余空间，已中止提交并回滚: %w", ErrFlashFloor, dfErr)
	}
	if afterPreCommit < FlashFloorBytes {
		return nil, fmt.Errorf("%w: 安装后 /Plugin 实测剩余空间 %s 低于 %s 安全底线，已中止提交并回滚",
			ErrFlashFloor, humanBytes(afterPreCommit), humanBytes(FlashFloorBytes))
	}

	// All uploads, PluginInfo registration, daemon launch, health checks, and
	// final flash-floor verification succeeded: clean up isolated
	// .install-bak-<txID> backups (never touching self-update .prev files) and
	// commit the transaction.
	cleanupInstallBackups(ctx, tr, tx.swappedBinaries, tx.uploadedFiles)
	installCommitted = true

	res.Installed = true
	res.Version = version
	res.FreeAfter = afterPreCommit
	if afterClean, err := dfBytes(ctx, tr, PluginRoot); err == nil {
		res.FreeAfter = afterClean
	}

	// 13) Write the install record next to the backup.
	rec = buildInstallRecord(req, res, opts, version, preExistingSSH, preExistingSSHDir, preExistingSSHRow)
	if pf.profile.UsesQDUUAutostart() && origQDUU != "" {
		rec.OriginalQDUUEnable = origQDUU
	}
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

// extractUpgradeSwitches filters a raw switch table to known silent-upgrade
// switch keys (required and optional present-only switches).
func extractUpgradeSwitches(all map[string]string) map[string]string {
	if len(all) == 0 {
		return nil
	}
	allSw := allUpgradeSwitches()
	out := make(map[string]string, len(allSw))
	for _, sw := range allSw {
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

// installTx holds lightweight rollback state for a single InstallZTEPlus call.
type installTx struct {
	qduu                   qduuChanges
	txID                   string
	guarded                bool
	profile                ztecfg.DeviceProfile
	wasRunning             bool
	stoppedOldDaemon       bool
	existedPkgDir          bool
	existedAppDir          bool
	existedPluginRow       bool
	createdDirs            bool
	registeredNewPluginRow bool
	startedNewDaemon       bool
	switchesModified       bool
	switchesToRestore      map[string]string
	preRecPath             string
	swappedBinaries        []swappedBinary
	uploadedFiles          []uploadedFileTx
}

type uploadedFileTx struct {
	path          string
	bakPath       string
	existedBefore bool
}

// remoteDirExists checks whether dir exists on the router and fails closed on
// transport errors, non-zero exit codes, or unexpected output.
func remoteDirExists(ctx context.Context, tr Transport, dir string) (bool, error) {
	out, _, code, err := runWithMinTimeout(ctx, tr, "test -d "+dir+" && echo yes || echo no", liteTelnetWriteTimeout)
	if err != nil {
		return false, err
	}
	if code != 0 {
		return false, fmt.Errorf("检查目录 %s 状态失败（rc=%d）", dir, code)
	}
	switch lastNonEmptyLineLite(out) {
	case "yes":
		return true, nil
	case "no":
		return false, nil
	default:
		return false, fmt.Errorf("检查目录 %s 状态返回异常输出: %q", dir, truncate(strings.TrimSpace(out), 80))
	}
}

func remoteFileExists(ctx context.Context, tr Transport, filePath string) (bool, error) {
	out, _, code, err := runWithMinTimeout(ctx, tr, "test -f "+filePath+" && echo yes || echo no", liteTelnetWriteTimeout)
	if err != nil {
		return false, err
	}
	if code != 0 {
		return false, fmt.Errorf("检查文件 %s 状态失败（rc=%d）", filePath, code)
	}
	switch lastNonEmptyLineLite(out) {
	case "yes":
		return true, nil
	case "no":
		return false, nil
	default:
		return false, fmt.Errorf("检查文件 %s 状态返回异常输出: %q", filePath, truncate(strings.TrimSpace(out), 80))
	}
}

// If hard links are unavailable, a rollback copy must coexist with the
// original and any pending upload. A binary already staged at .new is
// counted by df, so only a future .tmp upload needs an additional reserve.
func backupCopyGuard(pendingBytes int) string {
	return fmt.Sprintf(`copy_backup() {
		n=$(wc -c < "$1") && fs=$(df -k "$1") &&
		printf '%%s\n' "$fs" | awk -v n="$n" 'END {
			if (NF < 5 || $(NF-2) !~ /^[0-9]+$/ || n !~ /^[[:space:]]*[0-9]+[[:space:]]*$/ || $(NF-2)*1024-n < %d) exit 1
		}' || { echo ZTEPLUS_BACKUP_SPACE >&2; return 1; }
		cp "$1" "$2" || { rm -f "$2"; return 1; }
	}; `, int64(pendingBytes)+FlashFloorBytes)
}

// uploadTransactionalFile backs up any existing file to path.install-bak-<txID>
// before uploading new bytes so failed installs can either restore the prior
// version or remove newly created files.
func uploadTransactionalFile(ctx context.Context, tr Transport, remotePath string, data []byte, perm uint32, txID string) (uploadedFileTx, error) {
	bakPath := remotePath + ".install-bak-" + txID
	prepCmd := fmt.Sprintf(
		`p=%s; b=%s; rm -f "$b"; %s`+
			`if [ -f "$p" ]; then ln -f "$p" "$b" 2>/dev/null || copy_backup "$p" "$b" || exit 1; echo existed; else echo new; fi`,
		shellQuote(remotePath), shellQuote(bakPath), backupCopyGuard(len(data)),
	)
	out, errOut, code, err := tr.Run(ctx, prepCmd)
	if err != nil {
		return uploadedFileTx{}, err
	}
	if code != 0 {
		if strings.Contains(errOut, "ZTEPLUS_BACKUP_SPACE") {
			return uploadedFileTx{}, fmt.Errorf("%w: 无法确认旧文件副本和待上传文件同时存在时仍有 %s 余量，已停止替换 %s", ErrFlashFloor, humanBytes(FlashFloorBytes), remotePath)
		}
		return uploadedFileTx{}, fmt.Errorf("备份现有 %s 失败（rc=%d）: %s", remotePath, code, truncate(strings.TrimSpace(errOut), 160))
	}
	uf := uploadedFileTx{
		path:          remotePath,
		bakPath:       bakPath,
		existedBefore: strings.TrimSpace(out) == "existed",
	}
	if err := tr.UploadBytes(ctx, remotePath, data, perm); err != nil {
		return uf, err
	}
	return uf, nil
}

// swappedBinary records one atomically swapped binary pair and its isolated
// per-install backup paths so failed installs can roll back cleanly without
// ever colliding with router self-update .prev backups.
type swappedBinary struct {
	targetXZ         string
	targetSHA        string
	targetMD5        string
	bakXZ            string
	bakSHA           string
	bakMD5           string
	existedBefore    bool
	shaExistedBefore bool
	md5ExistedBefore bool
}

const installMarker = ConfigPath + ".installing"

func markInstalling(ctx context.Context, tr Transport, id string) error {
	if _, _, rc, e := tr.Run(ctx, "umask 077; [ ! -L "+installMarker+" ] || exit 1; printf '%s' "+shellQuote(id)+" > "+installMarker+" && sync"); e != nil || rc != 0 {
		return errors.New("无法保存安装状态，已停止切换")
	}
	return nil
}
func finishInstall(ctx context.Context, tr Transport, repair bool) error {
	cmd := "sync && "
	if repair {
		// An interrupted OTA can leave just the direct latch. Rename it in the
		// same directory without a second file allocation. The install guard
		// stays in place until the replacement latch has been synced.
		cmd += "d=" + ConfigPath + ".direct && m=" + pluginMarker + ` &&
[ ! -L "$d" ] && [ ! -L "$m" ] &&
if [ -e "$d" ]; then
  [ -f "$d" ] && { [ ! -e "$m" ] || [ -f "$m" ]; } &&
  mv -f "$d" "$m" && [ -f "$m" ] && sync
fi && `
	}
	cmd += "rm -f " + installMarker + " && sync"
	if _, _, rc, e := tr.Run(ctx, cmd); e != nil || rc != 0 {
		return errors.New("安装切换未确认，请核对原厂直连后修复")
	}
	return nil
}

func rollbackInstallTx(ctx context.Context, tr Transport, deps Deps, host string, tx *installTx) error {
	if tx.startedNewDaemon {
		_, _, _, _ = tr.Run(ctx, "/bin/sh "+AppDir+"/stop.sh 2>/dev/null || true")
		_, _, _, _ = tr.Run(ctx, stopZTEPlusProcessCmd(tx.profile))
	}
	if tx.startedNewDaemon && (verifyMainStopped(ctx, tr) != nil || markInstalling(ctx, tr, tx.txID) != nil) {
		return errors.New("安装回滚前未能确认主程序停止和维护标记")
	}
	rbErr := tx.qduu.rollbackWithErr(ctx, tr)
	if tx.registeredNewPluginRow && !tx.profile.UsesQDUUAutostart() {
		_, _ = deletePluginInfo(ctx, tr, "zteplus")
	}
	if !rollbackSwappedBinaries(ctx, tr, tx.swappedBinaries) || !rollbackUploadedFiles(ctx, tr, tx.uploadedFiles) {
		return errors.Join(rbErr, errors.New("安装文件回滚未完成"))
	}
	if tx.guarded {
		if err := finishInstall(ctx, tr, false); err != nil {
			return errors.Join(rbErr, err)
		}
	}
	if !tx.existedAppDir && tx.createdDirs {
		_, _, _, _ = tr.Run(ctx, "rm -rf "+AppDir)
	}
	if !tx.existedPkgDir && tx.createdDirs {
		_, _, _, _ = tr.Run(ctx, "rm -rf "+PkgDir)
	}
	switchesRestored := true
	if tx.switchesModified && len(tx.switchesToRestore) > 0 {
		if _, swErr := restoreUpgradeSwitches(ctx, tr, tx.switchesToRestore); swErr != nil {
			switchesRestored = false
		}
	}
	if switchesRestored && tx.preRecPath != "" {
		_ = os.Remove(tx.preRecPath)
	}
	if tx.wasRunning && tx.stoppedOldDaemon && tx.existedAppDir {
		if tx.startedNewDaemon {
			for attempt := 0; attempt < 3; attempt++ {
				if !deps.probe(ctx, host, ConsolePort, 500*time.Millisecond) {
					break
				}
				if err := deps.sleep(ctx, 500*time.Millisecond); err != nil {
					break
				}
			}
		}
		_, _, _, _ = tr.Run(ctx, startZTEPlusDetachedCmd(tx.profile))
	}
	return rbErr
}

func rollbackUploadedFiles(ctx context.Context, tr Transport, files []uploadedFileTx) bool {
	for i := len(files) - 1; i >= 0; i-- {
		uf := files[i]
		var cmd string
		if uf.existedBefore {
			// Restore prior version if backup exists; never delete a pre-existing
			// file if its backup is unexpectedly absent.
			cmd = fmt.Sprintf(
				`p=%s; b=%s; if [ -f "$b" ]; then mv -f "$b" "$p" 2>/dev/null || exit 1; fi; rm -f "$b"`,
				shellQuote(uf.path), shellQuote(uf.bakPath),
			)
		} else {
			cmd = fmt.Sprintf(
				`p=%s; b=%s; if [ -f "$b" ]; then mv -f "$b" "$p" 2>/dev/null || exit 1; else rm -f "$p"; fi; rm -f "$b"`,
				shellQuote(uf.path), shellQuote(uf.bakPath),
			)
		}
		if _, _, rc, e := tr.Run(ctx, cmd); e != nil || rc != 0 {
			return false
		}
	}
	if len(files) > 0 {
		if _, _, rc, e := tr.Run(ctx, "sync"); e != nil || rc != 0 {
			return false
		}
	}
	return true
}

func rollbackSwappedBinaries(ctx context.Context, tr Transport, swapped []swappedBinary) bool {
	for i := len(swapped) - 1; i >= 0; i-- {
		sb := swapped[i]
		xzBranch := `if [ -f "$bx" ]; then mv -f "$bx" "$p" 2>/dev/null || exit 1; else rm -f "$p"; fi; `
		if sb.existedBefore {
			xzBranch = `if [ -f "$bx" ]; then mv -f "$bx" "$p" 2>/dev/null || exit 1; fi; `
		}
		shaBranch := `if [ -f "$bs" ]; then mv -f "$bs" "$s" 2>/dev/null || exit 1; else rm -f "$s"; fi; `
		if sb.shaExistedBefore {
			shaBranch = `if [ -f "$bs" ]; then mv -f "$bs" "$s" 2>/dev/null || exit 1; fi; `
		}
		var cmd string
		if sb.targetMD5 != "" {
			md5Branch := `if [ -f "$bm" ]; then mv -f "$bm" "$m" 2>/dev/null || exit 1; else rm -f "$m"; fi; `
			if sb.md5ExistedBefore {
				md5Branch = `if [ -f "$bm" ]; then mv -f "$bm" "$m" 2>/dev/null || exit 1; fi; `
			}
			cmd = fmt.Sprintf(
				`p=%s; s=%s; m=%s; bx=%s; bs=%s; bm=%s; `+xzBranch+shaBranch+md5Branch+`rm -f "$bx" "$bs" "$bm"; sync`,
				shellQuote(sb.targetXZ), shellQuote(sb.targetSHA), shellQuote(sb.targetMD5),
				shellQuote(sb.bakXZ), shellQuote(sb.bakSHA), shellQuote(sb.bakMD5),
			)
		} else {
			cmd = fmt.Sprintf(
				`p=%s; s=%s; bx=%s; bs=%s; `+xzBranch+shaBranch+`rm -f "$bx" "$bs"; sync`,
				shellQuote(sb.targetXZ), shellQuote(sb.targetSHA),
				shellQuote(sb.bakXZ), shellQuote(sb.bakSHA),
			)
		}
		if _, _, rc, e := tr.Run(ctx, cmd); e != nil || rc != 0 {
			return false
		}
	}
	return true
}

func cleanupInstallBackups(ctx context.Context, tr Transport, swapped []swappedBinary, files []uploadedFileTx) {
	args := make([]string, 0, len(swapped)*3+len(files))
	for _, sb := range swapped {
		if sb.bakXZ != "" {
			args = append(args, shellQuote(sb.bakXZ))
		}
		if sb.bakSHA != "" {
			args = append(args, shellQuote(sb.bakSHA))
		}
		if sb.bakMD5 != "" {
			args = append(args, shellQuote(sb.bakMD5))
		}
	}
	for _, uf := range files {
		if uf.bakPath != "" {
			args = append(args, shellQuote(uf.bakPath))
		}
	}
	if len(args) == 0 {
		return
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
		`p=%s; s=%s; pn=%s; sn=%s; bx=%s; bs=%s; %s`+
			`rm -f "$bx" "$bs"; existed=0; sexisted=0; `+
			`if [ -f "$p" ]; then existed=1; ln -f "$p" "$bx" 2>/dev/null || copy_backup "$p" "$bx" || { rm -f "$pn" "$sn" "$bx"; exit 1; }; fi; `+
			`if [ -f "$s" ]; then sexisted=1; ln -f "$s" "$bs" 2>/dev/null || copy_backup "$s" "$bs" || { rm -f "$pn" "$sn" "$bx" "$bs"; exit 1; }; fi; `+
			`if mv -f "$pn" "$p" && mv -f "$sn" "$s"; then sync; echo "$existed $sexisted"; `+
			`else if [ -f "$bx" ]; then mv -f "$bx" "$p" 2>/dev/null || true; elif [ "$existed" = "0" ]; then rm -f "$p"; fi; `+
			`if [ -f "$bs" ]; then mv -f "$bs" "$s" 2>/dev/null || true; elif [ "$sexisted" = "0" ]; then rm -f "$s"; fi; `+
			`rm -f "$pn" "$sn"; exit 1; fi`,
		shellQuote(targetXZ), shellQuote(targetSHA),
		shellQuote(stagedXZ), shellQuote(stagedSHA),
		shellQuote(bakXZ), shellQuote(bakSHA), backupCopyGuard(0),
	)
	swapOut, errOut, swapCode, swapErr := tr.Run(ctx, swapCmd)
	if swapErr != nil {
		cleanupNew()
		return swappedBinary{}, fmt.Errorf("workflow: 原子替换 %s 失败: %w", targetXZ, swapErr)
	} else if swapCode != 0 {
		cleanupNew()
		if strings.Contains(errOut, "ZTEPLUS_BACKUP_SPACE") {
			return swappedBinary{}, fmt.Errorf("%w: 无法确认旧包副本和新包同时存在时仍有 %s 余量，已停止替换 %s", ErrFlashFloor, humanBytes(FlashFloorBytes), targetXZ)
		}
		return swappedBinary{}, fmt.Errorf("workflow: 原子替换 %s 失败（rc=%d）: %s", targetXZ, swapCode, truncate(strings.TrimSpace(errOut), 160))
	}
	fields := strings.Fields(strings.TrimSpace(swapOut))
	if len(fields) >= 1 {
		swapped.existedBefore = fields[0] == "1" || fields[0] == "existed"
	}
	if len(fields) >= 2 {
		swapped.shaExistedBefore = fields[1] == "1" || fields[1] == "existed"
	} else {
		swapped.shaExistedBefore = swapped.existedBefore
	}
	return swapped, nil
}

func firmwareAtLeast(current, minimum string) bool {
	return ztecfg.FirmwareSupported(current, minimum)
}

type lanIPv4Candidate struct {
	addr string
	cidr string
}

func formatIPv4CIDR(ip net.IP, mask net.IPMask) (string, string, bool) {
	ip4 := ip.To4()
	if ip4 == nil || ip4.IsLoopback() || len(mask) == 0 {
		return "", "", false
	}
	if len(mask) == 16 {
		mask = mask[12:]
	}
	if len(mask) != 4 {
		return "", "", false
	}
	ones, bits := mask.Size()
	if bits != 32 || ones <= 0 || ones > 32 {
		return "", "", false
	}
	netIP := ip4.Mask(mask)
	return ip4.String(), fmt.Sprintf("%s/%d", netIP.String(), ones), true
}

func parseBr0IPv4Candidates(ipOut, ifconfigOut string) []lanIPv4Candidate {
	var out []lanIPv4Candidate
	seen := map[string]bool{}
	add := func(addr, cidr string) {
		key := addr + "|" + cidr
		if !seen[key] {
			seen[key] = true
			out = append(out, lanIPv4Candidate{addr: addr, cidr: cidr})
		}
	}
	for _, line := range strings.Split(strings.ReplaceAll(ipOut, "\r\n", "\n"), "\n") {
		fields := strings.Fields(line)
		for i := 0; i < len(fields)-1; i++ {
			if fields[i] != "inet" {
				continue
			}
			ip, ipNet, err := net.ParseCIDR(fields[i+1])
			if err != nil {
				continue
			}
			if addr, cidr, ok := formatIPv4CIDR(ip, ipNet.Mask); ok {
				add(addr, cidr)
			}
		}
	}
	if len(out) > 0 {
		return out
	}
	for _, line := range strings.Split(strings.ReplaceAll(ifconfigOut, "\r\n", "\n"), "\n") {
		low := strings.ToLower(strings.TrimSpace(line))
		if !strings.Contains(low, "inet") || strings.Contains(low, "inet6") {
			continue
		}
		var rawIP, rawMask string
		for _, tok := range strings.Fields(line) {
			tl := strings.ToLower(tok)
			switch {
			case strings.HasPrefix(tl, "addr:"):
				rawIP = tok[5:]
			case strings.HasPrefix(tl, "mask:"):
				rawMask = tok[5:]
			}
		}
		if rawIP == "" || rawMask == "" {
			fields := strings.Fields(line)
			for i := 0; i < len(fields)-1; i++ {
				fl := strings.ToLower(fields[i])
				if fl == "inet" && rawIP == "" {
					rawIP = fields[i+1]
				} else if fl == "netmask" && rawMask == "" {
					rawMask = fields[i+1]
				}
			}
		}
		ip := net.ParseIP(rawIP)
		maskIP := net.ParseIP(rawMask)
		if ip == nil || maskIP == nil {
			continue
		}
		mask4 := maskIP.To4()
		if mask4 == nil {
			continue
		}
		if addr, cidr, ok := formatIPv4CIDR(ip, net.IPMask(mask4)); ok {
			add(addr, cidr)
		}
	}
	return out
}

// detectLANBridgeCIDR reads the real LAN bridge (br0) IPv4 address and prefix
// length from the router instead of assuming /24 or falling back silently to
// 192.168.5.0/24 on hostname installs.
func detectLANBridgeCIDR(ctx context.Context, tr Transport, host string) (bindAddr string, lanCIDR string, detected bool, err error) {
	ipOut, _, ipCode, _ := tr.Run(ctx, "ip -o -4 addr show dev br0 2>/dev/null")
	if ipCode != 0 {
		ipOut = ""
	}
	cands := parseBr0IPv4Candidates(ipOut, "")
	if len(cands) == 0 {
		ifOut, _, ifCode, _ := tr.Run(ctx, "ifconfig br0 2>/dev/null")
		if ifCode != 0 {
			ifOut = ""
		}
		cands = parseBr0IPv4Candidates("", ifOut)
		if len(cands) == 0 && (strings.TrimSpace(ipOut) != "" || strings.TrimSpace(ifOut) != "") {
			return "", "", false, fmt.Errorf("workflow: 无法解析路由器 br0 的 IPv4 地址与掩码，已中止初始配置生成")
		}
	}
	trimmedHost := strings.TrimSpace(host)
	if len(cands) == 1 {
		return cands[0].addr, cands[0].cidr, true, nil
	}
	if len(cands) > 1 {
		if hostIP := net.ParseIP(trimmedHost); hostIP != nil && hostIP.To4() != nil {
			want := hostIP.To4().String()
			for _, c := range cands {
				if c.addr == want {
					return c.addr, c.cidr, true, nil
				}
			}
		}
		return "", "", false, fmt.Errorf("workflow: 路由器 br0 存在多个 IPv4 地址且无法唯一匹配目标 %q，请显式使用目标 IPv4 地址", trimmedHost)
	}
	addr, cidr, ok := lanAddressAndCIDR(trimmedHost)
	if !ok {
		return "", "", false, fmt.Errorf("workflow: 未能从 br0 读取 LAN 网段且目标地址 %q 不是 IPv4，拒绝默认写入 192.168.5.0/24", trimmedHost)
	}
	return addr, cidr, false, nil
}

// lanAddressAndCIDR derives a fallback IPv4 address and /24 CIDR strictly when
// host parses as an IPv4 address. Non-IPv4 hostnames return ok=false instead of
// silently substituting BE5100's factory default.
func lanAddressAndCIDR(host string) (string, string, bool) {
	if ip := net.ParseIP(strings.TrimSpace(host)); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			return ip4.String(), fmt.Sprintf("%d.%d.%d.0/24", ip4[0], ip4[1], ip4[2]), true
		}
	}
	return "", "", false
}

// releaseManifest supports both the flat GitHub Releases manifest.json
// generated by .github/workflows/release.yml (top-level url/sha256 for
// zteplus.xz) and an extended multi-file manifest with a files[] array.
type releaseManifest struct {
	Version             string         `json:"version"`
	LiteVersion         string         `json:"lite_version,omitempty"`
	Build               string         `json:"build,omitempty"`
	PublishedAt         string         `json:"published_at,omitempty"`
	Notes               string         `json:"notes,omitempty"`
	URL                 string         `json:"url"`
	SHA256              string         `json:"sha256"`
	Size                int64          `json:"size,omitempty"`
	ManifestSignature   string         `json:"manifest_signature,omitempty"`
	ManifestSignatureV2 string         `json:"manifest_signature_v2,omitempty"`
	Files               []releaseEntry `json:"files"`
}

type releaseEntry struct {
	Name    string `json:"name"`
	Version string `json:"version,omitempty"`
	URL     string `json:"url"`
	SHA256  string `json:"sha256"`
	Kind    string `json:"kind"`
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
		case "zteplus-lite":
			if strings.HasSuffix(e.Name, "zteplus-lite-arm5.xz") || strings.HasSuffix(e.Name, "zteplus-lite.xz") {
				return e, true
			}
		case "zteplus-lite-arm64":
			if strings.HasSuffix(e.Name, "zteplus-lite-arm64.xz") {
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

// buildConfigJSON renders the initial /Plugin/zteplus/config/config.json.
func buildConfigJSON(opts InstallOptions, host, apiSecret, haToken, firmware, modelName string) ([]byte, error) {
	bindAddr, lanCIDR, ok := lanAddressAndCIDR(host)
	if !ok {
		return nil, fmt.Errorf("workflow: 目标地址 %q 不是 IPv4，且未提供从 br0 探测到的 LAN 网段", host)
	}
	return buildConfigJSONWithLAN(opts, bindAddr, lanCIDR, apiSecret, haToken, firmware, modelName)
}

func buildConfigJSONWithLAN(opts InstallOptions, bindAddr, lanCIDR, _, haToken, firmware, modelName string) ([]byte, error) {
	cfg := map[string]any{
		"schema_version": 1,
		"listen":         fmt.Sprintf("0.0.0.0:%d", ConsolePort),
		"runtime_dir":    "/var/run/zteplus",
		"panel_dir":      PanelDir,
		"model_name":     firstNonEmpty(modelName, "BE5100 / ZXSLC SR7100"),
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
			"bind_address": bindAddr,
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

// buildConfigJSONForProfile renders config.json for a specific DeviceProfile.
func buildConfigJSONForProfile(opts InstallOptions, host, apiSecret, haToken, firmware string, profile ztecfg.DeviceProfile) ([]byte, error) {
	return buildConfigJSON(opts, host, apiSecret, haToken, firmware, profile.Model)
}

// installRecord is the on-disk record RestoreStock reads from the router and backup dir.
type installRecord struct {
	SchemaVersion         int               `json:"schema_version"`
	Product               string            `json:"product"`
	Version               string            `json:"version"`
	CreatedAt             string            `json:"created_at"`
	Host                  string            `json:"host"`
	ProfileID             string            `json:"profile_id"`
	Firmware              string            `json:"firmware"`
	SSHHostKeyFingerprint string            `json:"ssh_host_key_fingerprint,omitempty"`
	Mode                  string            `json:"mode"`
	BackupDir             string            `json:"backup_dir"`
	PluginInfoRow         int               `json:"plugininfo_row"`
	CreatedPaths          []string          `json:"created_paths"`
	HATokenSet            bool              `json:"ha_token_set"`
	ConfigPreserved       bool              `json:"config_preserved,omitempty"`
	OriginalQDUUEnable    string            `json:"original_qduu_enable,omitempty"`
	OriginalSwitches      map[string]string `json:"original_switches,omitempty"`
	PreExistingSSH        bool              `json:"pre_existing_ssh,omitempty"`
	PreExistingSSHDir     bool              `json:"pre_existing_ssh_dir,omitempty"`
	PreExistingSSHRow     bool              `json:"pre_existing_ssh_row,omitempty"`
}

func buildInstallRecord(req Request, res *InstallResult, opts InstallOptions, version string, preExistingSSH, preExistingSSHDir, preExistingSSHRow bool) installRecord {
	profileID := req.ProfileID
	if isAutoProfileID(profileID) {
		profileID = "be5100"
	}
	return installRecord{
		SchemaVersion:         1,
		Product:               "zteplus",
		Version:               firstNonEmpty(res.Version, version),
		CreatedAt:             timestamp(),
		Host:                  req.HostOrDefault(),
		ProfileID:             profileID,
		Firmware:              res.Firmware,
		SSHHostKeyFingerprint: strings.TrimSpace(res.SSHHostKeyFingerprint),
		Mode:                  opts.Mode,
		BackupDir:             res.BackupDir,
		PluginInfoRow:         res.PluginInfoRow,
		CreatedPaths:          []string{PkgDir, AppDir},
		HATokenSet:            res.HAToken != "",
		ConfigPreserved:       res.ConfigPreserved,
		OriginalSwitches:      cloneStringMap(res.OriginalSwitches),
		PreExistingSSH:        preExistingSSH,
		PreExistingSSHDir:     preExistingSSHDir,
		PreExistingSSHRow:     preExistingSSHRow,
	}
}

func writeInstallRecordFile(dir string, rec installRecord) error {
	data, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(filepath.Join(dir, RecordName), append(data, '\n'), 0o600)
}

func parseInstallRecordBytes(raw []byte) (*installRecord, error) {
	var rec installRecord
	if err := json.Unmarshal(raw, &rec); err != nil {
		return nil, err
	}
	if rec.SchemaVersion <= 0 && strings.TrimSpace(rec.Product) == "" {
		return nil, errors.New("incomplete install record")
	}
	return &rec, nil
}

func readRemoteInstallRecord(ctx context.Context, tr Transport) (*installRecord, error) {
	raw, err := tr.DownloadBytes(ctx, RemoteRecordPath)
	if err != nil || len(bytes.TrimSpace(raw)) == 0 {
		return nil, err
	}
	return parseInstallRecordBytes(raw)
}
