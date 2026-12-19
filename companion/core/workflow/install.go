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
	// Warnings holds non-fatal post-install warnings (such as low free space).
	Warnings []string `json:"warnings,omitempty"`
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
// binaries plus embedded assets, lifecycle scripts, and staging/config headroom.
func actualFlashPeak(daemonBytes, coreBytes, panelBytes int64) int64 {
	peak := daemonBytes + coreBytes +
		int64(len(CACertBundle())) +
		int64(len(ChinaIPRules())) +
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
	freeBefore        int64
	budgetBytes       int64
	actualPeak        int64
	daemon            []byte
	core              []byte
	hasCore           bool
	manifestVersion   string
	hasExistingConfig bool
	hasExistingAds    bool
	preserveConfig    bool
}

type stagedInstallArtifacts struct {
	daemon          []byte
	core            []byte
	hasCore         bool
	manifestVersion string
}

// stageInstallArtifacts loads local .xz files or downloads manifest + remote
// artifacts into memory without requiring a router shell session.
func stageInstallArtifacts(ctx context.Context, deps Deps, opts InstallOptions, emit ProgressFunc) (*stagedInstallArtifacts, error) {
	out := &stagedInstallArtifacts{}
	var (
		manifest        *releaseManifest
		daemonEntry     *releaseEntry
		coreEntry       *releaseEntry
		preferredMirror string
		err             error
	)
	if opts.ZteplusXZPath != "" {
		out.daemon, err = os.ReadFile(opts.ZteplusXZPath)
		if err != nil {
			return nil, fmt.Errorf("workflow: 无法读取 %s: %w", opts.ZteplusXZPath, err)
		}
	} else if opts.ManifestURL != "" && deps.DownloadArtifact != nil {
		m, usedMirror, fetchErr := fetchManifestWithMirror(ctx, deps, opts.ManifestURL, opts, emit)
		if fetchErr != nil {
			return nil, fetchErr
		}
		manifest = &m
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
			"workflow: 缺少 zteplus 产物。请选择本地文件，或配置 GitHub Releases 清单地址。")
	}

	if opts.CoreXZPath != "" {
		out.core, err = os.ReadFile(opts.CoreXZPath)
		if err != nil {
			return nil, fmt.Errorf("workflow: 无法读取 %s: %w", opts.CoreXZPath, err)
		}
		out.hasCore = true
	} else {
		if manifest == nil && opts.ManifestURL != "" && deps.DownloadArtifact != nil {
			m, usedMirror, fetchErr := fetchManifestWithMirror(ctx, deps, opts.ManifestURL, opts, emit)
			if fetchErr != nil {
				if errors.Is(fetchErr, ErrManifestSignature) {
					return nil, fetchErr
				}
			} else {
				manifest = &m
				preferredMirror = usedMirror
			}
		}
		if manifest != nil {
			if entry, ok := manifest.pick("core"); ok {
				if !isValidSHA256Hex(entry.SHA256) {
					return nil, fmt.Errorf("workflow: 发布清单中代理核心 %s 缺少有效的 64 位 SHA-256 校验值", entry.Name)
				}
				entry.SHA256 = strings.ToLower(strings.TrimSpace(entry.SHA256))
				coreEntry = &entry
				out.hasCore = true
			}
		}
	}

	if out.daemon == nil && daemonEntry != nil {
		Emit(emit, StepUpload, TotalSteps, "下载发布产物", daemonEntry.Name, LevelInfo, 18)
		var used string
		out.daemon, used, err = downloadArtifactWithMirror(ctx, deps, daemonEntry.URL, daemonEntry.SHA256, opts, preferredMirror, emit)
		if err != nil {
			return nil, fmt.Errorf("workflow: 下载 %s 失败: %w", daemonEntry.Name, err)
		}
		if used != "" {
			preferredMirror = used
		}
	}
	if out.hasCore && out.core == nil && coreEntry != nil {
		Emit(emit, StepUpload, TotalSteps, "下载发布产物", coreEntry.Name, LevelInfo, 19)
		out.core, _, err = downloadArtifactWithMirror(ctx, deps, coreEntry.URL, coreEntry.SHA256, opts, preferredMirror, emit)
		if err != nil {
			return nil, fmt.Errorf("workflow: 下载 %s 失败: %w", coreEntry.Name, err)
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
	if bad != 0 {
		return nil, fmt.Errorf("workflow: 检测到 %d 个 NAND 坏块，拒绝安装", bad)
	}
	Emit(emit, StepPreflight, TotalSteps, "NAND 坏块检查通过", "0", LevelInfo, 35)

	// 3) PluginInfo ownership gate (S2): refuse drifted/empty/duplicate zteplus
	// rows before stopping any daemon, mutating switches, or uploading files.
	rows, err := readPluginInfoRows(ctx, tr)
	if err != nil {
		return nil, fmt.Errorf("workflow: 无法读取 PluginInfo，拒绝安装: %w", err)
	}
	existingRow, err := resolvePluginRow(rows, "zteplus")
	if err != nil {
		return nil, err
	}
	pf.existingPluginRow = existingRow

	// 4) Strict 3-state config.json & ads.txt detection before writing anything.
	cfgState, cfgProbeErr := probeRemoteFileState(ctx, tr, ConfigPath)
	if cfgProbeErr != nil {
		if configMode != "reset" {
			return nil, fmt.Errorf("workflow: 无法确认路由器现有配置状态，已中止安装以防误覆盖: %w", cfgProbeErr)
		}
		Emit(emit, StepPreflight, TotalSteps, "无法探测现有配置状态，按重置模式继续", safeErr(cfgProbeErr), LevelWarn, 36)
		if existingCfg, dlErr := tr.DownloadBytes(ctx, ConfigPath); dlErr == nil && len(existingCfg) > 0 {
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
		existingCfg, dlErr := tr.DownloadBytes(ctx, ConfigPath)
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
		manifest        *releaseManifest
		daemonEntry     *releaseEntry
		coreEntry       *releaseEntry
		preferredMirror string
	)
	if preStaged != nil {
		pf.daemon = preStaged.daemon
		pf.core = preStaged.core
		pf.hasCore = preStaged.hasCore
		pf.manifestVersion = preStaged.manifestVersion
	} else {
		if opts.ZteplusXZPath != "" {
			pf.daemon, err = os.ReadFile(opts.ZteplusXZPath)
			if err != nil {
				return nil, fmt.Errorf("workflow: 无法读取 %s: %w", opts.ZteplusXZPath, err)
			}
		} else if opts.ManifestURL != "" && deps.DownloadArtifact != nil {
			m, usedMirror, fetchErr := fetchManifestWithMirror(ctx, deps, opts.ManifestURL, *opts, emit)
			if fetchErr != nil {
				return nil, fetchErr
			}
			manifest = &m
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

		if opts.CoreXZPath != "" {
			pf.core, err = os.ReadFile(opts.CoreXZPath)
			if err != nil {
				return nil, fmt.Errorf("workflow: 无法读取 %s: %w", opts.CoreXZPath, err)
			}
			pf.hasCore = true
		} else {
			if manifest == nil && opts.ManifestURL != "" && deps.DownloadArtifact != nil {
				m, usedMirror, fetchErr := fetchManifestWithMirror(ctx, deps, opts.ManifestURL, *opts, emit)
				if fetchErr != nil {
					if errors.Is(fetchErr, ErrManifestSignature) {
						return nil, fetchErr
					}
				} else {
					manifest = &m
					preferredMirror = usedMirror
				}
			}
			if manifest != nil {
				if entry, ok := manifest.pick("core"); ok {
					if !isValidSHA256Hex(entry.SHA256) {
						return nil, fmt.Errorf("workflow: 发布清单中代理核心 %s 缺少有效的 64 位 SHA-256 校验值", entry.Name)
					}
					entry.SHA256 = strings.ToLower(strings.TrimSpace(entry.SHA256))
					coreEntry = &entry
					pf.hasCore = true
				}
			}
		}
	}

	budgetCore := opts.CoreName
	if !pf.hasCore {
		budgetCore = ""
		if !pf.preserveConfig {
			opts.Mode = "bypass"
		}
		Emit(emit, StepPreflight, TotalSteps, "未提供代理核心，将以独立模式安装",
			"仅启用 DNS/广告拦截/Hosts、Web 控制台与 MCP（可稍后在控制台导入核心）", LevelInfo, 38)
	}

	// 6) Estimated budget gate (including any reservedBytes for pending ssh32 install).
	effectiveFree := free - reservedBytes
	plan := PlanBudget(budgetCore, effectiveFree, opts.PanelBytes)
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
	Emit(emit, StepPreflight, TotalSteps, "闪存预算通过",
		fmt.Sprintf("剩余 %s → 安装后 %s", humanBytes(free), humanBytes(plan.FreeAfter)), LevelInfo, 40)

	// 7) Download any remote artifacts resolved from the manifest.
	if pf.daemon == nil && daemonEntry != nil {
		if !isValidSHA256Hex(daemonEntry.SHA256) {
			return nil, fmt.Errorf("workflow: %s 缺少有效的 SHA-256 校验值，拒绝下载", daemonEntry.Name)
		}
		Emit(emit, StepUpload, TotalSteps, "下载发布产物", daemonEntry.Name, LevelInfo, 45)
		var used string
		pf.daemon, used, err = downloadArtifactWithMirror(ctx, deps, daemonEntry.URL, daemonEntry.SHA256, *opts, preferredMirror, emit)
		if err != nil {
			return nil, fmt.Errorf("workflow: 下载 %s 失败: %w", daemonEntry.Name, err)
		}
		if used != "" {
			preferredMirror = used
		}
	}
	if pf.hasCore && pf.core == nil && coreEntry != nil {
		if !isValidSHA256Hex(coreEntry.SHA256) {
			return nil, fmt.Errorf("workflow: %s 缺少有效的 SHA-256 校验值，拒绝下载", coreEntry.Name)
		}
		Emit(emit, StepUpload, TotalSteps, "下载发布产物", coreEntry.Name, LevelInfo, 48)
		pf.core, _, err = downloadArtifactWithMirror(ctx, deps, coreEntry.URL, coreEntry.SHA256, *opts, preferredMirror, emit)
		if err != nil {
			return nil, fmt.Errorf("workflow: 下载 %s 失败: %w", coreEntry.Name, err)
		}
	}

	// 8) Strict actual-byte peak flash budget check BEFORE any router write.
	pf.actualPeak = actualFlashPeak(int64(len(pf.daemon)), int64(len(pf.core)), opts.PanelBytes)
	if pf.actualPeak > pf.budgetBytes {
		pf.budgetBytes = pf.actualPeak
	}
	if effectiveFree-pf.actualPeak < FlashFloorBytes {
		if reservedBytes > 0 {
			return nil, fmt.Errorf("%w: 实际安装包峰值占用 %s（含 ssh32 %s），/Plugin 剩余 %s，安装后仅剩 %s（底线 %s）",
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
func InstallZTEPlus(ctx context.Context, req Request, deps Deps, opts InstallOptions, emit ProgressFunc) (*InstallResult, error) {
	configMode := strings.ToLower(strings.TrimSpace(opts.ConfigMode))
	switch configMode {
	case "", "auto", "preserve", "reset":
	default:
		return nil, fmt.Errorf("workflow: 未知的配置模式 %q（auto | preserve | reset）", opts.ConfigMode)
	}
	if _, _, err := validateMirrorConfig(opts.MirrorMode, opts.MirrorPrefix); err != nil {
		return nil, err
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
	// Preserve original switch snapshot recorded by an earlier install or
	// standalone LockUpgradeSwitches (S5) before falling back to live switches.
	if len(originalSwitches) == 0 {
		if localRec := readLocalInstallRecordFallback(req.WorkDirOrDefault(), host); localRec != nil && len(localRec.OriginalSwitches) > 0 {
			originalSwitches = cloneStringMap(localRec.OriginalSwitches)
		}
	}
	if len(originalSwitches) == 0 {
		if localSw := readLocalUpgradeSwitchesFallback(req.WorkDirOrDefault(), host); len(localSw) > 0 {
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
	if isAutoProfileID(req.ProfileID) && pf.profile.ID != "" {
		req.ProfileID = pf.profile.ID
	}

	version := "1.1.0"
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
		rollbackInstallTx(rbCtx, tr, deps, host, &tx)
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
		if len(originalSwitches) == 0 {
			if curSw, readSwErr := readUpgradeSwitches(ctx, tr); readSwErr == nil && len(curSw) > 0 {
				originalSwitches = extractUpgradeSwitches(curSw)
			}
		}
		res.OriginalSwitches = cloneStringMap(originalSwitches)
		res.PreExistingSSH = preExistingSSH
		preRec := buildInstallRecord(req, res, opts, version, preExistingSSH, preExistingSSHDir, preExistingSSHRow)
		if err := recordPreRec(preRec); err != nil {
			Emit(emit, StepSSH, TotalSteps, "预写本地安装记录失败", safeErr(err), LevelWarn, 50)
		}

		locked, origSw, lockErr := lockUpgradeSwitches(ctx, tr)
		if len(originalSwitches) == 0 && len(origSw) > 0 {
			originalSwitches = cloneStringMap(origSw)
			res.OriginalSwitches = cloneStringMap(originalSwitches)
			preRec = buildInstallRecord(req, res, opts, version, preExistingSSH, preExistingSSHDir, preExistingSSHRow)
			_ = recordPreRec(preRec)
		}
		for _, sw := range UpgradeSwitches {
			key, want := sw[0]+"."+sw[2], sw[3]
			if cur, ok := origSw[key]; ok && cur != want {
				tx.switchesModified = true
				tx.switchesToRestore = cloneStringMap(origSw)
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
		_ = recordPreRec(preRec)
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
	tx.stoppedOldDaemon = true

	// 9) Create the layout and upload binaries via atomic staged swap (.new -> verify -> mv)
	// with isolated .install-bak-<txID> rollback backups (never touching self-update .prev).
	tx.createdDirs = true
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
	daemonSHA := AssetDigest(pf.daemon)
	daemonSwap, err := uploadStagedBinary(ctx, tr, DaemonXZ, DaemonSHA, ZteplusXZ, pf.daemon, daemonSHA, txID)
	if err != nil {
		return nil, err
	}
	tx.swappedBinaries = append(tx.swappedBinaries, daemonSwap)
	res.Uploaded = append(res.Uploaded, DaemonXZ, DaemonSHA)

	if pf.hasCore {
		coreSHA := AssetDigest(pf.core)
		coreTarget := CoreDir + "/" + opts.CoreName + ".xz"
		coreSHATarget := coreTarget + ".sha256"
		coreSwap, err := uploadStagedBinary(ctx, tr, coreTarget, coreSHATarget, opts.CoreName+".xz", pf.core, coreSHA, txID)
		if err != nil {
			return nil, err
		}
		tx.swappedBinaries = append(tx.swappedBinaries, coreSwap)
		res.Uploaded = append(res.Uploaded, coreTarget, coreSHATarget)
	}

	type upload struct {
		path string
		data []byte
		perm uint32
	}
	var uploads []upload
	if !pf.preserveConfig {
		haToken, err := randomHex(24)
		if err != nil {
			return nil, err
		}
		apiSecret, err := randomHex(16)
		if err != nil {
			return nil, err
		}
		res.HAToken = haToken
		configJSON, err := buildConfigJSON(opts, host, apiSecret, haToken, pf.firmware, pf.profile.Model)
		if err != nil {
			return nil, err
		}
		uploads = append(uploads, upload{ConfigPath, configJSON, 0o600})
	}
	uploads = append(uploads, upload{ConfigDir + "/ca-certificates.crt", CACertBundle(), 0o644})
	if !pf.preserveConfig || !pf.hasExistingAds {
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

	// 10) PluginInfo row.
	row, err := registerPluginInfo(ctx, tr, "zteplus")
	if err != nil {
		return nil, err
	}
	res.PluginInfoRow = row
	if !tx.existedPluginRow {
		tx.registeredNewPluginRow = true
	}
	Emit(emit, StepPlugin, TotalSteps, "已注册 zteplus PluginInfo", fmt.Sprintf("行 %d", row), LevelInfo, 75)

	// Persist install-record.json on the router transactionally before starting
	// the daemon so RestoreStock can recover original switches and SSH ownership,
	// while failed first installs still clean it up on rollback.
	rec := buildInstallRecord(req, res, opts, version, preExistingSSH, preExistingSSHDir, preExistingSSHRow)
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
	tx.startedNewDaemon = true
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
	cleanupInstallBackups(ctx, tr, tx.swappedBinaries, tx.uploadedFiles)
	installCommitted = true

	res.Installed = true
	res.Version = version

	// 12) Report the post-install free space after rollback backups are cleared.
	if after, err := dfBytes(ctx, tr, PluginRoot); err == nil {
		res.FreeAfter = after
		if after < FlashFloorBytes {
			warn := fmt.Sprintf("安装后 /Plugin 实测剩余空间 %s 低于 %s 安全底线，建议检查是否有冗余文件占用闪存",
				humanBytes(after), humanBytes(FlashFloorBytes))
			res.Warnings = append(res.Warnings, warn)
			Emit(emit, StepVerify, TotalSteps, "安装后闪存低于底线", warn, LevelWarn, 95)
		}
	}

	// 13) Write the install record next to the backup.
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

// installTx holds lightweight rollback state for a single InstallZTEPlus call.
type installTx struct {
	txID                   string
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
	out, _, code, err := tr.Run(ctx, "test -d "+dir+" && echo yes || echo no")
	if err != nil {
		return false, err
	}
	if code != 0 {
		return false, fmt.Errorf("检查目录 %s 状态失败（rc=%d）", dir, code)
	}
	switch strings.TrimSpace(out) {
	case "yes":
		return true, nil
	case "no":
		return false, nil
	default:
		return false, fmt.Errorf("检查目录 %s 状态返回异常输出: %q", dir, truncate(strings.TrimSpace(out), 80))
	}
}

// uploadTransactionalFile backs up any existing file to path.install-bak-<txID>
// before uploading new bytes so failed installs can either restore the prior
// version or remove newly created files.
func uploadTransactionalFile(ctx context.Context, tr Transport, remotePath string, data []byte, perm uint32, txID string) (uploadedFileTx, error) {
	bakPath := remotePath + ".install-bak-" + txID
	prepCmd := fmt.Sprintf(
		`p=%s; b=%s; rm -f "$b"; `+
			`if [ -f "$p" ]; then ln -f "$p" "$b" 2>/dev/null || cp "$p" "$b" || exit 1; echo existed; else echo new; fi`,
		shellQuote(remotePath), shellQuote(bakPath),
	)
	out, errOut, code, err := tr.Run(ctx, prepCmd)
	if err != nil {
		return uploadedFileTx{}, err
	}
	if code != 0 {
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
	bakXZ            string
	bakSHA           string
	existedBefore    bool
	shaExistedBefore bool
}

func rollbackInstallTx(ctx context.Context, tr Transport, deps Deps, host string, tx *installTx) {
	if tx.startedNewDaemon {
		_, _, _, _ = tr.Run(ctx, "/bin/sh "+AppDir+"/stop.sh 2>/dev/null || true")
		_, _, _, _ = tr.Run(ctx, BusyBox+" pkill -f '/Plugin/apps/zteplus/[i]nit\\.sh' 2>/dev/null || true; "+
			BusyBox+" pkill -f '/var/run/zteplus/bin/[z]teplus' 2>/dev/null || true")
	}
	if tx.registeredNewPluginRow {
		_, _ = deletePluginInfo(ctx, tr, "zteplus")
	}
	rollbackUploadedFiles(ctx, tr, tx.uploadedFiles)
	rollbackSwappedBinaries(ctx, tr, tx.swappedBinaries)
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
		_, _, _, _ = tr.Run(ctx, fmt.Sprintf("%s nohup /bin/sh %s/start.sh </dev/null >/dev/null 2>&1 &", BusyBox, AppDir))
	}
}

func rollbackUploadedFiles(ctx context.Context, tr Transport, files []uploadedFileTx) {
	for i := len(files) - 1; i >= 0; i-- {
		uf := files[i]
		var cmd string
		if uf.existedBefore {
			// Restore prior version if backup exists; never delete a pre-existing
			// file if its backup is unexpectedly absent.
			cmd = fmt.Sprintf(
				`p=%s; b=%s; if [ -f "$b" ]; then mv -f "$b" "$p" 2>/dev/null || true; fi; rm -f "$b"`,
				shellQuote(uf.path), shellQuote(uf.bakPath),
			)
		} else {
			cmd = fmt.Sprintf(
				`p=%s; b=%s; if [ -f "$b" ]; then mv -f "$b" "$p" 2>/dev/null || true; else rm -f "$p"; fi; rm -f "$b"`,
				shellQuote(uf.path), shellQuote(uf.bakPath),
			)
		}
		_, _, _, _ = tr.Run(ctx, cmd)
	}
	if len(files) > 0 {
		_, _, _, _ = tr.Run(ctx, "sync")
	}
}

func rollbackSwappedBinaries(ctx context.Context, tr Transport, swapped []swappedBinary) {
	for i := len(swapped) - 1; i >= 0; i-- {
		sb := swapped[i]
		xzBranch := `if [ -f "$bx" ]; then mv -f "$bx" "$p" 2>/dev/null || true; else rm -f "$p"; fi; `
		if sb.existedBefore {
			xzBranch = `if [ -f "$bx" ]; then mv -f "$bx" "$p" 2>/dev/null || true; fi; `
		}
		shaBranch := `if [ -f "$bs" ]; then mv -f "$bs" "$s" 2>/dev/null || true; else rm -f "$s"; fi; `
		if sb.shaExistedBefore {
			shaBranch = `if [ -f "$bs" ]; then mv -f "$bs" "$s" 2>/dev/null || true; fi; `
		}
		cmd := fmt.Sprintf(
			`p=%s; s=%s; bx=%s; bs=%s; `+xzBranch+shaBranch+`rm -f "$bx" "$bs"; sync`,
			shellQuote(sb.targetXZ), shellQuote(sb.targetSHA),
			shellQuote(sb.bakXZ), shellQuote(sb.bakSHA),
		)
		_, _, _, _ = tr.Run(ctx, cmd)
	}
}

func cleanupInstallBackups(ctx context.Context, tr Transport, swapped []swappedBinary, files []uploadedFileTx) {
	args := make([]string, 0, len(swapped)*2+len(files))
	for _, sb := range swapped {
		args = append(args, shellQuote(sb.bakXZ), shellQuote(sb.bakSHA))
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
		`p=%s; s=%s; pn=%s; sn=%s; bx=%s; bs=%s; `+
			`rm -f "$bx" "$bs"; existed=0; sexisted=0; `+
			`if [ -f "$p" ]; then existed=1; ln -f "$p" "$bx" 2>/dev/null || cp "$p" "$bx" || { rm -f "$pn" "$sn" "$bx"; exit 1; }; fi; `+
			`if [ -f "$s" ]; then sexisted=1; ln -f "$s" "$bs" 2>/dev/null || cp "$s" "$bs" || { rm -f "$pn" "$sn" "$bx" "$bs"; exit 1; }; fi; `+
			`if mv -f "$pn" "$p" && mv -f "$sn" "$s"; then sync; echo "$existed $sexisted"; `+
			`else if [ -f "$bx" ]; then mv -f "$bx" "$p" 2>/dev/null || true; elif [ "$existed" = "0" ]; then rm -f "$p"; fi; `+
			`if [ -f "$bs" ]; then mv -f "$bs" "$s" 2>/dev/null || true; elif [ "$sexisted" = "0" ]; then rm -f "$s"; fi; `+
			`rm -f "$pn" "$sn"; exit 1; fi`,
		shellQuote(targetXZ), shellQuote(targetSHA),
		shellQuote(stagedXZ), shellQuote(stagedSHA),
		shellQuote(bakXZ), shellQuote(bakSHA),
	)
	swapOut, errOut, swapCode, swapErr := tr.Run(ctx, swapCmd)
	if swapErr != nil {
		cleanupNew()
		return swappedBinary{}, fmt.Errorf("workflow: 原子替换 %s 失败: %w", targetXZ, swapErr)
	} else if swapCode != 0 {
		cleanupNew()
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
	m, _, err := fetchManifestWithMirror(ctx, deps, url, opts, nil)
	return m, err
}

// buildConfigJSON renders the initial /Plugin/zteplus/config/config.json.
func buildConfigJSON(opts InstallOptions, host, apiSecret, haToken, firmware, modelName string) ([]byte, error) {
	bindAddr, lanCIDR := lanAddressAndCIDR(host)
	corePath := CoreDir + "/" + opts.CoreName + ".xz"
	cfg := map[string]any{
		"schema_version": 1,
		"listen":         fmt.Sprintf("0.0.0.0:%d", ConsolePort),
		"runtime_dir":    "/var/run/zteplus",
		"panel_dir":      PanelDir,
		"model_name":     firstNonEmpty(modelName, "BE5100 / ZXSLC SR7100"),
		"core": map[string]any{
			"driver":                      opts.CoreName,
			"xz_path":                     corePath,
			"china_ip_rules_path":         RulesDir + "/china-ip.mrs",
			"api_secret":                  apiSecret,
			"subscription_interval_hours": 12,
			"subscription_max_bytes":      2 * MiB,
			"log_level":                   "warning",
			"memory_limit_mb":             0,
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
	profileID := req.ProfileID
	if isAutoProfileID(profileID) {
		profileID = "be5100"
	}
	return installRecord{
		SchemaVersion:     1,
		Product:           "zteplus",
		Version:           firstNonEmpty(res.Version, version),
		CreatedAt:         timestamp(),
		Host:              req.HostOrDefault(),
		ProfileID:         profileID,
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

func readRemoteInstallRecord(ctx context.Context, tr Transport) (*installRecord, error) {
	raw, err := tr.DownloadBytes(ctx, RemoteRecordPath)
	if err != nil || len(bytes.TrimSpace(raw)) == 0 {
		return nil, err
	}
	var rec installRecord
	if err := json.Unmarshal(raw, &rec); err != nil {
		return nil, err
	}
	if rec.SchemaVersion <= 0 && strings.TrimSpace(rec.Product) == "" {
		return nil, errors.New("incomplete install record")
	}
	return &rec, nil
}
