package workflow

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"zteplus-companion/core/sshclient"
	"zteplus-companion/core/telnet"
	"zteplus-companion/core/ztecfg"
)

// renameFile is a package-internal hook for testing rename failure paths.
var renameFile = os.Rename

// SetupSSHOptions tunes the one-click SSH bootstrap.
type SetupSSHOptions struct {
	// LockUpgrade closes the four silent-upgrade switches (default true).
	LockUpgrade bool
	// KeepTelnet keeps plaintext Telnet open after SSH is verified (default
	// false — red line 5 says close it only after SSH works).
	KeepTelnet bool
	// DropbearPath is a local dropbear tree: either the dropbear binary itself
	// (with its libs alongside) or a directory. Empty means auto-detect
	// deploy/ssh32, download via DropbearURL, or fall back to the built-in
	// Dropbear 2026.94 runtime.
	DropbearPath string
	// DropbearURL overrides the HTTPS dropbear source.
	DropbearURL string
	// DropbearSHA256 pins the downloaded dropbear bundle.
	DropbearSHA256 string
	// ForceKey regenerates the key even when one already exists.
	ForceKey bool `json:"force_key,omitempty"`
	// ReplaceAllKeys replaces /Plugin/ssh32/dbd/authorized_keys instead of
	// merging and deduplicating existing valid public keys on the router.
	ReplaceAllKeys bool `json:"replace_all_keys,omitempty"`
	// ForceReinstall skips the multi-device authorized_keys fast-path and forces
	// full Dropbear runtime redeployment.
	ForceReinstall bool `json:"force_reinstall,omitempty"`
	// ChainStockUU opts in to Beta lossless backup & chain-load coexistence
	// with a pre-existing stock NetEase UU Accelerator on QDUU models (SR7011).
	ChainStockUU bool `json:"chain_stock_uu,omitempty"`
}

// SSHResult reports what SetupSSH did.
type SSHResult struct {
	// KeyPath is the private key written or reused for this user.
	KeyPath string `json:"key_path"`
	// KeyReused is true when an existing local private key was reused instead of generating a new one.
	KeyReused bool `json:"key_reused"`
	// PublicKey is the authorized_keys line.
	PublicKey string `json:"public_key"`
	// Fingerprint is the SHA-256 user key fingerprint.
	Fingerprint string `json:"fingerprint"`
	// HostKeyFingerprint is the SHA-256 Dropbear server host key fingerprint
	// observed from the verified SSH session or dropbearkey (distinct from the
	// user key Fingerprint).
	HostKeyFingerprint string `json:"host_key_fingerprint,omitempty"`
	// User is the username that authenticated.
	User string `json:"user"`
	// Verified is true after a successful key login.
	Verified bool `json:"verified"`
	// TelnetClosed is true when plaintext Telnet was disabled afterwards.
	TelnetClosed bool `json:"telnet_closed"`
	// TelnetKept is true when the operator asked to keep it.
	TelnetKept bool `json:"telnet_kept"`
	// UpgradeSwitches lists the switches that were closed.
	UpgradeSwitches []string `json:"upgrade_switches,omitempty"`
	// OriginalSwitches records the silent-upgrade switch values read before
	// closing them so RestoreStock(RestoreFull) can restore them accurately.
	OriginalSwitches map[string]string `json:"original_switches,omitempty"`
	// PreExistingDir / PreExistingRow record what was already on the device.
	PreExistingDir bool `json:"pre_existing_dir"`
	PreExistingRow bool `json:"pre_existing_row"`
	// PluginInfoRow is the row registered for ssh32 (-1 when reused).
	PluginInfoRow int `json:"plugininfo_row"`
	// BackupDir is the cold backup taken before any write.
	BackupDir string `json:"backup_dir"`
	// DropbearSource records where the binary came from.
	DropbearSource string `json:"dropbear_source"`
	// FastPathUsed is true when an existing healthy Dropbear installation on
	// the router was reused and only authorized_keys was updated.
	FastPathUsed bool `json:"fast_path_used,omitempty"`
}

// SetupSSH is the foolproof one-click SSH persistence flow.
//
// Ordering is the whole point (red lines 1, 3 and 5):
//
//  1. cold stock backup;
//  2. if neither Telnet nor SSH works, unlock LAN Telnet through the web path;
//  3. generate a fresh per-user Ed25519 key at <workDir>/keys/zteplus_ed25519;
//  4. deploy /Plugin/ssh32 + /Plugin/apps/ssh32 + the PluginInfo row;
//  5. start dropbear and prove a real key login;
//  6. only then lock the silent-upgrade switches and close plaintext Telnet.
type sshPreflightFunc func(ctx context.Context, tr Transport, sshPeak int64) error

// dynamicFlashPeak computes the on-flash peak bytes needed to deploy /Plugin/ssh32
// and /Plugin/apps/ssh32, including wrappers, authorized_keys, host key,
// metadata, JFFS2 alignment headroom, and the transient .b64 staging peak when
// uploading the largest file over Telnet (base64 expands bytes by ~4/3).
func (s sshStartup) dynamicFlashPeak(files []dropbearFile, authBytes int64) int64 {
	var peak, maxFile int64
	for _, f := range files {
		sz := int64(len(f.Data))
		peak += sz
		if sz > maxFile {
			maxFile = sz
		}
	}
	peak += s.flashBytes()
	if authBytes < 1024 {
		authBytes = 1024
	}
	peak += authBytes
	// Transient Telnet base64 staging file (<remote>.b64) for the largest file.
	if maxFile > 0 {
		peak += (maxFile*4 + 2) / 3
	}
	peak += 64 * 1024 // host_ed25519, companion-meta.json, symlinks, JFFS2 headroom
	return peak
}

func SetupSSH(ctx context.Context, req Request, deps Deps, opts SetupSSHOptions, emit ProgressFunc) (*SSHResult, error) {
	return setupSSH(ctx, req, deps, opts, nil, nil, emit)
}

// SSH runtime selection and the stock startup mechanism are independent.
type sshStartup struct {
	qduu           bool
	chainStockUU   bool
	qduuChanges    qduuChanges
	originalEnable string
	rows           []PluginInfoRow
	ready          bool
}

func inspectSSHStartup(ctx context.Context, tr Transport, profile ztecfg.DeviceProfile, res *SSHResult, emit ProgressFunc) (sshStartup, error) {
	return inspectSSHStartupWithOptions(ctx, tr, profile, false, res, emit)
}

func inspectSSHStartupWithOptions(ctx context.Context, tr Transport, profile ztecfg.DeviceProfile, chainStockUU bool, res *SSHResult, emit ProgressFunc) (sshStartup, error) {
	s := sshStartup{qduu: profile.UsesQDUUAutostart(), chainStockUU: chainStockUU}
	if s.qduu {
		state, conf, err := inspectQDUUHookWithOptions(ctx, tr, chainStockUU)
		if err != nil {
			return s, err
		}
		s.ready = state == "zteplus" && conf
		s.originalEnable, err = readQDUUEnable(ctx, tr)
		if err != nil {
			return s, err
		}
		if isBridge, detail := probeQDUUBridgeMode(ctx, tr); isBridge {
			Emit(emit, StepPreflight, TotalSteps, "警告：检测到 AP/桥接/Slave 模式",
				fmt.Sprintf("%s — 原厂 uuplugind 在桥接模式下会跳过开机自启，冷重启后 SSH 不会自动拉起", detail), LevelWarn, 28)
		}
		return s, nil
	}
	rows, err := readPluginInfoRows(ctx, tr)
	if err != nil {
		if strings.Contains(err.Error(), "table(PluginInfo) not find") {
			minimum := firstNonEmpty(profile.FirmwareMin, FirmwareMin)
			return s, fmt.Errorf("workflow: 当前固件未内置原厂 PluginInfo 插件自启表，无法固化 SSH（%s 需先升级至 %s 及以上原厂固件）: %w",
				firstNonEmpty(profile.DisplayName, profile.ID), minimum, err)
		}
		return s, fmt.Errorf("workflow: 无法读取 PluginInfo，拒绝继续: %w", err)
	}
	row, err := resolvePluginRow(rows, "ssh32")
	if err != nil {
		return s, err
	}
	s.rows = rows
	s.ready = row != nil
	res.PreExistingRow = s.ready
	if row != nil {
		res.PluginInfoRow = row.Row
	}
	return s, nil
}

func (s *sshStartup) flashBytes() int64 {
	if s.qduu {
		if s.chainStockUU {
			return int64(len(qduuChainHookScript) + len(QDUUConfContent))
		}
		return int64(len(qduuHookScript) + len(QDUUConfContent))
	}
	return int64(len(controlFile("ssh32", "1.0.0", "Local")) + len(startWrapper("ssh32")) + len(stopWrapper("ssh32")))
}

func (s *sshStartup) deploy(ctx context.Context, tr Transport, host string) error {
	if s.qduu {
		return s.qduuChanges.deployWithOptions(ctx, tr, host, s.chainStockUU)
	}
	if _, _, code, err := tr.Run(ctx, "mkdir -p "+SSH32AppDir); err != nil {
		return fmt.Errorf("无法创建 %s: %w", SSH32AppDir, err)
	} else if code != 0 {
		return fmt.Errorf("无法创建 %s (rc=%d)", SSH32AppDir, code)
	}
	return uploadSSH32Wrappers(ctx, tr)
}

func (s *sshStartup) recoverStartup(current Transport, telnetOpen bool, req Request, deps Deps, backup *BackupResult) error {
	if !s.qduu || s.qduuChanges == (qduuChanges{}) {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	tr, closeTr, err := acquireRecoveryTransport(ctx, current, telnetOpen, req, deps, backup)
	if err != nil {
		return fmt.Errorf("无法连接设备恢复原厂 UU: %w", err)
	}
	if closeTr != nil {
		defer closeTr()
	}
	err = s.rollbackWithErr(ctx, tr)
	if current != nil && telnetOpen && isRetryableTelnetError(err) {
		_ = current.Close()
		fresh, closeFresh, dialErr := acquireRecoveryTransport(ctx, nil, true, req, deps, backup)
		if dialErr != nil {
			return errors.Join(err, dialErr)
		}
		defer closeFresh()
		return s.rollbackWithErr(ctx, fresh)
	}
	return err
}

func (s *sshStartup) rollbackWithErr(ctx context.Context, tr Transport) error {
	if s.qduu {
		if tr == nil {
			return errors.New("workflow: 回滚 QDUU 自启变更时连接不可用")
		}
		return s.qduuChanges.rollbackWithErr(ctx, tr)
	}
	return nil
}

func (s *sshStartup) activate(ctx context.Context, tr Transport, res *SSHResult, emit ProgressFunc) error {
	if s.qduu {
		if s.originalEnable != "" && s.originalEnable != "1" {
			s.qduuChanges.restoreEnable = s.originalEnable
		}
		if err := setQDUUEnable(ctx, tr, "1"); err != nil {
			return err
		}
		Emit(emit, StepPlugin, TotalSteps, "已启用 QDCfg.QdUUplugindEnable 自启", QDUUPluginPath, LevelInfo, 78)
	} else if !res.PreExistingRow {
		row, err := registerPluginInfo(ctx, tr, "ssh32")
		if err != nil {
			return err
		}
		res.PluginInfoRow = row
		Emit(emit, StepPlugin, TotalSteps, "已注册 ssh32 PluginInfo", fmt.Sprintf("行 %d", row), LevelInfo, 78)
	} else {
		Emit(emit, StepPlugin, TotalSteps, "复用已有 ssh32 PluginInfo", fmt.Sprintf("行 %d", res.PluginInfoRow), LevelInfo, 78)
	}
	return nil
}

func (s sshStartup) checkStockRows(ctx context.Context, tr Transport) error {
	if s.qduu {
		return nil
	}
	rows, err := readPluginInfoRows(ctx, tr)
	if err != nil {
		return err
	}
	return assertStockRowsUntouched(s.rows, rows)
}

func setupSSH(ctx context.Context, req Request, deps Deps, opts SetupSSHOptions, preBackup *BackupResult, preflight sshPreflightFunc, emit ProgressFunc) (_ *SSHResult, retErr error) {
	profile, err := resolveProfile(req.ProfileID)
	if err != nil {
		return nil, err
	}
	if !isAutoProfileID(req.ProfileID) && profile.SupportsLitePlatform() {
		return setupSSHLite(ctx, req, deps, opts, profile, preBackup, preflight, emit)
	}
	if !isAutoProfileID(req.ProfileID) && !profile.SupportsPluginPlatform() {
		return nil, pluginPlatformUnsupportedErr(profile, "固化持久 SSH")
	}
	res := &SSHResult{PluginInfoRow: -1}

	// 1) Cold backup first: nothing below is allowed to run without it.
	backup := preBackup
	if backup == nil || !backup.Verified || backup.ConfigPath == "" || VerifyManifest(backup.Dir) != nil {
		var err error
		backup, err = BackupStock(ctx, req, deps, emit)
		if err != nil {
			return nil, fmt.Errorf("%w: 冷备失败，已中止（未写入任何内容）: %w", ErrBackupRequired, err)
		}
	}
	res.BackupDir = backup.Dir
	if backup != nil && backup.ProfileID != "" {
		if detected, ok := ztecfg.ProfileByID(backup.ProfileID); ok {
			if detected.SupportsLitePlatform() {
				return setupSSHLite(ctx, req, deps, opts, detected, backup, preflight, emit)
			}
			if !detected.SupportsPluginPlatform() {
				return nil, pluginPlatformUnsupportedErr(detected, "固化持久 SSH")
			}
			if isAutoProfileID(req.ProfileID) || detected.UsesQDUUAutostart() || detected.StaticDropbearARM64 {
				profile = detected
			}
		}
	}
	if backup != nil && backup.Firmware != "" {
		minimum := firstNonEmpty(profile.FirmwareMin, FirmwareMin)
		if !ztecfg.FirmwareSupported(backup.Firmware, minimum) {
			return nil, fmt.Errorf("workflow: 当前固件 %s 低于 %s 支持的最低版本 %s，请先在原厂后台升级原厂固件后再固化 SSH",
				backup.Firmware, firstNonEmpty(profile.DisplayName, profile.ID), minimum)
		}
	}

	// 2) Establish a write transport (reusing the verified backup if Telnet bootstrap is needed).
	write, telnetBootstrapped, telnetNewlyOpened, activeTelnetPW, err := openWriteTransportDetailed(ctx, req, deps, backup, emit)
	if err != nil {
		return nil, err
	}
	if activeTelnetPW != "" && req.TelnetPassword == "" {
		req.TelnetPassword = activeTelnetPW
	}
	defer func() {
		if write != nil {
			_ = write.Close()
		}
	}()

	if isAutoProfileID(req.ProfileID) && (backup == nil || backup.ProfileID == "") {
		if btOut, _, btCode, btErr := write.Run(ctx, "cat /proc/capability/boardtype 2>/dev/null"); btErr == nil && btCode == 0 {
			if matched, ok := probeTransportProfile(ctx, write, strings.TrimSpace(btOut)); ok {
				profile = matched
				if matched.SupportsLitePlatform() {
					return setupSSHLite(ctx, req, deps, opts, matched, backup, preflight, emit)
				}
				if !matched.SupportsPluginPlatform() {
					return nil, pluginPlatformUnsupportedErr(matched, "固化持久 SSH")
				}
			}
		}
	}
	if profile.StaticDropbearARM64 {
		sshRes, sshErr := setupStaticARM64SSH(ctx, req, deps, opts, profile, backup, write, telnetBootstrapped, preflight, emit)
		if sshErr != nil && errors.Is(sshErr, ErrStockUUConflict) && telnetNewlyOpened {
			return nil, closeNewlyOpenedTelnetOnStockUUConflict(ctx, write, deps, req.HostOrDefault(), profile, sshErr, emit)
		}
		return sshRes, sshErr
	}

	// 3) Read-only router inspection & dropbear staging BEFORE creating keys or
	// writing anything to /Plugin.
	startup, err := inspectSSHStartupWithOptions(ctx, write, profile, opts.ChainStockUU, res, emit)
	if err != nil {
		if errors.Is(err, ErrStockUUConflict) && telnetNewlyOpened {
			return nil, closeNewlyOpenedTelnetOnStockUUConflict(ctx, write, deps, req.HostOrDefault(), profile, err, emit)
		}
		return nil, err
	}
	rbTransport := write
	var closeRecovery func()
	var verifyToClose Transport
	sshCommitted := false
	defer func() {
		if !sshCommitted {
			if rbErr := startup.recoverStartup(rbTransport, telnetBootstrapped, req, deps, backup); rbErr != nil {
				retErr = errors.Join(retErr, rbErr)
			}
		}
		if closeRecovery != nil {
			closeRecovery()
		}
		if verifyToClose != nil {
			_ = verifyToClose.Close()
		}
	}()
	preDir, dirErr := remoteDirExists(ctx, write, SSH32Dir)
	if dirErr != nil && telnetBootstrapped && ctx.Err() == nil && isRetryableTelnetError(dirErr) {
		if fresh, ok := reconnectOpenTelnet(ctx, write, req, deps, backup); ok {
			write = fresh
			rbTransport = fresh
			preDir, dirErr = remoteDirExists(ctx, write, SSH32Dir)
		} else {
			write = nil
			rbTransport = nil
		}
	}
	if dirErr != nil {
		return nil, fmt.Errorf("workflow: 无法确认 %s 是否已存在，已中止以保护原有密钥: %w", SSH32Dir, dirErr)
	}
	res.PreExistingDir = preDir
	existingMeta, _ := readSSHCompanionMeta(ctx, write)

	fastPathReady := false
	if res.PreExistingDir && startup.ready &&
		opts.DropbearPath == "" && opts.DropbearURL == "" &&
		!opts.ReplaceAllKeys && !opts.ForceReinstall {
		probeCmd := fastPathProbeCmd
		if startup.qduu {
			probeCmd = fmt.Sprintf("test -x %s/dropbear && test -x %s/start.sh && grep 'sync_dev_nodes' %s/start.sh >/dev/null 2>&1 && grep 'ssh32-watch' %s/start.sh >/dev/null 2>&1 && echo ready || echo missing",
				SSH32Dir, SSH32Dir, SSH32Dir, SSH32Dir)
		}
		if probeOut, _, probeCode, probeErr := write.Run(ctx, probeCmd); probeErr == nil && probeCode == 0 && strings.TrimSpace(probeOut) == "ready" {
			fastPathReady = true
		}
	}

	var (
		dropbear []dropbearFile
		source   string
		sshPeak  int64
		free     int64
		dfErr    error
	)
	if fastPathReady {
		const fastAuthPeak = int64(4096)
		if preflight != nil {
			if err := preflight(ctx, write, fastAuthPeak); err != nil {
				return nil, err
			}
		}
		free, dfErr = dfBytes(ctx, write, PluginRoot)
		if dfErr != nil {
			return nil, fmt.Errorf("workflow: 无法读取 /Plugin 剩余空间: %w", dfErr)
		}
		if free-fastAuthPeak < FlashFloorBytes {
			return nil, fmt.Errorf("%w: 追加 SSH 公钥预计占用 %s，/Plugin 剩余 %s，写入后仅剩 %s（底线 %s）",
				ErrFlashFloor, humanBytes(fastAuthPeak), humanBytes(free), humanBytes(free-fastAuthPeak), humanBytes(FlashFloorBytes))
		}
	} else {
		dropbear, source, err = resolveDropbear(ctx, deps, opts, emit)
		if err != nil {
			return nil, err
		}
		res.DropbearSource = source

		sshPeak = startup.dynamicFlashPeak(dropbear, 1024)
		if preflight != nil {
			if err := preflight(ctx, write, sshPeak); err != nil {
				return nil, err
			}
		}

		// Red line 4: independently enforce /Plugin >= 2.5 MiB floor before any ssh32 write.
		free, dfErr = dfBytes(ctx, write, PluginRoot)
		if dfErr != nil {
			return nil, fmt.Errorf("workflow: 无法读取 /Plugin 剩余空间: %w", dfErr)
		}
		if free-sshPeak < FlashFloorBytes {
			return nil, fmt.Errorf("%w: 部署 ssh32 预计占用 %s，/Plugin 剩余 %s，写入后仅剩 %s（底线 %s）",
				ErrFlashFloor, humanBytes(sshPeak), humanBytes(free), humanBytes(free-sshPeak), humanBytes(FlashFloorBytes))
		}
	}

	// 4) Reuse an existing per-user key or generate a fresh one.
	// When rotating an existing key (ForceKey), generate the new keypair in a
	// temporary sibling first and keep the old key untouched until the router
	// has accepted and verified the new key.
	keyPath := req.SSHKeyPath
	if keyPath == "" {
		keyPath = filepath.Join(req.WorkDirOrDefault(), "keys", "zteplus_ed25519")
	}
	var (
		kp             *sshclient.KeyPair
		reused         bool
		pendingKeyPath string
		keyCommitted   bool
	)
	if opts.ForceKey {
		if _, statErr := os.Stat(keyPath); statErr == nil {
			kp, err = sshclient.GenerateEd25519Keypair("zteplus-companion")
			if err != nil {
				return nil, err
			}
			pendingKeyPath, err = uniqueSiblingPath(keyPath, ".pending-"+timestamp())
			if err != nil {
				return nil, err
			}
			if err := sshclient.WriteKeyFile(pendingKeyPath, kp.PrivateKeyPEM); err != nil {
				return nil, err
			}
			defer func() {
				if !keyCommitted && pendingKeyPath != "" {
					_ = os.Remove(pendingKeyPath)
				}
			}()
		}
	}
	if kp == nil {
		kp, reused, err = loadOrCreateKey(keyPath, opts.ForceKey)
		if err != nil {
			return nil, err
		}
		keyCommitted = true
	}
	res.KeyPath = keyPath
	res.KeyReused = reused
	res.PublicKey = kp.PublicKeyLine
	res.Fingerprint = kp.Fingerprint
	if reused {
		Emit(emit, StepSSH, TotalSteps, "沿用本机已有 SSH 密钥", kp.Fingerprint, LevelInfo, 35)
	} else {
		Emit(emit, StepSSH, TotalSteps, "已生成本机专属 SSH 密钥", kp.Fingerprint, LevelInfo, 35)
	}

	authorizedLine, err := sshclient.AuthorizedKeysLine(kp.PublicKeyLine)
	if err != nil {
		return nil, err
	}

	probeReq := req
	if pendingKeyPath != "" {
		probeReq.SSHKeyPath = pendingKeyPath
	} else {
		probeReq.SSHKeyPath = keyPath
	}
	if !res.PreExistingDir {
		// Brand-new Dropbear host key is generated on first start; capture it via TOFU.
		probeReq.SSHHostKey = ""
	}
	probeReq.WebPassword = ""
	probeReq.TelnetPassword = ""

	var (
		verify   Transport
		probeErr error
	)

	if fastPathReady {
		verify, probeErr = trySSHFastPath(ctx, write, deps, probeReq, authorizedLine)
		if probeErr == nil && verify != nil {
			res.FastPathUsed = true
			res.DropbearSource = "existing:router"
			Emit(emit, StepUpload, TotalSteps, "已快速追加本机 SSH 公钥（跳过重复上传 Dropbear）", SSH32Dir+"/dbd/authorized_keys", LevelInfo, 60)
		} else {
			var readAbort *authKeysReadError
			if errors.As(probeErr, &readAbort) || errors.Is(probeErr, sshclient.ErrHostKeyChanged) || ctx.Err() != nil {
				return nil, probeErr
			}
			if telnetBootstrapped && isRetryableTelnetError(probeErr) {
				Emit(emit, StepSSH, TotalSteps, "快速追加 SSH 公钥时 Telnet 连接异常，正在重连", safeErr(probeErr), LevelWarn, 41)
				if fresh, ok := reconnectOpenTelnet(ctx, write, req, deps, backup); ok {
					write = fresh
					rbTransport = fresh
				} else {
					write = nil
					rbTransport = nil
					return nil, fmt.Errorf("workflow: 快速追加 SSH 公钥超时且 Telnet 重连失败: %w", probeErr)
				}
			}
			Emit(emit, StepSSH, TotalSteps, "快速追加 SSH 公钥验证未通过，将回退到完整重新部署 Dropbear", safeErr(probeErr), LevelWarn, 42)
			fastPathReady = false
			verify = nil
			probeErr = nil

			dropbear, source, err = resolveDropbear(ctx, deps, opts, emit)
			if err != nil {
				return nil, err
			}
			res.DropbearSource = source
			sshPeak = startup.dynamicFlashPeak(dropbear, int64(len(authorizedLine)+1))
			if preflight != nil {
				if err := preflight(ctx, write, sshPeak); err != nil {
					return nil, err
				}
			}
			free, dfErr = dfBytes(ctx, write, PluginRoot)
			if dfErr != nil {
				return nil, fmt.Errorf("workflow: 无法读取 /Plugin 剩余空间: %w", dfErr)
			}
			if free-sshPeak < FlashFloorBytes {
				return nil, fmt.Errorf("%w: 部署 ssh32 预计占用 %s，/Plugin 剩余 %s，写入后仅剩 %s（底线 %s）",
					ErrFlashFloor, humanBytes(sshPeak), humanBytes(free), humanBytes(free-sshPeak), humanBytes(FlashFloorBytes))
			}
		}
	}

	if !fastPathReady {
		// Re-verify peak if authorizedLine is unusually large.
		if exactPeak := startup.dynamicFlashPeak(dropbear, int64(len(authorizedLine)+1)); exactPeak > sshPeak && free-exactPeak < FlashFloorBytes {
			return nil, fmt.Errorf("%w: 部署 ssh32 预计占用 %s，/Plugin 剩余 %s，写入后仅剩 %s（底线 %s）",
				ErrFlashFloor, humanBytes(exactPeak), humanBytes(free), humanBytes(free-exactPeak), humanBytes(FlashFloorBytes))
		}

		// 5) Back up an existing tree into tmpfs so any mid-deploy failure is recoverable, then deploy.
		if res.PreExistingDir {
			if _, _, code, err := write.Run(ctx, "rm -rf /tmp/zteplus-ssh32.prev && cp -a "+SSH32Dir+" /tmp/zteplus-ssh32.prev"); err != nil || code != 0 {
				return nil, fmt.Errorf("workflow: 无法备份已存在的 %s，拒绝覆盖", SSH32Dir)
			}
		}
		staging := &ssh32StagingTracker{}
		recoverDeployment := func() error {
			rbCtx, rbCancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
			defer rbCancel()
			runOnce := func(tr Transport) error {
				if !res.PreExistingDir {
					return cleanupSSH32StagingFiles(rbCtx, tr, staging.paths)
				}
				if _, _, rbCode, rbErr := tr.Run(rbCtx, "if [ -d /tmp/zteplus-ssh32.prev ]; then rm -rf "+SSH32Dir+" && mv /tmp/zteplus-ssh32.prev "+SSH32Dir+"; else exit 2; fi"); rbErr != nil || rbCode != 0 {
					return fmt.Errorf("回滚原 %s 失败（rc=%d, err=%v）", SSH32Dir, rbCode, rbErr)
				}
				_, _, _, _ = tr.Run(rbCtx, "/bin/sh "+SSH32Dir+"/start.sh 2>/dev/null || true")
				return nil
			}
			rbTr, rbClose, rbConnErr := acquireRecoveryTransport(rbCtx, write, telnetBootstrapped, req, deps, backup)
			if rbConnErr != nil {
				return fmt.Errorf("回滚原 %s 失败（无法重连路由器）: %w", SSH32Dir, rbConnErr)
			}
			if rbClose != nil {
				// Keep the recovery connection for the deferred UU restore.
				rbTransport, closeRecovery = rbTr, rbClose
			}
			rbErr := runOnce(rbTr)
			if rbErr != nil && telnetBootstrapped && rbClose == nil && (isRetryableTelnetError(rbErr) || errors.Is(rbErr, telnet.ErrClosed)) {
				if write != nil {
					_ = write.Close()
					write = nil
					rbTransport = nil
				}
				freshTr, freshClose, freshErr := acquireRecoveryTransport(rbCtx, nil, telnetBootstrapped, req, deps, backup)
				if freshErr != nil {
					return errors.Join(rbErr, fmt.Errorf("重连清理失败: %w", freshErr))
				}
				rbTransport, closeRecovery = freshTr, freshClose
				rbErr = runOnce(freshTr)
			}
			if rbErr == nil && !res.PreExistingDir {
				staging.clear()
			}
			return rbErr
		}
		failWithRollback := func(err error) (*SSHResult, error) {
			if telnetBootstrapped && write != nil && (isRetryableTelnetError(err) || errors.Is(err, telnet.ErrClosed) || ctx.Err() != nil) {
				_ = write.Close()
				write = nil
				rbTransport = nil
			}
			if rbErr := recoverDeployment(); rbErr != nil {
				return nil, errors.Join(err, rbErr)
			}
			return nil, err
		}

		Emit(emit, StepUpload, TotalSteps, "正在上传 dropbear 运行时", "优先通过局域网拉取，受限时自动回退 Telnet 传输", LevelInfo, 45)
		deployCtx := withLiteHTTPPullState(ctx)
		uploadedFiles := map[string]bool{}
		deploySSH32 := func() error {
			if err := uploadSSH32TreeWithStaging(deployCtx, write, req.HostOrDefault(), dropbear, authorizedLine, opts.ReplaceAllKeys, uploadedFiles, staging); err != nil {
				return err
			}
			if !startup.qduu {
				staging.add(
					SSH32AppDir+"/control.b64", SSH32AppDir+"/control.tmp",
					SSH32AppDir+"/start.sh.b64", SSH32AppDir+"/start.sh.tmp",
					SSH32AppDir+"/stop.sh.b64", SSH32AppDir+"/stop.sh.tmp",
				)
			}
			return startup.deploy(deployCtx, write, req.HostOrDefault())
		}
		if err := deploySSH32(); err != nil {
			if telnetBootstrapped && ctx.Err() == nil && isRetryableTelnetError(err) {
				Emit(emit, StepSSH, TotalSteps, "Telnet 上传超时或连接中断，等待闪存稳定后自动重连重试", safeErr(err), LevelWarn, 50)
				if sleepErr := deps.sleep(ctx, 2*time.Second); sleepErr == nil {
					if fresh, ok := reconnectOpenTelnet(ctx, write, req, deps, backup); ok {
						write = fresh
						rbTransport = fresh
						if startup.qduu {
							if rbErr := startup.rollbackWithErr(ctx, write); rbErr != nil {
								return failWithRollback(errors.Join(err, fmt.Errorf("重试前清理 QDUU 状态失败: %w", rbErr)))
							}
							startup.qduuChanges = qduuChanges{}
						}
						if cleanErr := cleanupSSH32StagingFiles(ctx, write, staging.paths); cleanErr != nil {
							return failWithRollback(fmt.Errorf("重试前清理临时文件失败: %w", cleanErr))
						}
						staging.clear()
						var remaining []dropbearFile
						for _, f := range dropbear {
							if uploadedFiles[f.Name] {
								exists, exErr := remoteFileExists(ctx, write, SSH32Dir+"/"+f.Name)
								if exErr != nil {
									_ = write.Close()
									write = nil
									rbTransport = nil
									return failWithRollback(fmt.Errorf("重试前核验已上传文件失败: %w", exErr))
								}
								if exists {
									continue
								}
								delete(uploadedFiles, f.Name)
							}
							remaining = append(remaining, f)
						}
						retryPeak := startup.dynamicFlashPeak(remaining, int64(len(authorizedLine)+1))
						retryFree, retryDFErr := dfBytes(ctx, write, PluginRoot)
						if retryDFErr != nil {
							err = fmt.Errorf("workflow: 重试前无法读取 /Plugin 剩余空间: %w", retryDFErr)
						} else if retryFree-retryPeak < FlashFloorBytes {
							err = fmt.Errorf("%w: 重试部署 ssh32 预计占用 %s，/Plugin 剩余 %s，写入后仅剩 %s（底线 %s）",
								ErrFlashFloor, humanBytes(retryPeak), humanBytes(retryFree), humanBytes(retryFree-retryPeak), humanBytes(FlashFloorBytes))
						} else {
							err = deploySSH32()
						}
					} else {
						write = nil
						rbTransport = nil
					}
				}
			}
			if err != nil {
				return failWithRollback(err)
			}
		}
		Emit(emit, StepUpload, TotalSteps, "已部署 dropbear 运行时", SSH32Dir, LevelInfo, 55)

		// 6) Start and verify. Nothing destructive happens before this succeeds.
		// When bootstrapping over Telnet, stop any stale dropbear process first
		// (including ld-linux.so.3-launched dropbear whose /proc/<pid>/comm is
		// "ld-linux.so.3") so start.sh launches the newly deployed binary.
		// Long Telnet uploads on mobile/VPN links can occasionally lose the
		// socket right before startup; re-dial the already-open Telnet session
		// once (without rebooting) before failing.
		startCmd := "/bin/sh " + SSH32Dir + "/start.sh 2>&1 | " + BusyBox + " tail -n 5"
		if telnetBootstrapped {
			stopErr := stopBeforeStart(ctx, write, stopDropbearBody())
			if stopErr != nil && ctx.Err() == nil && isRetryableTelnetError(stopErr) {
				Emit(emit, StepSSH, TotalSteps, "Telnet 连接中断，正在自动重连", safeErr(stopErr), LevelWarn, 56)
				if fresh, ok := reconnectOpenTelnet(ctx, write, req, deps, backup); ok {
					write = fresh
					rbTransport = fresh
					stopErr = stopBeforeStart(ctx, write, stopDropbearBody())
				} else {
					write = nil
					rbTransport = nil
					return failWithRollback(fmt.Errorf("workflow: 停止旧 Dropbear 时 Telnet 断开且重连失败: %w", stopErr))
				}
			}
			if stopErr != nil {
				return failWithRollback(stopErr)
			}
		}
		_, _, code, startErr := runWithMinTimeout(ctx, write, startCmd, liteTelnetWriteTimeout)
		if startErr != nil && telnetBootstrapped && ctx.Err() == nil && isRetryableTelnetError(startErr) {
			Emit(emit, StepSSH, TotalSteps, "启动 SSH 时 Telnet 连接中断，正在自动重连重试", safeErr(startErr), LevelWarn, 57)
			if fresh, ok := reconnectOpenTelnet(ctx, write, req, deps, backup); ok {
				write = fresh
				rbTransport = fresh
				_, _, code, startErr = runWithMinTimeout(ctx, write, startCmd, liteTelnetWriteTimeout)
			} else {
				write = nil
				rbTransport = nil
			}
		}
		if startErr != nil {
			return failWithRollback(startErr)
		} else if code != 0 {
			return failWithRollback(fmt.Errorf("workflow: dropbear 启动脚本失败（rc=%d）", code))
		}
		// First launch generates host_ed25519 and binds :22 asynchronously, so retry
		// briefly before declaring failure.
		for attempt := 0; attempt < 12; attempt++ {
			verify, probeErr = deps.openSSH(ctx, probeReq)
			if probeErr == nil && verify != nil {
				break
			}
			if errors.Is(probeErr, sshclient.ErrHostKeyChanged) {
				break
			}
			if attempt < 11 {
				if sleepErr := deps.sleep(ctx, time.Second); sleepErr != nil {
					probeErr = sleepErr
					break
				}
			}
		}
		if probeErr != nil || verify == nil {
			diagSuffix := diagnoseSSHVerifyFailureForTarget(ctx, write, probeReq.Host, probeErr, emit)
			if rbErr := recoverDeployment(); rbErr != nil {
				return nil, fmt.Errorf("%w: 新的 SSH 密钥无法登录且恢复原状失败（%w）: %v%s", ErrSSHNotVerified, rbErr, probeErr, diagSuffix)
			}
			return nil, fmt.Errorf("%w: 新的 SSH 密钥无法登录，已保留原状: %v%s", ErrSSHNotVerified, probeErr, diagSuffix)
		}
		if res.PreExistingDir {
			_, _, _, _ = write.Run(ctx, "rm -rf /tmp/zteplus-ssh32.prev")
		}
	}
	verifyToClose = verify
	rbTransport = verify

	// Commit the rotated key into keyPath only now that the router accepted it.
	if pendingKeyPath != "" {
		if err := commitRotatedKey(keyPath, pendingKeyPath); err != nil {
			return nil, fmt.Errorf("workflow: 新密钥已验证但本地归档旧密钥失败（旧密钥未删除）: %w", err)
		}
		keyCommitted = true
	}

	res.Verified = true
	if u, ok := verify.(interface{ User() string }); ok {
		res.User = u.User()
	}
	if hk, ok := verify.(interface{ HostKeyFingerprint() string }); ok {
		res.HostKeyFingerprint = strings.TrimSpace(hk.HostKeyFingerprint())
	}
	if res.HostKeyFingerprint == "" {
		if fp, fpErr := readDropbearHostKeyFingerprint(ctx, verify); fpErr == nil && fp != "" {
			res.HostKeyFingerprint = fp
		}
	}
	Emit(emit, StepVerify, TotalSteps, "SSH 登录验证通过", firstNonEmpty(res.User, "root"), LevelInfo, 70)

	// Activate autostart only after verified key login.
	if err := startup.activate(ctx, write, res, emit); err != nil {
		return nil, err
	}
	sshCommitted = true

	// 8) Lock the silent-upgrade switches and capture their original values.
	if opts.LockUpgrade {
		locked, originalSwitches, lockErr := lockUpgradeSwitches(ctx, write)
		if len(originalSwitches) > 0 {
			res.OriginalSwitches = originalSwitches
		}
		if lockErr != nil {
			Emit(emit, StepSSH, TotalSteps, "锁定静默升级开关失败", safeErr(lockErr), LevelWarn, 82)
		} else {
			res.UpgradeSwitches = locked
			Emit(emit, StepSSH, TotalSteps, "已锁定静默升级开关", fmt.Sprintf("%d 项", len(locked)), LevelInfo, 85)
		}
	}

	// Persist companion SSH ownership & original switch snapshot on the router
	// (preserving prior metadata if SetupSSH is re-run).
	meta := sshCompanionMeta{
		SchemaVersion:      1,
		CreatedAt:          timestamp(),
		PreExistingSSH:     res.PreExistingDir || res.PreExistingRow,
		PreExistingDir:     res.PreExistingDir,
		PreExistingRow:     res.PreExistingRow,
		OriginalQDUUEnable: startup.originalEnable,
	}
	if existingMeta != nil {
		meta.PreExistingSSH = existingMeta.PreExistingSSH
		meta.PreExistingDir = existingMeta.PreExistingDir
		meta.PreExistingRow = existingMeta.PreExistingRow
		if existingMeta.OriginalQDUUEnable != "" {
			meta.OriginalQDUUEnable = existingMeta.OriginalQDUUEnable
		}
		meta.OriginalSwitches = cloneStringMap(existingMeta.OriginalSwitches)
	}
	liveFW := liveFirmware(ctx, verify)
	if localSw := readLocalUpgradeSwitchesFallbackForIdentity(req.WorkDirOrDefault(), req.HostOrDefault(), res.HostKeyFingerprint, profile.ID, liveFW); len(localSw) > 0 {
		meta.OriginalSwitches = mergeSwitchOriginals(meta.OriginalSwitches, localSw)
	}
	prior := priorSR7420Locks(req.WorkDirOrDefault(), req.HostOrDefault(), res.HostKeyFingerprint, profile.ID, liveFW, res.OriginalSwitches)
	meta.OriginalSwitches = mergeSwitchOriginals(meta.OriginalSwitches, prior, res.OriginalSwitches)
	if len(meta.OriginalSwitches) > 0 {
		res.OriginalSwitches = cloneStringMap(meta.OriginalSwitches)
	}
	_ = writeSSHCompanionMeta(ctx, verify, meta)

	// 9) Close plaintext Telnet only after a verified login.
	if opts.KeepTelnet {
		res.TelnetKept = true
		Emit(emit, StepSSH, TotalSteps, "按要求保留明文 Telnet", "仅建议调试时使用", LevelWarn, 90)
	} else {
		if _, err := setTelnetOverSSHProfile(ctx, verify, false, profile, emit); err != nil {
			Emit(emit, StepSSH, TotalSteps, "关闭 Telnet 失败", "SSH 仍然可用", LevelWarn, 92)
		} else {
			res.TelnetClosed = true
			Emit(emit, StepSSH, TotalSteps, "已关闭明文 Telnet", "SSH 已可独立使用", LevelInfo, 95)
		}
	}

	// 10) Confirm the vendor rows are untouched.
	if err := startup.checkStockRows(ctx, verify); err != nil {
		return nil, err
	}

	Emit(emit, StepDone, TotalSteps, "SSH 固化完成",
		fmt.Sprintf("密钥 %s", filepath.Base(keyPath)), LevelDone, 100)
	return res, nil
}

// ErrSSHNotVerified is returned when the new key cannot log in.
var ErrSSHNotVerified = errors.New("workflow: SSH 验证失败")

// Redeploy older PluginInfo launchers on the next SSH setup, even if they
// already prepopulate devtmpfs or wait for DHCP, so AP/bridge boot IP transitions
// automatically rebind Dropbear.
const fastPathProbeCmd = "test -x " + SSH32Dir + "/dropbear && test -x " + SSH32Dir + "/start.sh && " +
	"grep 'sync_dev_nodes' " + SSH32Dir + "/start.sh >/dev/null 2>&1 && " +
	"grep 'ssh32-wait' " + SSH32Dir + "/start.sh >/dev/null 2>&1 && " +
	"grep 'ssh32-watch' " + SSH32Dir + "/start.sh >/dev/null 2>&1 && " +
	"test -x " + SSH32AppDir + "/start.sh && echo ready || echo missing"

// sshVerifyDiagCmd is a compact, read-only BusyBox-safe diagnostic one-liner
// executed over the still-open bootstrap transport when post-start :22 login
// verification fails. It distinguishes "Dropbear failed to start/listen" from
// "Dropbear is listening on :22 but the client's SYN timed out (e.g. firewall
// drop, bridge/AP isolation, VPN, or mobile dual-channel networking)".
const sshVerifyDiagCmd = `(p=$(cat /var/run/dropbear.pid);d=no;[ -n "$p" ]&&[ -d /proc/$p ]&&d=yes;` +
	`l=$(netstat -ltn|awk '$4~/:22$/{printf"%s,",$4}');` +
	`b=$({ ip -4 a s br0;ifconfig br0; }|awk '$1=="inet"{sub(/.*:|\/.*/,"",$2);if($2!~/^0\./&&!s[$2]++)printf"%s,",$2}');` +
	`echo "alive=$d pid=$p br0=$b listen=${l:-none} log=$(awk 'NF{a=b;b=c;c=$0}END{print a,b,c}' /var/log/ssh-boot.log)") 2>/dev/null`

// sshVerifyProcTCPCmd decodes listening IPv4 :22 sockets directly from kernel
// /proc/net/tcp using pure POSIX awk (no netstat/ss/lsof required, e.g. ZXHN
// E2631 BusyBox v1.17.2). Kept well under the 480-byte BusyBox Telnet cap.
const sshVerifyProcTCPCmd = `awk '$4=="0A"&&$2~/:0016$/{h="123456789ABCDEF";for(i=7;i>0;i-=2)printf"%d%s",index(h,substr($2,i,1))*16+index(h,substr($2,i+1,1)),(i>1?".":":22,")}' /proc/net/tcp 2>/dev/null`

// sshVerifyNetDiagCmd is a second compact read-only diagnostic one-liner
// (keeping each command well under the 480-byte BusyBox Telnet framing cap)
// that samples filter-table non-FORWARD DROP/REJECT packet counts (port 22 and
// total) plus the default-route interface to distinguish router vs bridge/AP mode.
const sshVerifyNetDiagCmd = `(i=$(iptables -t filter -L -vnx | awk '/^Chain /{c=$2;next}c!="FORWARD"&&($3=="DROP"||$3=="REJECT"){s+=$1;if($4=="tcp"&&$0~/dpt:22([[:space:]]|$)/)p+=$1}END{printf "%d/%d",p+0,s+0}'); ` +
	`r=$(ip r | awk '$1=="default"{for(j=1;j<NF;j++)if($j=="dev"){print $(j+1);exit}}'); ` +
	`echo "ipt_drop=$i def_dev=${r:-none}") 2>/dev/null`

func parseDiagToken(diag, key string) string {
	prefix := key + "="
	for _, field := range strings.Fields(diag) {
		if val, ok := strings.CutPrefix(field, prefix); ok {
			return val
		}
	}
	return ""
}

func parseIPT22Drops(netDiag string) int {
	val := parseDiagToken(netDiag, "ipt_drop")
	p22, _, ok := strings.Cut(val, "/")
	if !ok {
		return 0
	}
	n, err := strconv.Atoi(p22)
	if err != nil || n < 0 {
		return 0
	}
	return n
}

func sshVerifyTimeoutAdvice(goos string, ipt22Drop int, isBridge bool) (emitHint, errReason string) {
	var extra []string
	if ipt22Drop > 0 {
		extra = append(extra, fmt.Sprintf("路由器防火墙已拦截 :22（丢包 %d）", ipt22Drop))
	}
	if isBridge {
		extra = append(extra, "路由器当前处于 AP/桥接模式（可能存在跨网段隔离或防火墙拦截）")
	}
	var baseHint, baseReason string
	switch goos {
	case "android":
		baseHint = "请关闭手机移动数据/5G 双网加速与 VPN、确认未连访客 Wi-Fi 后重试，或导出迁移包改用电脑端完成"
		baseReason = "疑似手机双网加速/VPN/访客 Wi-Fi 或路由器防火墙拦截了连接"
	case "ios":
		baseHint = "请确认已允许「本地网络」权限、关闭 VPN 与无线局域网助理、确认未连访客 Wi-Fi 后重试，或导出迁移包改用电脑端完成"
		baseReason = "疑似本地网络权限/VPN/访客 Wi-Fi 或路由器防火墙拦截了连接"
	default:
		baseHint = "请检查电脑 VPN/代理/系统防火墙是否拦截局域网 22 端口，并确认未连接访客 Wi-Fi 或桥接/旁路由跨网段隔离后重试"
		baseReason = "疑似 VPN/本机或路由器防火墙/访客 Wi-Fi 或桥接隔离拦截了连接"
	}
	if len(extra) > 0 {
		prefix := strings.Join(extra, "，")
		return prefix + "；" + baseHint, prefix + "，" + baseReason
	}
	return baseHint, baseReason
}

func sshListeningOnLAN(diag string) bool {
	_, rest, ok := strings.Cut(diag, " listen=")
	if !ok {
		return false
	}
	listeners, _, _ := strings.Cut(rest, " ")
	for _, addr := range strings.Split(listeners, ",") {
		host, ok := strings.CutSuffix(addr, ":22")
		if !ok {
			continue
		}
		ip := net.ParseIP(strings.Trim(host, "[]"))
		if host == "*" || (ip != nil && !ip.IsLoopback()) {
			return true
		}
	}
	return false
}

func sanitizeDiagSnippet(raw string, maxRunes int) string {
	var b strings.Builder
	prevSpace := false
	for _, r := range strings.TrimSpace(raw) {
		if r == '\r' || r == '\n' || r == '\t' {
			if !prevSpace {
				b.WriteByte(' ')
				prevSpace = true
			}
			continue
		}
		if r < 0x20 || r == 0x7f {
			continue
		}
		b.WriteRune(r)
		prevSpace = r == ' '
	}
	s := strings.TrimSpace(b.String())
	if maxRunes > 0 {
		runes := []rune(s)
		if len(runes) > maxRunes {
			return string(runes[:maxRunes]) + "…"
		}
	}
	return s
}

var sshDiagIPv4PortRe = regexp.MustCompile(`\b((?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}):22\b`)

func extractSSHDiagTargetIP(targetHost string, probeErr error) string {
	h := strings.TrimSpace(targetHost)
	if h != "" {
		if hostOnly, _, err := net.SplitHostPort(h); err == nil {
			h = hostOnly
		}
		h = strings.Trim(h, "[]")
		if ip := net.ParseIP(h); ip != nil && ip.To4() != nil {
			return ip.To4().String()
		}
	}
	if probeErr != nil {
		if m := sshDiagIPv4PortRe.FindStringSubmatch(probeErr.Error()); len(m) == 2 {
			if ip := net.ParseIP(m[1]); ip != nil && ip.To4() != nil {
				return ip.To4().String()
			}
		}
	}
	return ""
}

// sshTargetMatchesDiag compares the client's target IP against Dropbear's
// listen= sockets and br0= addresses. Returns "yes", "no", or "" when unknown.
func sshTargetMatchesDiag(targetIP, diag string) string {
	if targetIP == "" {
		return ""
	}
	listeners := parseDiagToken(diag, "listen")
	if listeners == "" || listeners == "none" {
		return ""
	}
	hasLANListener := false
	for _, addr := range strings.Split(listeners, ",") {
		host, ok := strings.CutSuffix(strings.TrimSpace(addr), ":22")
		if !ok {
			continue
		}
		host = strings.Trim(host, "[]")
		if host == "*" || host == "0.0.0.0" || host == "::" {
			return "yes"
		}
		ip := net.ParseIP(host)
		if ip == nil {
			continue
		}
		if !ip.IsLoopback() {
			hasLANListener = true
		}
		if ip.To4() != nil && ip.To4().String() == targetIP {
			return "yes"
		}
	}
	if !hasLANListener {
		return ""
	}
	for _, raw := range strings.Split(parseDiagToken(diag, "br0"), ",") {
		ip := net.ParseIP(strings.TrimSpace(raw))
		if ip != nil && ip.To4() != nil && ip.To4().String() == targetIP {
			// Target is on br0, though Dropbear is listening on another br0 IP.
			return "no"
		}
	}
	return "no"
}

func diagnoseSSHVerifyFailure(ctx context.Context, write Transport, probeErr error, emit ProgressFunc) string {
	return diagnoseSSHVerifyFailureForOS(ctx, write, probeErr, runtime.GOOS, emit)
}

func diagnoseSSHVerifyFailureForTarget(ctx context.Context, write Transport, targetHost string, probeErr error, emit ProgressFunc) string {
	return diagnoseSSHWithTarget(ctx, write, targetHost, probeErr, runtime.GOOS, emit, sshVerifyDiagCmd)
}

func diagnoseSSHVerifyFailureForOS(ctx context.Context, write Transport, probeErr error, goos string, emit ProgressFunc) string {
	return diagnoseSSHWithCommand(ctx, write, probeErr, goos, emit, sshVerifyDiagCmd)
}

var liteVerifyDiagCmd = strings.NewReplacer("/var/run/dropbear.pid", liteDropbearPIDFile, "/var/log/ssh-boot.log", liteSSHLogFile).Replace(sshVerifyDiagCmd)

func diagnoseSSHWithCommand(ctx context.Context, write Transport, probeErr error, goos string, emit ProgressFunc, cmd string) string {
	return diagnoseSSHWithTarget(ctx, write, "", probeErr, goos, emit, cmd)
}

func extractProcTCP22Listeners(raw string) string {
	var out []string
	seen := map[string]bool{}
	for _, field := range strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == ' ' || r == '\t' || r == '\r' || r == '\n'
	}) {
		host, ok := strings.CutSuffix(field, ":22")
		if !ok {
			continue
		}
		ip := net.ParseIP(host)
		if ip == nil || ip.To4() == nil {
			continue
		}
		entry := ip.To4().String() + ":22"
		if !seen[entry] {
			seen[entry] = true
			out = append(out, entry)
		}
	}
	if len(out) == 0 {
		return ""
	}
	return strings.Join(out, ",") + ","
}

func diagnoseSSHWithTarget(ctx context.Context, write Transport, targetHost string, probeErr error, goos string, emit ProgressFunc, cmd string) string {
	if write == nil || ctx.Err() != nil {
		return ""
	}
	diagCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	out, _, _, err := write.Run(diagCtx, cmd)
	if err != nil {
		return ""
	}
	diag := sanitizeDiagSnippet(out, 240)
	if !strings.Contains(diag, "alive=") {
		return ""
	}
	if parseDiagToken(diag, "alive") == "yes" && parseDiagToken(diag, "listen") == "none" && diagCtx.Err() == nil {
		// Routers such as ZXHN E2631 omit netstat from BusyBox, leaving
		// `listen=none` even while Dropbear is bound; fall back to /proc/net/tcp.
		if tcpOut, _, _, terr := write.Run(diagCtx, sshVerifyProcTCPCmd); terr == nil {
			if tcpListen := extractProcTCP22Listeners(tcpOut); tcpListen != "" {
				diag = strings.Replace(diag, " listen=none", " listen="+tcpListen, 1)
			}
		}
	}
	listening22 := sshListeningOnLAN(diag)
	errLow := ""
	if probeErr != nil {
		errLow = strings.ToLower(probeErr.Error())
	}
	isTimeout := strings.Contains(errLow, "i/o timeout")
	isRefused := strings.Contains(errLow, "connection refused")
	targetIP := extractSSHDiagTargetIP(targetHost, probeErr)
	targetMatch := sshTargetMatchesDiag(targetIP, diag)

	var extraParts []string
	if targetMatch != "" {
		extraParts = append(extraParts, "target_match="+targetMatch)
	}
	ipt22Drop := 0
	isBridge := false
	if listening22 && diagCtx.Err() == nil {
		netOut, _, _, nerr := write.Run(diagCtx, sshVerifyNetDiagCmd)
		if nerr == nil && diagCtx.Err() == nil {
			netDiag := sanitizeDiagSnippet(netOut, 120)
			defDev := parseDiagToken(netDiag, "def_dev")
			if strings.Contains(netDiag, "ipt_drop=") {
				ipt22Drop = parseIPT22Drops(netDiag)
				extraParts = append(extraParts, netDiag)
			}
			bridge, detail := probeQDUUBridgeMode(diagCtx, write)
			if bridge && !strings.HasPrefix(defDev, "ppp") {
				isBridge = true
				extraParts = append(extraParts, "mode=bridge("+sanitizeDiagSnippet(detail, 40)+")")
			} else if defDev == "br0" && detail == "" {
				isBridge = true
				extraParts = append(extraParts, "mode=bridge(def_dev=br0)")
			} else if detail == "routed" || (defDev != "" && defDev != "none" && defDev != "br0") {
				extraParts = append(extraParts, "mode=router")
			}
		}
	}
	if len(extraParts) > 0 {
		diag = sanitizeDiagSnippet(diag+" "+strings.Join(extraParts, " "), 360)
	}

	switch {
	case listening22 && isRefused && targetMatch == "no":
		advice := "当前连接地址不在路由器 LAN(br0) 监听列表中（常见于中兴接在软路由/主路由下级并从上级网段访问）。出于安全考虑，SSH 仅监听 LAN 口；请将手机或电脑直连中兴路由器自身的 Wi-Fi/LAN，并使用其 LAN 管理地址（如 192.168.5.1）重试"
		Emit(emit, StepSSH, TotalSteps, "SSH 仅监听路由器 LAN 口，当前连接地址不匹配",
			diag+"；"+advice,
			LevelWarn, 58)
		return fmt.Sprintf("（%s；%s）", advice, diag)
	case listening22 && isTimeout:
		emitHint, errReason := sshVerifyTimeoutAdvice(goos, ipt22Drop, isBridge)
		if targetMatch == "no" {
			prefix := "当前连接地址不在路由器 LAN(br0) 监听列表中（疑似从上级路由/WAN 侧访问）"
			emitHint = prefix + "；请直连中兴路由器自身 Wi-Fi/LAN 并使用其内网管理地址重试；" + emitHint
			errReason = prefix + "，" + errReason
		}
		Emit(emit, StepSSH, TotalSteps, "路由器端 :22 已监听，但本机连接超时",
			diag+"；"+emitHint,
			LevelWarn, 58)
		return fmt.Sprintf("（路由器端 :22 已监听，%s；%s）", errReason, diag)
	case !listening22:
		Emit(emit, StepSSH, TotalSteps, "路由器端 Dropbear 未监听 :22", diag, LevelWarn, 58)
		return fmt.Sprintf("（路由器端 Dropbear 未监听 :22；%s）", diag)
	default:
		Emit(emit, StepSSH, TotalSteps, "SSH 验证失败诊断", diag, LevelWarn, 58)
		return fmt.Sprintf("（路由器端状态：%s）", diag)
	}
}

// openWriteTransport returns a working write transport, bootstrapping LAN
// Telnet through the stock web path when neither Telnet nor SSH is available.
func openWriteTransport(ctx context.Context, req Request, deps Deps, preBackup *BackupResult, emit ProgressFunc) (Transport, bool, error) {
	tr, telBoot, _, err := openWriteTransportWithTelnetPassword(ctx, req, deps, preBackup, emit)
	return tr, telBoot, err
}

func openWriteTransportWithTelnetPassword(ctx context.Context, req Request, deps Deps, preBackup *BackupResult, emit ProgressFunc) (Transport, bool, string, error) {
	tr, telBoot, _, pw, err := openWriteTransportDetailed(ctx, req, deps, preBackup, emit)
	return tr, telBoot, pw, err
}

// postRebootFlashReadyCmd is a zero-flash-wear BusyBox-safe barrier run once
// right after a Telnet-enabling reboot. It checks whether /Plugin, /status,
// /owdptsplugin/bin, or /tmpapp is mounted read-only and calls sync to drain
// any cold-boot SPI-NAND/JFFS2 write contention before Dropbear upload begins.
const postRebootFlashReadyCmd = `({ if [ -d /owdptsplugin/bin ]; then echo NEED_BIN; fi; } && awk '$2=="/Plugin"||$2=="/status"||$2=="/owdptsplugin/bin"||$2=="/tmpapp"{print $2,$4}' /proc/mounts && sync && echo READY) 2>/dev/null`

func checkFlashReady(out, profileID string) error {
	mounts := map[string]string{}
	needBin := false
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		if strings.TrimSpace(line) == "NEED_BIN" {
			needBin = true
		}
		if len(fields) == 2 {
			mounts[fields[0]] = fields[1]
		}
	}
	if lastNonEmptyLineLite(out) != "READY" {
		return errors.New("闪存就绪探针缺少 READY")
	}
	check := func(mp string) error {
		opts := "," + mounts[mp] + ","
		if strings.Contains(opts, ",ro,") {
			return fmt.Errorf("目标闪存分区 %s 仍为只读挂载（ro）", mp)
		}
		if !strings.Contains(opts, ",rw,") {
			return fmt.Errorf("未确认 %s 可读写挂载", mp)
		}
		return nil
	}
	profile, known := ztecfg.ProfileByID(profileID)
	if !known {
		plugin, status, tmpapp := check("/Plugin"), check("/status"), check("/tmpapp")
		if plugin == nil || status == nil || tmpapp == nil {
			return nil
		}
		return errors.Join(plugin, status, tmpapp)
	}
	if !profile.SupportsLitePlatform() {
		return check("/Plugin")
	}
	layout := liteLayoutFor(profile)
	if err := check(layout.RootDir); err != nil {
		return err
	}
	if !layout.PluginDaemonMode && (needBin || mounts["/owdptsplugin/bin"] != "") {
		return check("/owdptsplugin/bin")
	}
	return nil
}

func waitForPostRebootFlashReady(ctx context.Context, tr Transport, telReq Request, deps Deps, emit ProgressFunc) (Transport, error) {
	if tr == nil {
		return nil, errors.New("workflow: nil transport during flash readiness check")
	}
	Emit(emit, StepTelnet, TotalSteps, "等待重启后闪存就绪",
		"确认目标分区挂载并排空开机写入队列，避免冷启动 SPI-NAND 阻塞", LevelInfo, 31)

	const maxAttempts = 6
	var lastErr error
	cur := tr
	for attempt := 0; attempt < maxAttempts; attempt++ {
		if cur == nil {
			reopened, err := deps.openTelnet(ctx, telReq)
			if err != nil {
				lastErr = err
				if errors.Is(err, telnet.ErrAuthFailed) || ctx.Err() != nil {
					break
				}
				if attempt < maxAttempts-1 {
					if sleepErr := deps.sleep(ctx, 3*time.Second); sleepErr != nil {
						return nil, sleepErr
					}
				}
				continue
			}
			cur = reopened
		}

		out, _, rc, err := runWithMinTimeout(ctx, cur, postRebootFlashReadyCmd, 20*time.Second)
		if err != nil {
			lastErr = err
			if isRetryableTelnetError(err) {
				// Never reuse a timed-out or dropped Telnet stream; close and reconnect.
				_ = cur.Close()
				cur = nil
				if attempt < maxAttempts-1 {
					Emit(emit, StepTelnet, TotalSteps, "等待重启后闪存就绪",
						fmt.Sprintf("冷启动闪存仍在写入（第 %d/%d 次等待），重新连接 Telnet 继续检测…", attempt+1, maxAttempts),
						LevelInfo, 31)
					if sleepErr := deps.sleep(ctx, 3*time.Second); sleepErr != nil {
						return nil, sleepErr
					}
					continue
				}
			}
			if cur != nil {
				_ = cur.Close()
			}
			return nil, fmt.Errorf("workflow: 重启后等待闪存就绪失败: %w", lastErr)
		}
		if rc != 0 {
			lastErr = fmt.Errorf("闪存就绪探针返回 rc=%d", rc)
		} else {
			lastErr = checkFlashReady(out, telReq.ProfileID)
		}
		if lastErr != nil {
			if attempt < maxAttempts-1 {
				Emit(emit, StepTelnet, TotalSteps, "等待重启后闪存就绪", lastErr.Error(), LevelInfo, 31)
				if sleepErr := deps.sleep(ctx, 2*time.Second); sleepErr != nil {
					_ = cur.Close()
					return nil, sleepErr
				}
			}
			continue
		}
		return cur, nil
	}
	if cur != nil {
		_ = cur.Close()
	}
	if lastErr == nil {
		lastErr = errors.New("闪存就绪检查超时")
	}
	return nil, fmt.Errorf("workflow: 重启后等待闪存就绪失败: %w", lastErr)
}

func openWriteTransportDetailed(ctx context.Context, req Request, deps Deps, preBackup *BackupResult, emit ProgressFunc) (Transport, bool, bool, string, error) {
	// SSH first: it is the preferred transport.
	if sshTr, sshErr := deps.openSSH(ctx, req); sshErr == nil && sshTr != nil {
		Emit(emit, StepSSH, TotalSteps, "使用 SSH 传输", "", LevelInfo, 25)
		return sshTr, false, false, "", nil
	} else if errors.Is(sshErr, sshclient.ErrHostKeyChanged) {
		// Never downgrade to plaintext Telnet when a pinned SSH host key changed.
		return nil, false, false, "", fmt.Errorf("workflow: SSH 主机指纹已变更，拒绝回退到明文 Telnet: %w", sshErr)
	}
	// Telnet second: reuse an already-open LAN Telnet (via caller password or
	// active credentials extracted from config.bin) without rebooting.
	if tr, ok, triedCallerPW := tryReuseOpenTelnetWithInfo(ctx, req, deps, preBackup, emit); ok {
		return tr, true, false, req.TelnetPassword, nil
	} else if !triedCallerPW && req.TelnetPassword != "" && deps.OpenTelnet != nil {
		if tr, err := deps.openTelnet(ctx, req); err == nil && tr != nil {
			Emit(emit, StepSSH, TotalSteps, "使用 Telnet 传输", "", LevelInfo, 25)
			return tr, true, false, req.TelnetPassword, nil
		}
	}
	// Last resort: unlock Telnet through the stock web path, then dial it.
	if req.WebPassword == "" {
		return nil, false, false, "", fmt.Errorf("workflow: 既没有可用的 SSH/Telnet，也没有原厂管理员密码来开启 Telnet")
	}
	Emit(emit, StepTelnet, TotalSteps, "先开启 LAN Telnet", "SSH 尚不可用", LevelInfo, 20)
	result, err := setTelnet(ctx, req, deps, true, preBackup, emit)
	if err != nil {
		return nil, false, false, "", fmt.Errorf("workflow: 开启 Telnet 失败: %w", err)
	}
	telReq := req
	if isAutoProfileID(req.ProfileID) && preBackup != nil {
		telReq.ProfileID = preBackup.ProfileID
	}
	if result.TelnetPassword != "" {
		telReq.TelnetPassword = result.TelnetPassword
	}
	// After a reboot, BE5100's telnetd often binds TCP/23 early before the auth
	// backend finishes initializing (closing early connections with EOF/RST for
	// ~60-90s on stock routers and ~100-150s when ZTEPlus/extra runtime binaries/ssh32 also
	// unpack on boot). Retry patiently up to ~3 minutes while reporting elapsed
	// time clearly, stopping immediately on explicit credential rejection.
	var (
		tr     Transport
		telErr error
	)
	const maxTelnetAttempts = 60
	shellTimeouts := 0
	waitStart := time.Now()
	for attempt := 0; attempt < maxTelnetAttempts; attempt++ {
		tr, telErr = deps.openTelnet(ctx, telReq)
		if telErr == nil && tr != nil {
			if _, _, rc, probeErr := tr.Run(ctx, ":"); probeErr == nil && rc == 0 {
				readyTr, flashErr := waitForPostRebootFlashReady(ctx, tr, telReq, deps, emit)
				if flashErr != nil {
					return nil, true, true, telReq.TelnetPassword, flashErr
				}
				Emit(emit, StepTelnet, TotalSteps, "Telnet 登录成功", "临时管理通道已就绪", LevelInfo, 32)
				return readyTr, true, true, telReq.TelnetPassword, nil
			} else {
				_ = tr.Close()
				if probeErr != nil {
					telErr = fmt.Errorf("Telnet 登录后 Shell 未就绪: %w", probeErr)
					if errors.Is(probeErr, telnet.ErrTimeout) {
						shellTimeouts++
						if shellTimeouts >= 2 {
							break
						}
					}
				} else {
					telErr = fmt.Errorf("Telnet 登录后 Shell 探针返回 rc=%d", rc)
				}
			}
		}
		if errors.Is(telErr, telnet.ErrAuthFailed) {
			break
		}
		if attempt == 0 || (attempt+1)%3 == 0 {
			elapsed := int(time.Since(waitStart).Seconds())
			if elapsed <= 0 {
				elapsed = attempt * 3
			}
			Emit(emit, StepTelnet, TotalSteps, "等待重启后 Telnet 服务初始化",
				fmt.Sprintf("已等待约 %d 秒（第 %d/%d 次；已装插件重启时约需 1-3 分钟）", elapsed, attempt+1, maxTelnetAttempts),
				LevelInfo, 22+attempt/7)
		}
		if attempt < maxTelnetAttempts-1 {
			if sleepErr := deps.sleep(ctx, 3*time.Second); sleepErr != nil {
				telErr = sleepErr
				break
			}
		}
	}
	return nil, true, true, telReq.TelnetPassword, fmt.Errorf("workflow: Telnet 已开启但超时未就绪（已重试 %d 次）: %v", maxTelnetAttempts, telErr)
}

func stopBeforeStart(ctx context.Context, tr Transport, cmd string) error {
	_, _, rc, err := tr.Run(ctx, cmd)
	if err != nil {
		return fmt.Errorf("停止旧 Dropbear 失败: %w", err)
	}
	if rc != 0 {
		return fmt.Errorf("停止旧 Dropbear 失败（rc=%d）", rc)
	}
	return nil
}

// isRetryableTelnetError reports whether err looks like a transient Telnet
// timeout or dropped socket that can be safely recovered by reconnecting to an
// already-open LAN Telnet session without rebooting the router.
func isRetryableTelnetError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return false
	}
	if errors.Is(err, telnet.ErrAuthFailed) || errors.Is(err, ErrFlashFloor) ||
		errors.Is(err, ErrBackupRequired) || errors.Is(err, ErrStockUUConflict) {
		return false
	}
	if errors.Is(err, telnet.ErrTimeout) || errors.Is(err, telnet.ErrClosed) ||
		errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return true
	}
	var netErr net.Error
	if errors.As(err, &netErr) {
		return true
	}
	low := strings.ToLower(err.Error())
	return strings.Contains(low, "connection reset") ||
		strings.Contains(low, "broken pipe") ||
		strings.Contains(low, "connection abort") ||
		strings.Contains(low, "use of closed network connection")
}

// reconnectOpenTelnet re-dials an already-open LAN Telnet session without
// rebooting the router when a long upload/start sequence hits a transient
// socket abort (for example Android VPN/Doze ECONNABORTED).
func reconnectOpenTelnet(ctx context.Context, current Transport, req Request, deps Deps, backup *BackupResult) (Transport, bool) {
	if current != nil {
		_ = current.Close()
	}
	if tr, ok, triedCallerPW := tryReuseOpenTelnetWithInfo(ctx, req, deps, backup, nil); ok && tr != nil {
		return tr, true
	} else if !triedCallerPW && req.TelnetPassword != "" && deps.OpenTelnet != nil {
		if tr, err := deps.openTelnet(ctx, req); err == nil && tr != nil {
			return tr, true
		}
	}
	return nil, false
}

// acquireRecoveryTransport returns current if it is still non-nil, or dials a
// fresh Telnet session using rbCtx when the previous session was closed on a
// failed reconnect. The caller must run closeFn (when non-nil) after rollback.
func acquireRecoveryTransport(rbCtx context.Context, current Transport, telnetBootstrapped bool, req Request, deps Deps, backup *BackupResult) (Transport, func(), error) {
	if current != nil {
		return current, nil, nil
	}
	if telnetBootstrapped {
		if fresh, ok := reconnectOpenTelnet(rbCtx, nil, req, deps, backup); ok && fresh != nil {
			return fresh, func() { _ = fresh.Close() }, nil
		}
	}
	return nil, nil, errors.New("当前 Telnet 连接已关闭且无法重连")
}

// loadOrCreateKey loads an existing key or generates a new one at path.
// When force is true and path already exists, the previous key is archived to
// <path>.bak-<timestamp> before writing the replacement so nothing is lost.
// If archiving fails, the existing key is NEVER deleted and an error is returned.
func loadOrCreateKey(path string, force bool) (*sshclient.KeyPair, bool, error) {
	if !force {
		if _, err := os.Stat(path); err == nil {
			signer, loadErr := sshclient.LoadKeyFile(path)
			if loadErr != nil {
				return nil, false, loadErr
			}
			return &sshclient.KeyPair{
				PublicKeyLine: sshclient.PublicKeyFromSigner(signer),
				Fingerprint:   sshclient.FingerprintFromSigner(signer),
				Signer:        signer,
				PublicKey:     signer.PublicKey(),
			}, true, nil
		}
	}
	kp, err := sshclient.GenerateEd25519Keypair("zteplus-companion")
	if err != nil {
		return nil, false, err
	}
	var (
		bakPath string
		existed bool
	)
	if force {
		bakPath, existed, err = archiveKeyFile(path)
		if err != nil {
			return nil, false, err
		}
	}
	if err := sshclient.WriteKeyFile(path, kp.PrivateKeyPEM); err != nil {
		if existed && bakPath != "" {
			_ = renameFile(bakPath, path)
			_ = renameFile(bakPath+".pub", path+".pub")
		}
		return nil, false, err
	}
	return kp, false, nil
}

func uniqueSiblingPath(basePath, suffix string) (string, error) {
	cand := basePath + suffix
	for i := 0; i < 1000; i++ {
		try := cand
		if i > 0 {
			try = fmt.Sprintf("%s-%d", cand, i)
		}
		if _, err := os.Stat(try); errors.Is(err, os.ErrNotExist) {
			return try, nil
		} else if err != nil {
			return "", err
		}
	}
	return "", fmt.Errorf("workflow: 无法为 %s 分配临时文件名", basePath)
}

func archiveKeyFile(path string) (string, bool, error) {
	if _, statErr := os.Stat(path); errors.Is(statErr, os.ErrNotExist) {
		return "", false, nil
	} else if statErr != nil {
		return "", false, fmt.Errorf("workflow: 无法检查已有私钥 %s: %w", path, statErr)
	}
	bak, err := uniqueSiblingPath(path, ".bak-"+timestamp())
	if err != nil {
		return "", true, fmt.Errorf("workflow: 无法生成旧私钥备份名: %w", err)
	}
	if err := renameFile(path, bak); err != nil {
		return "", true, fmt.Errorf("workflow: 无法备份已有私钥 %s，已中止以避免丢失原密钥: %w", path, err)
	}
	if _, pubErr := os.Stat(path + ".pub"); pubErr == nil {
		_ = renameFile(path+".pub", bak+".pub")
	}
	return bak, true, nil
}

func commitRotatedKey(keyPath, pendingKeyPath string) error {
	bakPath, existed, err := archiveKeyFile(keyPath)
	if err != nil {
		return err
	}
	if err := renameFile(pendingKeyPath, keyPath); err != nil {
		if existed && bakPath != "" {
			_ = renameFile(bakPath, keyPath)
			_ = renameFile(bakPath+".pub", keyPath+".pub")
		}
		return fmt.Errorf("workflow: 写入新私钥失败: %w", err)
	}
	_ = os.Chmod(keyPath, 0o600)
	return nil
}

// dropbearFile is one file of the dropbear runtime tree.
type dropbearFile struct {
	Name string
	Data []byte
}

// resolveDropbear finds the dropbear runtime.
//
// Priority order:
//  1. explicit DropbearPath override;
//  2. local deploy/ssh32 auto-discovery next to the binary or working directory;
//  3. explicit DropbearURL download (pinned by SHA-256);
//  4. embedded MIT Dropbear 2026.94 runtime (zero-config offline fallback).
func resolveDropbear(ctx context.Context, deps Deps, opts SetupSSHOptions, emit ProgressFunc) ([]dropbearFile, string, error) {
	if opts.DropbearPath != "" {
		files, err := loadDropbearTree(opts.DropbearPath)
		if err != nil {
			return nil, "", fmt.Errorf("workflow: 无法读取指定的 dropbear 路径 %s: %w", opts.DropbearPath, err)
		}
		return files, "local:" + opts.DropbearPath, nil
	}
	candidates := []string{
		filepath.Join("deploy", "ssh32"),
		filepath.Join("..", "deploy", "ssh32"),
	}
	if exe, err := os.Executable(); err == nil {
		exeDir := filepath.Dir(exe)
		candidates = append(candidates,
			filepath.Join(exeDir, "deploy", "ssh32"),
			filepath.Join(filepath.Dir(exeDir), "deploy", "ssh32"),
		)
	}
	for _, cand := range candidates {
		if files, err := loadDropbearTree(cand); err == nil {
			Emit(emit, StepSSH, TotalSteps, "使用本地 dropbear", cand, LevelInfo, 40)
			return files, "local:" + cand, nil
		}
	}
	if opts.DropbearURL != "" && deps.DownloadArtifact != nil {
		Emit(emit, StepSSH, TotalSteps, "下载 dropbear 运行时", "", LevelInfo, 40)
		data, err := deps.DownloadArtifact(ctx, opts.DropbearURL, opts.DropbearSHA256)
		if err != nil {
			return nil, "", fmt.Errorf("workflow: 下载 dropbear 失败: %w", err)
		}
		files, err := unpackDropbearBundle(data)
		if err != nil {
			return nil, "", err
		}
		return files, "download:" + opts.DropbearURL, nil
	}
	raw, err := EmbeddedDropbear()
	if err != nil {
		return nil, "", fmt.Errorf("workflow: 无法加载内置 Dropbear 运行时: %w", err)
	}
	Emit(emit, StepSSH, TotalSteps, "使用内置 Dropbear 2026.94 运行时", "", LevelInfo, 40)
	return []dropbearFile{
		{Name: "dropbear", Data: patchDropbearAuthKeysDir(raw)},
		{Name: "start.sh", Data: []byte(ssh32StartScript)},
		{Name: "stop.sh", Data: []byte(ssh32StopScript)},
	}, "embedded:dropbear-2026.94", nil
}

// loadDropbearTree reads the dropbear binary from a file or directory and pairs
// it with the verified embedded start.sh / stop.sh scripts.
//
// ZTE CSP routers launch dropbear against the ROM /lib/ld-linux.so.3 +
// /kmodule/lib (BE5100) or /lib (BE7200 Pro+) libraries, so legacy .so files
// sitting in deploy/ssh32 are intentionally skipped (saving ~3.6 MiB of
// unnecessary Telnet/flash transfer).
func loadDropbearTree(path string) ([]dropbearFile, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	binPath := path
	if info.IsDir() {
		binPath = filepath.Join(path, "dropbear")
	}
	data, err := os.ReadFile(binPath)
	if err != nil {
		return nil, fmt.Errorf("workflow: %s 中没有 dropbear 可执行文件: %w", path, err)
	}
	if len(data) == 0 {
		return nil, fmt.Errorf("workflow: %s 为空文件", binPath)
	}
	if !info.IsDir() {
		low := strings.ToLower(binPath)
		if (len(data) >= 2 && data[0] == 0x1f && data[1] == 0x8b) ||
			strings.HasSuffix(low, ".tar.gz") || strings.HasSuffix(low, ".tgz") {
			return unpackDropbearBundle(data)
		}
	}
	return []dropbearFile{
		{Name: "dropbear", Data: patchDropbearAuthKeysDir(data)},
		{Name: "start.sh", Data: []byte(ssh32StartScript)},
		{Name: "stop.sh", Data: []byte(ssh32StopScript)},
	}, nil
}

// patchDropbearAuthKeysDir replaces Entware's hardcoded NUL-terminated uid-0
// authorized_keys directory ("/opt/etc/dropbear\x00", 18 bytes) with the
// equal-length BE5100 path ("/Plugin/ssh32/dbd\x00", 18 bytes) without touching
// host-key path strings like "/opt/etc/dropbear/dropbear_ed25519_host_key".
func patchDropbearAuthKeysDir(bin []byte) []byte {
	oldDir := []byte("/opt/etc/dropbear\x00")
	newDir := []byte(SSH32Dir + "/dbd\x00")
	if len(oldDir) != len(newDir) || !bytes.Contains(bin, oldDir) {
		return bin
	}
	return bytes.ReplaceAll(bin, oldDir, newDir)
}

// maxDropbearBinaryBytes caps the decompressed dropbear ELF size read out of a
// tar.gz archive so malformed/bomb archives cannot exhaust memory.
const maxDropbearBinaryBytes = 16 * MiB

// unpackDropbearBundle handles a tar.gz bundle from the release feed or a local
// upload. A raw ELF binary is also accepted directly.
func unpackDropbearBundle(data []byte) ([]dropbearFile, error) {
	if isELF(data) {
		return []dropbearFile{
			{Name: "dropbear", Data: patchDropbearAuthKeysDir(data)},
			{Name: "start.sh", Data: []byte(ssh32StartScript)},
			{Name: "stop.sh", Data: []byte(ssh32StopScript)},
		}, nil
	}
	if len(data) >= 2 && data[0] == 0x1f && data[1] == 0x8b {
		gz, err := gzip.NewReader(bytes.NewReader(data))
		if err != nil {
			return nil, fmt.Errorf("workflow: 无法解压 dropbear tar.gz: %w", err)
		}
		defer func() { _ = gz.Close() }()

		tr := tar.NewReader(gz)
		for {
			hdr, err := tr.Next()
			if errors.Is(err, io.EOF) {
				break
			}
			if err != nil {
				return nil, fmt.Errorf("workflow: 解析 dropbear tar 归档失败: %w", err)
			}
			if hdr.Typeflag != tar.TypeReg && hdr.Typeflag != tar.TypeRegA {
				continue
			}
			clean := path.Clean(strings.TrimPrefix(strings.ReplaceAll(hdr.Name, "\\", "/"), "./"))
			if strings.HasPrefix(clean, "..") || strings.HasPrefix(clean, "/") {
				continue
			}
			if path.Base(clean) != "dropbear" {
				continue
			}
			bin, readErr := io.ReadAll(io.LimitReader(tr, maxDropbearBinaryBytes+1))
			if readErr != nil {
				return nil, fmt.Errorf("workflow: 读取 tar 中的 dropbear 失败: %w", readErr)
			}
			if int64(len(bin)) > maxDropbearBinaryBytes {
				return nil, fmt.Errorf("workflow: dropbear 包中的可执行文件超过大小限制")
			}
			if !isELF(bin) {
				continue
			}
			return []dropbearFile{
				{Name: "dropbear", Data: patchDropbearAuthKeysDir(bin)},
				{Name: "start.sh", Data: []byte(ssh32StartScript)},
				{Name: "stop.sh", Data: []byte(ssh32StopScript)},
			}, nil
		}
		return nil, fmt.Errorf("workflow: tar.gz 包中未找到有效的 dropbear ELF 可执行文件")
	}
	return nil, fmt.Errorf("workflow: dropbear 包格式不支持（需要 ELF 单文件或 tar.gz 目录树）")
}

func isELF(data []byte) bool {
	return len(data) >= 4 && data[0] == 0x7f && data[1] == 'E' && data[2] == 'L' && data[3] == 'F'
}

// mergeAuthorizedKeys merges valid existing public keys from the router with
// newLine while deduplicating by canonical public key bytes.
func mergeAuthorizedKeys(existing []byte, newLine string) []byte {
	seen := map[string]bool{}
	var lines []string
	addLine := func(raw string) {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			return
		}
		pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(trimmed))
		if err != nil {
			return
		}
		keyID := string(pub.Marshal())
		if seen[keyID] {
			return
		}
		seen[keyID] = true
		lines = append(lines, trimmed)
	}
	for _, line := range strings.Split(strings.ReplaceAll(string(existing), "\r\n", "\n"), "\n") {
		addLine(line)
	}
	addLine(newLine)
	if len(lines) == 0 && strings.TrimSpace(newLine) != "" {
		lines = append(lines, strings.TrimSpace(newLine))
	}
	return []byte(strings.Join(lines, "\n") + "\n")
}

// readDropbearHostKeyFingerprint reads the Dropbear host public key from the
// router via `dropbearkey -y -f` and returns its OpenSSH SHA256:... fingerprint.
func readDropbearHostKeyFingerprint(ctx context.Context, tr Transport) (string, error) {
	cmd := fmt.Sprintf(
		`for k in %s/host_ed25519 %s/dbd/dropbear_ed25519_host_key; do `+
			`[ -s "$k" ] || continue; `+
			`LD_LIBRARY_PATH=/kmodule/lib:/lib /lib/ld-linux.so.3 --library-path /kmodule/lib:/lib %s/dropbearkey -y -f "$k" 2>/dev/null && break; `+
			`%s/dropbearkey -y -f "$k" 2>/dev/null && break; `+
			`done`,
		SSH32Dir, SSH32Dir, SSH32Dir, SSH32Dir)
	out, _, code, err := tr.Run(ctx, cmd)
	if err != nil {
		return "", err
	}
	if code != 0 && strings.TrimSpace(out) == "" {
		return "", fmt.Errorf("dropbearkey -y failed (rc=%d)", code)
	}
	for _, line := range strings.Split(strings.ReplaceAll(out, "\r\n", "\n"), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		if pub, _, _, _, parseErr := ssh.ParseAuthorizedKey([]byte(trimmed)); parseErr == nil {
			return ssh.FingerprintSHA256(pub), nil
		}
	}
	return "", fmt.Errorf("no parseable host public key in dropbearkey output")
}

type ssh32StagingTracker struct {
	paths []string
	seen  map[string]bool
}

func (s *ssh32StagingTracker) add(paths ...string) {
	if s == nil {
		return
	}
	if s.seen == nil {
		s.seen = map[string]bool{}
	}
	for _, p := range paths {
		if p != "" && !s.seen[p] {
			s.seen[p] = true
			s.paths = append(s.paths, p)
		}
	}
}

func (s *ssh32StagingTracker) clear() {
	if s == nil {
		return
	}
	s.paths = nil
	s.seen = nil
}

func cleanupSSH32StagingFiles(ctx context.Context, tr Transport, paths []string) error {
	if len(paths) == 0 {
		return nil
	}
	quoted := make([]string, 0, len(paths))
	for _, p := range paths {
		if p != "" {
			quoted = append(quoted, shellQuote(p))
		}
	}
	if len(quoted) == 0 {
		return nil
	}
	return removeSSH32Staging(ctx, tr, "rm -f "+strings.Join(quoted, " "))
}

func removeSSH32Staging(ctx context.Context, tr Transport, cmd string) error {
	_, _, rc, err := tr.Run(ctx, cmd)
	if err != nil {
		return fmt.Errorf("清理 SSH 临时文件失败: %w", err)
	}
	if rc != 0 {
		return fmt.Errorf("清理 SSH 临时文件失败（rc=%d）", rc)
	}
	return nil
}

const ssh32HTTPPullMinBytes = 4096

func wantsSSH32HTTPPull(tr Transport) bool {
	if _, isTelnet := tr.(*telnet.Client); isTelnet {
		return true
	}
	if p, ok := tr.(interface{ WantsHTTPPull() bool }); ok {
		return p.WantsHTTPPull()
	}
	return false
}

// trySSH32HTTPPull attempts a fast one-shot LAN HTTP pull via curl for large
// Dropbear runtime binaries over Telnet (cutting mobile upload from 30-120s
// down to <1s). Returns (true, nil) only after SHA-256 verification, chmod,
// and atomic rename succeed; returns (false, nil) on non-fatal pull/verify
// unavailability so the caller falls back transparently to tr.UploadBytes.
func trySSH32HTTPPull(ctx context.Context, tr Transport, host, remote string, data []byte, perm uint32) (bool, error) {
	if len(data) < ssh32HTTPPullMinBytes || !wantsSSH32HTTPPull(tr) || liteHTTPPullDisabled(ctx) {
		return false, nil
	}
	host = strings.TrimSpace(host)
	if host == "" || liteEphemeralServerHook == nil {
		return false, nil
	}
	url, closeFn, srvErr := liteEphemeralServerHook(host, data)
	if srvErr != nil || url == "" {
		return false, nil
	}
	tmp := remote + ".tmp"
	cleanupTmp := func() error {
		return removeSSH32Staging(ctx, tr, "rm -f "+shellQuote(tmp))
	}

	curlCmd := fmt.Sprintf("curl -sS --connect-timeout %d --max-time %d -o %s %s",
		liteCurlConnectSeconds, liteCurlMaxSeconds, shellQuote(tmp), shellQuote(url))
	curlOut, curlErrOut, curlCode, curlErr := runWithMinTimeout(ctx, tr, curlCmd, liteTelnetCurlTimeout)
	if closeFn != nil {
		closeFn()
	}
	if curlErr != nil {
		disableLiteHTTPPull(ctx)
		return false, curlErr
	}
	if curlCode != 0 {
		if curlCode == 23 && isRemoteDiskWriteError(curlOut, curlErrOut) {
			rmErr := cleanupTmp()
			if isRemoteNoSpaceError(curlOut, curlErrOut) {
				return false, errors.Join(fmt.Errorf("%w: 写入远端文件 %s 失败（curl rc=%d%s）", ErrFlashFloor, tmp, curlCode, remoteErrDetail(curlOut, curlErrOut)), rmErr)
			}
			return false, errors.Join(fmt.Errorf("workflow: 写入远端文件 %s 失败（curl rc=%d%s）", tmp, curlCode, remoteErrDetail(curlOut, curlErrOut)), rmErr)
		}
		disableLiteHTTPPull(ctx)
		if rmErr := cleanupTmp(); rmErr != nil {
			return false, rmErr
		}
		return false, nil
	}

	sum := sha256.Sum256(data)
	wantSHA := hex.EncodeToString(sum[:])
	shaCmd := fmt.Sprintf("(%s sha256sum %s 2>/dev/null || sha256sum %s 2>/dev/null)", BusyBox, shellQuote(tmp), shellQuote(tmp))
	shaOut, _, shaCode, shaErr := runWithMinTimeout(ctx, tr, shaCmd, liteTelnetWriteTimeout)
	if shaErr != nil {
		disableLiteHTTPPull(ctx)
		return false, shaErr
	}
	fields := strings.Fields(lastNonEmptyLineLite(shaOut))
	if shaCode != 0 || len(fields) == 0 || !strings.EqualFold(fields[0], wantSHA) {
		disableLiteHTTPPull(ctx)
		if rmErr := cleanupTmp(); rmErr != nil {
			return false, rmErr
		}
		return false, nil
	}

	commitCmd := fmt.Sprintf("chmod %04o %s && mv -f %s %s", perm&0o7777, shellQuote(tmp), shellQuote(tmp), shellQuote(remote))
	commitOut, commitErrOut, commitCode, commitErr := runWithMinTimeout(ctx, tr, commitCmd, liteTelnetWriteTimeout)
	if commitErr != nil {
		disableLiteHTTPPull(ctx)
		return false, commitErr
	}
	if commitCode != 0 {
		rmErr := cleanupTmp()
		if isRemoteNoSpaceError(commitOut, commitErrOut) {
			return false, errors.Join(fmt.Errorf("%w: 写入 %s 失败（rc=%d%s）", ErrFlashFloor, remote, commitCode, remoteErrDetail(commitOut, commitErrOut)), rmErr)
		}
		return false, errors.Join(fmt.Errorf("workflow: 提交 %s 失败（rc=%d%s）", remote, commitCode, remoteErrDetail(commitOut, commitErrOut)), rmErr)
	}
	return true, nil
}

// uploadSSH32Tree deploys the dynamic Dropbear runtime.
func uploadSSH32Tree(ctx context.Context, tr Transport, files []dropbearFile, authorizedLine string, replaceAllKeys bool) error {
	return uploadSSH32TreeTracked(ctx, tr, "", files, authorizedLine, replaceAllKeys, nil)
}

func uploadSSH32TreeTracked(ctx context.Context, tr Transport, host string, files []dropbearFile, authorizedLine string, replaceAllKeys bool, uploadedFiles map[string]bool) error {
	return uploadSSH32TreeWithStaging(ctx, tr, host, files, authorizedLine, replaceAllKeys, uploadedFiles, nil)
}

func uploadSSH32TreeWithStaging(ctx context.Context, tr Transport, host string, files []dropbearFile, authorizedLine string, replaceAllKeys bool, uploadedFiles map[string]bool, staging *ssh32StagingTracker) error {
	authPath := SSH32Dir + "/dbd/authorized_keys"
	var authData []byte
	if replaceAllKeys {
		authData = []byte(strings.TrimSpace(authorizedLine) + "\n")
	} else {
		existing, _, readErr := readRemoteAuthorizedKeysFailClosed(ctx, tr, authPath)
		if readErr != nil {
			return readErr
		}
		authData = mergeAuthorizedKeys(existing, authorizedLine)
	}
	dirs := []string{SSH32Dir, SSH32Dir + "/dbd"}
	for _, dir := range dirs {
		if _, _, code, err := runWithMinTimeout(ctx, tr, "mkdir -p "+dir, liteTelnetWriteTimeout); err != nil {
			return err
		} else if code != 0 {
			return fmt.Errorf("workflow: 无法创建 %s（rc=%d）", dir, code)
		}
	}
	for _, f := range files {
		if uploadedFiles != nil && uploadedFiles[f.Name] {
			continue
		}
		perm := uint32(0o644)
		switch {
		case f.Name == "dropbear" || strings.HasSuffix(f.Name, ".sh") ||
			strings.HasSuffix(f.Name, ".so") || strings.Contains(f.Name, "ld-linux"):
			perm = 0o755
		}
		remote := SSH32Dir + "/" + f.Name
		if len(f.Data) >= ssh32HTTPPullMinBytes && wantsSSH32HTTPPull(tr) && !liteHTTPPullDisabled(ctx) {
			staging.add(remote + ".tmp")
		}
		pulled, pullErr := trySSH32HTTPPull(ctx, tr, host, remote, f.Data, perm)
		if pullErr != nil {
			return fmt.Errorf("workflow: 上传 %s 失败: %w", remote, pullErr)
		}
		if !pulled {
			staging.add(remote+".b64", remote+".tmp")
			if err := tr.UploadBytes(ctx, remote, f.Data, perm); err != nil {
				return fmt.Errorf("workflow: 上传 %s 失败: %w", remote, err)
			}
		}
		if uploadedFiles != nil {
			uploadedFiles[f.Name] = true
		}
	}
	staging.add(authPath+".b64", authPath+".tmp")
	if err := tr.UploadBytes(ctx, authPath, authData, 0o600); err != nil {
		return fmt.Errorf("workflow: 写入 authorized_keys 失败: %w", err)
	}
	if _, _, code, err := runWithMinTimeout(ctx, tr, fmt.Sprintf(
		"ln -sf dropbear %s/dropbearkey; chmod 0700 %s %s/dbd; chmod 0600 %s/dbd/authorized_keys; chmod 0755 %s/dropbear %s/*.sh",
		SSH32Dir, SSH32Dir, SSH32Dir, SSH32Dir, SSH32Dir, SSH32Dir), liteTelnetWriteTimeout); err != nil {
		return err
	} else if code != 0 {
		return fmt.Errorf("workflow: 设置 ssh32 权限失败（rc=%d）", code)
	}
	return nil
}

func uploadSSH32Wrappers(ctx context.Context, tr Transport) error {
	wrappers := []struct {
		name string
		data []byte
		perm uint32
	}{
		{"control", controlFile("ssh32", "1.0.0", "Local"), 0o644},
		{"start.sh", startWrapper("ssh32"), 0o755},
		{"stop.sh", stopWrapper("ssh32"), 0o755},
	}
	for _, w := range wrappers {
		if err := tr.UploadBytes(ctx, SSH32AppDir+"/"+w.name, w.data, w.perm); err != nil {
			return fmt.Errorf("workflow: 上传 %s 失败: %w", SSH32AppDir+"/"+w.name, err)
		}
	}
	return nil
}

// registerPluginInfo adds a new row for pluginID and returns its number.
//
// It uses `DB addr` then re-reads the table and requires exactly one new,
// empty row — the same fail-closed dance as the reference installer, so a
// stock row can never be overwritten by accident.
func registerPluginInfo(ctx context.Context, tr Transport, pluginID string) (int, error) {
	before, err := readPluginInfoRows(ctx, tr)
	if err != nil {
		return -1, err
	}
	existing, err := resolvePluginRow(before, pluginID)
	if err != nil {
		return -1, err
	}
	if existing != nil {
		return existing.Row, nil
	}
	if _, _, code, err := tr.Run(ctx, "sendcmd 1 DB addr PluginInfo"); err != nil {
		return -1, err
	} else if code != 0 {
		return -1, fmt.Errorf("workflow: PluginInfo addr 失败（rc=%d）", code)
	}
	after, err := readPluginInfoRows(ctx, tr)
	if err != nil {
		return -1, err
	}
	known := map[int]bool{}
	for _, row := range before {
		known[row.Row] = true
	}
	var created []PluginInfoRow
	for _, row := range after {
		if !known[row.Row] {
			created = append(created, row)
		}
	}
	if len(created) != 1 {
		return -1, fmt.Errorf("workflow: PluginInfo addr 未恰好新增一行（之前 %d 行，之后 %d 行）", len(before), len(after))
	}
	newRow := created[0]
	if newRow.ID != "" || newRow.Name != "" {
		return -1, fmt.Errorf("workflow: 新增的 PluginInfo 行 %d 已被占用（%q/%q），拒绝写入",
			newRow.Row, newRow.ID, newRow.Name)
	}
	view := fmt.Sprintf("DEV.PluginInfo%d", newRow.Row+1)
	sets := [][2]string{
		{"ViewName", view},
		{"ID", pluginID},
		{"Name", pluginID},
		{"Status", "2"},
		{"Enable", "1"},
		{"StartMode", "1"},
		{"Version", "1.0.0"},
		{"AllocatedDiskSpace", "2048"},
		{"AllocatedMemory", "2048"},
		{"StartCMD", ExpectedStartCMD(pluginID)},
		{"StopCMD", ExpectedStopCMD(pluginID)},
	}
	for _, kv := range sets {
		cmd := fmt.Sprintf("sendcmd 1 DB set PluginInfo %d %s \"%s\"", newRow.Row, kv[0], kv[1])
		if _, _, code, err := tr.Run(ctx, cmd); err != nil {
			return -1, err
		} else if code != 0 {
			return -1, fmt.Errorf("workflow: 设置 PluginInfo.%s 失败（rc=%d）", kv[0], code)
		}
	}
	if _, _, code, err := tr.Run(ctx, "sendcmd 1 DB save && sync"); err != nil {
		return -1, err
	} else if code != 0 {
		return -1, fmt.Errorf("workflow: PluginInfo 保存失败（rc=%d）", code)
	}
	return newRow.Row, nil
}

// deletePluginInfo removes the row, refusing when StartCMD drifted.
func deletePluginInfo(ctx context.Context, tr Transport, pluginID string) (bool, error) {
	rows, err := readPluginInfoRows(ctx, tr)
	if err != nil {
		return false, err
	}
	row, err := resolvePluginRow(rows, pluginID)
	if err != nil {
		return false, err
	}
	if row == nil {
		return false, nil
	}
	if _, _, code, err := tr.Run(ctx, fmt.Sprintf("sendcmd 1 DB delr PluginInfo %d", row.Row)); err != nil {
		return false, err
	} else if code != 0 {
		return false, fmt.Errorf("workflow: 删除 PluginInfo 行 %d 失败（rc=%d）", row.Row, code)
	}
	if _, _, code, err := tr.Run(ctx, "sendcmd 1 DB save && sync"); err != nil {
		return false, err
	} else if code != 0 {
		return false, fmt.Errorf("workflow: PluginInfo 保存失败（rc=%d）", code)
	}
	return true, nil
}

// sshCompanionMeta records SSH ownership and pre-lock silent-upgrade switches
// persisted on the router under /Plugin/ssh32/companion-meta.json.
type sshCompanionMeta struct {
	SchemaVersion      int               `json:"schema_version"`
	CreatedAt          string            `json:"created_at"`
	PreExistingSSH     bool              `json:"pre_existing_ssh"`
	PreExistingDir     bool              `json:"pre_existing_dir"`
	PreExistingRow     bool              `json:"pre_existing_row"`
	OriginalQDUUEnable string            `json:"original_qduu_enable,omitempty"`
	OriginalSwitches   map[string]string `json:"original_switches,omitempty"`
}

func parseSSHCompanionMetaBytes(raw []byte) (*sshCompanionMeta, error) {
	var m sshCompanionMeta
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, err
	}
	if m.SchemaVersion <= 0 {
		return nil, errors.New("incomplete ssh companion metadata")
	}
	return &m, nil
}

func readSSHCompanionMeta(ctx context.Context, tr Transport) (*sshCompanionMeta, error) {
	raw, err := tr.DownloadBytes(ctx, SSHMetaPath)
	if err != nil || len(bytes.TrimSpace(raw)) == 0 {
		return nil, err
	}
	return parseSSHCompanionMetaBytes(raw)
}

func writeSSHCompanionMeta(ctx context.Context, tr Transport, m sshCompanionMeta) error {
	data, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	return tr.UploadBytes(ctx, SSHMetaPath, append(data, '\n'), 0o600)
}

func cloneStringMap(in map[string]string) map[string]string {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string]string, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

// lockUpgradeSwitches reads the original values of the silent-upgrade
// switches (plus optional present-only switches such as
// CloudServer.RandomUpgrade) and then closes them to "0".
func lockUpgradeSwitches(ctx context.Context, tr Transport) ([]string, map[string]string, error) {
	before, err := readUpgradeSwitches(ctx, tr)
	if err != nil {
		return nil, nil, err
	}
	return lockReadSwitches(ctx, tr, before)
}

// Use the same complete snapshot for persistence and modification.
func lockReadSwitches(ctx context.Context, tr Transport, original map[string]string) ([]string, map[string]string, error) {
	var locked []string
	want := map[string]string{}
	for _, sw := range allUpgradeSwitches() {
		table, row, field, value := sw[0], sw[1], sw[2], sw[3]
		key := table + "." + field
		cur, exists := original[key]
		if !exists {
			continue
		}
		want[key] = value
		if cur == value {
			locked = append(locked, key+"="+value)
			continue
		}
		cmd := fmt.Sprintf("sendcmd 1 DB set %s %s %s %s", table, row, field, value)
		if _, _, code, err := tr.Run(ctx, cmd); err != nil {
			return locked, original, err
		} else if code != 0 {
			return locked, original, fmt.Errorf("workflow: 设置 %s 失败（rc=%d）", key, code)
		}
		locked = append(locked, key+"="+value)
	}
	if _, _, code, err := tr.Run(ctx, "sendcmd 1 DB save && sync"); err != nil {
		return locked, original, err
	} else if code != 0 {
		return locked, original, fmt.Errorf("workflow: 保存升级开关失败（rc=%d）", code)
	}
	if err := verifyUpgradeSwitches(ctx, tr, want); err != nil {
		return nil, original, err
	}
	return locked, original, nil
}
