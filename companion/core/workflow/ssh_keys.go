package workflow

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"zteplus-companion/core/sshclient"
	"zteplus-companion/core/ztecfg"
)

var (
	// ErrCannotRemoveLastKey is returned when removing the requested key would
	// leave the router with zero authorized SSH public keys.
	ErrCannotRemoveLastKey = errors.New("workflow: 不能移除路由器上最后一把已授权 SSH 公钥，至少需保留一把")
	// ErrCannotRemoveActiveKey is returned when the requested key matches the
	// local key currently used by this device to authenticate.
	ErrCannotRemoveActiveKey = errors.New("workflow: 不能移除当前设备正在使用的 SSH 公钥")
)

// AuthorizedKeyEntry describes one valid public key in /Plugin/ssh32/dbd/authorized_keys.
type AuthorizedKeyEntry struct {
	Index           int    `json:"index"`
	KeyType         string `json:"key_type"`
	Fingerprint     string `json:"fingerprint"`
	Comment         string `json:"comment,omitempty"`
	IsCurrentDevice bool   `json:"is_current_device"`
}

type authKeysReadError struct {
	err error
}

func (e *authKeysReadError) Error() string { return e.err.Error() }
func (e *authKeysReadError) Unwrap() error { return e.err }

// readRemoteAuthorizedKeysFailClosed inspects and downloads the remote
// authorized_keys file, failing closed on any transport or shell error so
// existing authorized devices can never be silently overwritten.
func readRemoteAuthorizedKeysFailClosed(ctx context.Context, tr Transport, authPath string) ([]byte, bool, error) {
	chkOut, _, chkCode, chkErr := tr.Run(ctx, fmt.Sprintf("test -f %s && echo yes || echo no", shellQuote(authPath)))
	if chkErr != nil {
		return nil, false, &authKeysReadError{
			err: fmt.Errorf("workflow: 检查远端 authorized_keys 状态失败，已中止以防覆盖已有设备公钥: %w", chkErr),
		}
	}
	if chkCode != 0 {
		return nil, false, &authKeysReadError{
			err: fmt.Errorf("workflow: 检查远端 authorized_keys 状态失败（rc=%d），已中止以防覆盖已有设备公钥", chkCode),
		}
	}
	switch strings.TrimSpace(chkOut) {
	case "yes":
		var (
			existing []byte
			dlErr    error
		)
		if authPath == liteAuthorizedKeysPath {
			existing, dlErr = downloadFileLite(ctx, tr, authPath)
		} else {
			existing, dlErr = tr.DownloadBytes(ctx, authPath)
		}
		if dlErr != nil {
			return nil, false, &authKeysReadError{
				err: fmt.Errorf("workflow: 读取远端 authorized_keys 失败，已中止以防覆盖已有设备公钥: %w", dlErr),
			}
		}
		return existing, true, nil
	case "no":
		return nil, false, nil
	default:
		return nil, false, &authKeysReadError{
			err: fmt.Errorf("workflow: 无法确认远端 authorized_keys 状态（%q），已中止以防覆盖已有设备公钥", truncate(strings.TrimSpace(chkOut), 80)),
		}
	}
}

// restoreAuthorizedKeysWithDetachedCtx rolls back an authorized_keys mutation
// using a bounded detached context so cancellation of the caller context never
// aborts restoration. It re-reads the remote file (or verifies absence) and
// returns an explicit error if rollback or verification fails.
func restoreAuthorizedKeysWithDetachedCtx(parentCtx context.Context, write Transport, host, authPath string, existing []byte, existed bool, useLiteTransfer bool) error {
	rbCtx, cancel := context.WithTimeout(context.WithoutCancel(parentCtx), 10*time.Second)
	defer cancel()

	if existed {
		fallbackBB := ""
		if authPath == liteAuthorizedKeysPath {
			fallbackBB = BusyBox
		}
		var upErr error
		if useLiteTransfer {
			upErr = uploadFileLiteWithBusyBox(rbCtx, write, host, authPath, existing, 0o600, fallbackBB)
		} else {
			upErr = write.UploadBytes(rbCtx, authPath, existing, 0o600)
		}
		if upErr != nil {
			return fmt.Errorf("workflow: 回滚 %s 失败（恢复未确认）: %w", authPath, upErr)
		}
		var (
			readBack []byte
			dlErr    error
		)
		if useLiteTransfer {
			readBack, dlErr = downloadFileLiteWithBusyBox(rbCtx, write, authPath, fallbackBB)
		} else {
			readBack, dlErr = write.DownloadBytes(rbCtx, authPath)
		}
		if dlErr != nil {
			return fmt.Errorf("workflow: 回滚后回读校验 %s 失败（恢复未确认）: %w", authPath, dlErr)
		}
		if !bytes.Equal(readBack, existing) {
			return fmt.Errorf("workflow: 回滚后 %s 内容校验不一致（恢复未确认）", authPath)
		}
		return nil
	}

	if _, _, code, rmErr := write.Run(rbCtx, "rm -f "+shellQuote(authPath)); rmErr != nil {
		return fmt.Errorf("workflow: 回滚删除新建 %s 失败（恢复未确认）: %w", authPath, rmErr)
	} else if code != 0 {
		return fmt.Errorf("workflow: 回滚删除新建 %s 失败（rc=%d，恢复未确认）", authPath, code)
	}
	chkOut, _, chkCode, chkErr := write.Run(rbCtx, fmt.Sprintf("test ! -e %s && echo absent || echo present", shellQuote(authPath)))
	if chkErr != nil || chkCode != 0 || !strings.EqualFold(strings.TrimSpace(lastNonEmptyLineLite(chkOut)), "absent") {
		if chkErr != nil {
			return fmt.Errorf("workflow: 回滚后校验 %s 已移除失败（恢复未确认）: %w", authPath, chkErr)
		}
		return fmt.Errorf("workflow: 回滚后无法确认 %s 已移除（state=%q，恢复未确认）", authPath, truncate(strings.TrimSpace(chkOut), 40))
	}
	return nil
}

// trySSHFastPath appends authorizedLine to an existing healthy Dropbear setup
// on the router without re-uploading the Dropbear binary tree.
func trySSHFastPath(ctx context.Context, write Transport, deps Deps, probeReq Request, authorizedLine string) (Transport, error) {
	authPath := SSH32Dir + "/dbd/authorized_keys"
	existing, existed, err := readRemoteAuthorizedKeysFailClosed(ctx, write, authPath)
	if err != nil {
		return nil, err
	}
	merged := mergeAuthorizedKeys(existing, authorizedLine)

	if _, _, code, mkErr := write.Run(ctx, "mkdir -p "+SSH32Dir+"/dbd"); mkErr != nil {
		return nil, mkErr
	} else if code != 0 {
		return nil, fmt.Errorf("workflow: 无法创建 %s/dbd（rc=%d）", SSH32Dir, code)
	}
	if upErr := write.UploadBytes(ctx, authPath, merged, 0o600); upErr != nil {
		return nil, fmt.Errorf("workflow: 写入 authorized_keys 失败: %w", upErr)
	}

	failWithRollback := func(origErr error) (Transport, error) {
		if rbErr := restoreAuthorizedKeysWithDetachedCtx(ctx, write, probeReq.HostOrDefault(), authPath, existing, existed, false); rbErr != nil {
			return nil, errors.Join(origErr, rbErr)
		}
		return nil, origErr
	}

	chmodCmd := fmt.Sprintf("chmod 0700 %s %s/dbd && chmod 0600 %s/dbd/authorized_keys", SSH32Dir, SSH32Dir, SSH32Dir)
	if _, _, code, chmodErr := write.Run(ctx, chmodCmd); chmodErr != nil {
		return failWithRollback(chmodErr)
	} else if code != 0 {
		return failWithRollback(fmt.Errorf("workflow: 设置 authorized_keys 权限失败（rc=%d）", code))
	}

	// Probe SSH first: if Dropbear is already running it reads authorized_keys
	// on the next connection without needing a restart.
	verify, probeErr := deps.openSSH(ctx, probeReq)
	if probeErr == nil && verify != nil {
		return verify, nil
	}
	if errors.Is(probeErr, sshclient.ErrHostKeyChanged) {
		return failWithRollback(fmt.Errorf("%w: SSH 主机指纹已变更: %w", ErrSSHNotVerified, probeErr))
	}
	if ctx.Err() != nil {
		return failWithRollback(ctx.Err())
	}

	// Dropbear may not be running yet: start it once and re-probe.
	if _, _, code, startErr := write.Run(ctx, "/bin/sh "+SSH32Dir+"/start.sh 2>&1 | "+BusyBox+" tail -n 5"); startErr != nil {
		return failWithRollback(startErr)
	} else if code != 0 {
		return failWithRollback(fmt.Errorf("workflow: dropbear 启动脚本失败（rc=%d）", code))
	}

	for attempt := 0; attempt < 6; attempt++ {
		verify, probeErr = deps.openSSH(ctx, probeReq)
		if probeErr == nil && verify != nil {
			return verify, nil
		}
		if errors.Is(probeErr, sshclient.ErrHostKeyChanged) {
			return failWithRollback(fmt.Errorf("%w: SSH 主机指纹已变更: %w", ErrSSHNotVerified, probeErr))
		}
		if ctx.Err() != nil {
			return failWithRollback(ctx.Err())
		}
		if attempt < 5 {
			if sleepErr := deps.sleep(ctx, time.Second); sleepErr != nil {
				return failWithRollback(sleepErr)
			}
		}
	}
	return failWithRollback(fmt.Errorf("workflow: 快速追加 SSH 公钥后登录验证失败: %v", probeErr))
}

type parsedAuthorizedKey struct {
	rawLine string
	entry   AuthorizedKeyEntry
}

func parseAuthorizedKeysData(data []byte, currentFP string) []parsedAuthorizedKey {
	seen := map[string]bool{}
	var out []parsedAuthorizedKey
	for _, line := range strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		pub, comment, _, _, err := ssh.ParseAuthorizedKey([]byte(trimmed))
		if err != nil {
			continue
		}
		keyID := string(pub.Marshal())
		if seen[keyID] {
			continue
		}
		seen[keyID] = true
		fp := ssh.FingerprintSHA256(pub)
		out = append(out, parsedAuthorizedKey{
			rawLine: trimmed,
			entry: AuthorizedKeyEntry{
				Index:           len(out),
				KeyType:         pub.Type(),
				Fingerprint:     fp,
				Comment:         strings.TrimSpace(comment),
				IsCurrentDevice: currentFP != "" && fp == currentFP,
			},
		})
	}
	return out
}

func currentDeviceKeyFingerprint(req Request) string {
	keyPath := strings.TrimSpace(req.SSHKeyPath)
	if keyPath == "" {
		keyPath = filepath.Join(req.WorkDirOrDefault(), "keys", "zteplus_ed25519")
	}
	return readPublicKeyFingerprintFromPath(keyPath)
}

func readPublicKeyFingerprintFromPath(keyPath string) string {
	if strings.TrimSpace(keyPath) == "" {
		return ""
	}
	if signer, err := sshclient.LoadKeyFile(keyPath); err == nil && signer != nil {
		return ssh.FingerprintSHA256(signer.PublicKey())
	}
	for _, pubPath := range []string{keyPath + ".pub", keyPath} {
		data, err := os.ReadFile(pubPath)
		if err != nil {
			continue
		}
		if pub, _, _, _, parseErr := ssh.ParseAuthorizedKey(data); parseErr == nil && pub != nil {
			return ssh.FingerprintSHA256(pub)
		}
	}
	return ""
}

func resolveSSHKeysProfile(ctx context.Context, tr Transport, req Request, deps Deps, profile ztecfg.DeviceProfile, autoProfile bool) (ztecfg.DeviceProfile, error) {
	if autoProfile {
		var liveBT string
		if btOut, _, btCode, btErr := tr.Run(ctx, "cat /proc/capability/boardtype 2>/dev/null"); btErr == nil && btCode == 0 {
			liveBT = strings.TrimSpace(btOut)
		}
		if matched, ok := probeTransportProfile(ctx, tr, liveBT); ok {
			profile = matched
		} else if matched, ok := probeWebProfile(ctx, req, deps); ok {
			profile = matched
		}
	}
	caps := profile.Capabilities()
	if !caps.CanManageSSHKeys || strings.TrimSpace(caps.SSHAuthorizedKeysPath) == "" {
		return ztecfg.DeviceProfile{}, pluginPlatformUnsupportedErr(profile, "管理 SSH 公钥")
	}
	return profile, nil
}

// ListAuthorizedKeys connects over SSH and lists all valid public keys in the
// profile's authorized_keys file (/Plugin/ssh32/dbd/authorized_keys for full
// models, /status/zteplus-lite/ssh/authorized_keys for lite_beta models),
// marking the current device's key when it matches the local key at
// req.SSHKeyPath (or default workDir key path).
func ListAuthorizedKeys(ctx context.Context, req Request, deps Deps) ([]AuthorizedKeyEntry, error) {
	autoProfile := isAutoProfileID(req.ProfileID)
	profile, err := resolveProfile(req.ProfileID)
	if err != nil {
		return nil, err
	}
	if !autoProfile && !profile.Capabilities().CanManageSSHKeys {
		return nil, pluginPlatformUnsupportedErr(profile, "管理 SSH 公钥")
	}
	tr, err := deps.openSSH(ctx, req)
	if err != nil {
		return nil, fmt.Errorf("workflow: 无法通过 SSH 连接路由器以读取已授权公钥: %w", err)
	}
	defer func() { _ = tr.Close() }()

	profile, err = resolveSSHKeysProfile(ctx, tr, req, deps, profile, autoProfile)
	if err != nil {
		return nil, err
	}
	authPath := profile.Capabilities().SSHAuthorizedKeysPath
	var raw []byte
	if profile.SupportsLitePlatform() {
		raw, err = downloadFileLite(ctx, tr, authPath)
	} else {
		raw, err = tr.DownloadBytes(ctx, authPath)
	}
	if err != nil {
		return nil, fmt.Errorf("workflow: 读取远端 %s 失败: %w", authPath, err)
	}

	currentFP := currentDeviceKeyFingerprint(req)
	parsed := parseAuthorizedKeysData(raw, currentFP)
	entries := make([]AuthorizedKeyEntry, len(parsed))
	for i, p := range parsed {
		entries[i] = p.entry
	}
	return entries, nil
}

// RemoveAuthorizedKey removes the public key matching fingerprint from the
// profile's authorized_keys file over SSH and writes the updated file
// atomically (authorized_keys.tmp -> chmod 0600 -> mv -f).
//
// Safety guards:
//   - refuses with ErrCannotRemoveLastKey when <= 1 valid key exists on the router;
//   - refuses with ErrCannotRemoveActiveKey when the target matches the current device's key.
func RemoveAuthorizedKey(ctx context.Context, req Request, deps Deps, fingerprint string) ([]AuthorizedKeyEntry, error) {
	targetFP := strings.TrimSpace(fingerprint)
	if targetFP == "" {
		return nil, fmt.Errorf("workflow: 请指定要移除的 SSH 公钥指纹")
	}
	autoProfile := isAutoProfileID(req.ProfileID)
	profile, err := resolveProfile(req.ProfileID)
	if err != nil {
		return nil, err
	}
	if !autoProfile && !profile.Capabilities().CanManageSSHKeys {
		return nil, pluginPlatformUnsupportedErr(profile, "管理 SSH 公钥")
	}

	tr, err := deps.openSSH(ctx, req)
	if err != nil {
		return nil, fmt.Errorf("workflow: 无法通过 SSH 连接路由器以管理已授权公钥: %w", err)
	}
	defer func() { _ = tr.Close() }()

	profile, err = resolveSSHKeysProfile(ctx, tr, req, deps, profile, autoProfile)
	if err != nil {
		return nil, err
	}
	authPath := profile.Capabilities().SSHAuthorizedKeysPath
	var raw []byte
	if profile.SupportsLitePlatform() {
		raw, err = downloadFileLite(ctx, tr, authPath)
	} else {
		raw, err = tr.DownloadBytes(ctx, authPath)
	}
	if err != nil {
		return nil, fmt.Errorf("workflow: 读取远端 %s 失败: %w", authPath, err)
	}

	currentFP := currentDeviceKeyFingerprint(req)
	parsed := parseAuthorizedKeysData(raw, currentFP)

	matchIdx := -1
	for i, p := range parsed {
		if p.entry.Fingerprint == targetFP {
			matchIdx = i
			break
		}
	}
	if matchIdx < 0 {
		return nil, fmt.Errorf("workflow: 未在路由器中找到指纹为 %s 的已授权 SSH 公钥", Redact(targetFP))
	}
	if len(parsed) <= 1 {
		return nil, ErrCannotRemoveLastKey
	}
	if parsed[matchIdx].entry.IsCurrentDevice {
		return nil, ErrCannotRemoveActiveKey
	}

	remainingLines := make([]string, 0, len(parsed)-1)
	updated := make([]AuthorizedKeyEntry, 0, len(parsed)-1)
	for i, p := range parsed {
		if i == matchIdx {
			continue
		}
		remainingLines = append(remainingLines, p.rawLine)
		entry := p.entry
		entry.Index = len(updated)
		updated = append(updated, entry)
	}
	if len(remainingLines) == 0 {
		return nil, ErrCannotRemoveLastKey
	}

	newData := []byte(strings.Join(remainingLines, "\n") + "\n")
	if profile.SupportsLitePlatform() {
		if err := uploadFileLite(ctx, tr, req.HostOrDefault(), authPath, newData, 0o600); err != nil {
			return nil, fmt.Errorf("workflow: 原子更新 authorized_keys 失败: %w", err)
		}
		_, _, _, _ = tr.Run(ctx, "sync")
		return updated, nil
	}
	tmpPath := authPath + ".tmp"
	if err := tr.UploadBytes(ctx, tmpPath, newData, 0o600); err != nil {
		return nil, fmt.Errorf("workflow: 上传临时文件 %s 失败: %w", tmpPath, err)
	}
	swapCmd := fmt.Sprintf("chmod 0600 %s && mv -f %s %s && sync",
		shellQuote(tmpPath), shellQuote(tmpPath), shellQuote(authPath))
	if _, errOut, code, runErr := tr.Run(ctx, swapCmd); runErr != nil {
		_, _, _, _ = tr.Run(ctx, "rm -f "+shellQuote(tmpPath))
		return nil, fmt.Errorf("workflow: 原子更新 authorized_keys 失败: %w", runErr)
	} else if code != 0 {
		_, _, _, _ = tr.Run(ctx, "rm -f "+shellQuote(tmpPath))
		return nil, fmt.Errorf("workflow: 原子更新 authorized_keys 失败（rc=%d）: %s", code, truncate(strings.TrimSpace(errOut), 160))
	}
	return updated, nil
}
