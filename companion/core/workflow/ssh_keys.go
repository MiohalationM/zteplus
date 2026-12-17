package workflow

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"zteplus-companion/core/sshclient"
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
		existing, dlErr := tr.DownloadBytes(ctx, authPath)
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

	restoreAuth := func() {
		if existed {
			_ = write.UploadBytes(ctx, authPath, existing, 0o600)
		} else {
			_, _, _, _ = write.Run(ctx, "rm -f "+shellQuote(authPath))
		}
	}

	chmodCmd := fmt.Sprintf("chmod 0700 %s %s/dbd && chmod 0600 %s/dbd/authorized_keys", SSH32Dir, SSH32Dir, SSH32Dir)
	if _, _, code, chmodErr := write.Run(ctx, chmodCmd); chmodErr != nil {
		restoreAuth()
		return nil, chmodErr
	} else if code != 0 {
		restoreAuth()
		return nil, fmt.Errorf("workflow: 设置 authorized_keys 权限失败（rc=%d）", code)
	}

	// Probe SSH first: if Dropbear is already running it reads authorized_keys
	// on the next connection without needing a restart.
	verify, probeErr := deps.openSSH(ctx, probeReq)
	if probeErr == nil && verify != nil {
		return verify, nil
	}
	if errors.Is(probeErr, sshclient.ErrHostKeyChanged) {
		restoreAuth()
		return nil, fmt.Errorf("%w: SSH 主机指纹已变更: %w", ErrSSHNotVerified, probeErr)
	}
	if ctx.Err() != nil {
		restoreAuth()
		return nil, ctx.Err()
	}

	// Dropbear may not be running yet: start it once and re-probe.
	if _, _, code, startErr := write.Run(ctx, "/bin/sh "+SSH32Dir+"/start.sh 2>&1 | "+BusyBox+" tail -n 5"); startErr != nil {
		restoreAuth()
		return nil, startErr
	} else if code != 0 {
		restoreAuth()
		return nil, fmt.Errorf("workflow: dropbear 启动脚本失败（rc=%d）", code)
	}

	for attempt := 0; attempt < 6; attempt++ {
		verify, probeErr = deps.openSSH(ctx, probeReq)
		if probeErr == nil && verify != nil {
			return verify, nil
		}
		if errors.Is(probeErr, sshclient.ErrHostKeyChanged) {
			restoreAuth()
			return nil, fmt.Errorf("%w: SSH 主机指纹已变更: %w", ErrSSHNotVerified, probeErr)
		}
		if attempt < 5 {
			if sleepErr := deps.sleep(ctx, time.Second); sleepErr != nil {
				restoreAuth()
				return nil, sleepErr
			}
		}
	}
	restoreAuth()
	return nil, fmt.Errorf("workflow: 快速追加 SSH 公钥后登录验证失败: %v", probeErr)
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

// ListAuthorizedKeys connects over SSH and lists all valid public keys in
// /Plugin/ssh32/dbd/authorized_keys, marking the current device's key when it
// matches the local key at req.SSHKeyPath (or default workDir key path).
func ListAuthorizedKeys(ctx context.Context, req Request, deps Deps) ([]AuthorizedKeyEntry, error) {
	tr, err := deps.openSSH(ctx, req)
	if err != nil {
		return nil, fmt.Errorf("workflow: 无法通过 SSH 连接路由器以读取已授权公钥: %w", err)
	}
	defer func() { _ = tr.Close() }()

	authPath := SSH32Dir + "/dbd/authorized_keys"
	raw, err := tr.DownloadBytes(ctx, authPath)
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

// RemoveAuthorizedKey removes the public key matching fingerprint from
// /Plugin/ssh32/dbd/authorized_keys over SSH and writes the updated file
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

	tr, err := deps.openSSH(ctx, req)
	if err != nil {
		return nil, fmt.Errorf("workflow: 无法通过 SSH 连接路由器以管理已授权公钥: %w", err)
	}
	defer func() { _ = tr.Close() }()

	authPath := SSH32Dir + "/dbd/authorized_keys"
	raw, err := tr.DownloadBytes(ctx, authPath)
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
