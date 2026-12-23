package workflow

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"zteplus-companion/core/sshclient"
	"zteplus-companion/core/ztecfg"
)

const (
	panelPasswordIterations = 210_000
	panelMinPasswordLength  = 8
	runtimeDir              = "/var/run/zteplus"
)

// ResetPanelPasswordOptions tunes ResetPanelPassword.
type ResetPanelPasswordOptions struct {
	// NewPassword is the new ZTEPlus console password (>= 8 chars).
	// Ignored when Clear is true.
	NewPassword string `json:"new_password,omitempty"`
	// Clear removes the existing password so the next browser visit to :9099
	// shows the first-run password setup screen.
	Clear bool `json:"clear,omitempty"`
}

// ResetPanelPasswordResult reports how the ZTEPlus console password was reset.
type ResetPanelPasswordResult struct {
	// Mode is "set" or "clear".
	Mode string `json:"mode"`
	// Path is "ctl" (live control socket, zero downtime) or "config" (atomic
	// config.json update + daemon restart).
	Path string `json:"path"`
	// Restarted is true when the fallback config rewrite restarted zteplus.
	Restarted bool `json:"restarted"`
	// ConsoleOpen reports whether TCP/9099 answered after the reset.
	ConsoleOpen bool `json:"console_open"`
	// ConsoleURL is the ZTEPlus console address.
	ConsoleURL string `json:"console_url"`
}

// HashPanelPassword produces the exact "pbkdf2-sha256$iterations$salt$hash"
// format verified by zteplus/internal/auth without importing the daemon module.
func HashPanelPassword(password string) (string, error) {
	if len(password) < panelMinPasswordLength {
		return "", fmt.Errorf("workflow: 面板新密码至少需要 %d 个字符", panelMinPasswordLength)
	}
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", fmt.Errorf("workflow: 无法生成随机盐: %w", err)
	}
	sum := pbkdf2SHA256([]byte(password), salt, panelPasswordIterations, 32)
	return fmt.Sprintf("pbkdf2-sha256$%d$%s$%s",
		panelPasswordIterations,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(sum)), nil
}

func pbkdf2SHA256(password, salt []byte, iterations, keyLen int) []byte {
	if iterations < 1 {
		iterations = 1
	}
	prf := hmac.New(sha256.New, password)
	hashLen := prf.Size()
	blocks := (keyLen + hashLen - 1) / hashLen
	out := make([]byte, 0, blocks*hashLen)
	buf := make([]byte, 4)
	for block := 1; block <= blocks; block++ {
		prf.Reset()
		prf.Write(salt)
		binary.BigEndian.PutUint32(buf, uint32(block))
		prf.Write(buf)
		u := prf.Sum(nil)
		t := make([]byte, len(u))
		copy(t, u)
		for i := 1; i < iterations; i++ {
			prf.Reset()
			prf.Write(u)
			u = prf.Sum(u[:0])
			for j := range t {
				t[j] ^= u[j]
			}
		}
		out = append(out, t...)
	}
	return out[:keyLen]
}

// ResetPanelPassword resets or clears the ZTEPlus web console (:9099) login
// password over SSH.
//
// It prefers the local Unix control socket (`zteplus ctl auth reset-password`)
// for zero-downtime live updates with instant session and lockout revocation,
// and falls back to stopping zteplus, atomically updating only the `auth`
// section of /Plugin/zteplus/config/config.json, and restarting zteplus for
// older daemon builds or stopped instances.
//
// Red line 6: the plaintext password is hashed locally and never placed in
// shell arguments, logs, or events.
func ResetPanelPassword(ctx context.Context, req Request, deps Deps, opts ResetPanelPasswordOptions, emit ProgressFunc) (*ResetPanelPasswordResult, error) {
	autoProfile := isAutoProfileID(req.ProfileID)
	profile, err := resolveProfile(req.ProfileID)
	if err != nil {
		return nil, err
	}
	if !autoProfile && !profile.Capabilities().CanResetPanelPassword {
		return nil, pluginPlatformUnsupportedErr(profile, "重置面板密码")
	}

	host := req.HostOrDefault()
	res := &ResetPanelPasswordResult{
		Mode:       "set",
		ConsoleURL: fmt.Sprintf("http://%s:%d/", host, ConsolePort),
	}

	var hash string
	if opts.Clear {
		res.Mode = "clear"
	} else {
		hash, err = HashPanelPassword(opts.NewPassword)
		if err != nil {
			return nil, err
		}
	}

	Emit(emit, StepSSH, TotalSteps, "连接路由器 SSH", host, LevelInfo, 15)
	tr, err := deps.openSSH(ctx, req)
	if err != nil {
		if errors.Is(err, sshclient.ErrHostKeyChanged) {
			return nil, fmt.Errorf("workflow: SSH 主机指纹已变更，已中止重置面板密码: %w", err)
		}
		return nil, fmt.Errorf("workflow: 重置 ZTEPlus 面板密码需要可用 SSH（请先选择私钥或完成 SSH 固化）: %w", err)
	}
	if tr == nil {
		return nil, errors.New("workflow: 重置 ZTEPlus 面板密码需要可用 SSH（请先选择私钥或完成 SSH 固化）")
	}
	defer func() { _ = tr.Close() }()
	release, lockErr := acquireMaintenance(ctx, tr)
	if lockErr != nil {
		return nil, lockErr
	}
	defer release()

	if autoProfile {
		if btOut, _, btCode, btErr := tr.Run(ctx, "cat /proc/capability/boardtype 2>/dev/null"); btErr == nil && btCode == 0 {
			if matched, ok := ztecfg.ProfileByBoardOrModel("", strings.TrimSpace(btOut)); ok {
				profile = matched
			}
		}
	}
	if !profile.Capabilities().CanResetPanelPassword {
		return nil, pluginPlatformUnsupportedErr(profile, "重置面板密码")
	}

	// Verify ZTEPlus is actually installed.
	out, _, code, err := tr.Run(ctx, "test -f "+ConfigPath+" && echo yes || echo no")
	if err != nil || code != 0 || strings.TrimSpace(out) != "yes" {
		return nil, fmt.Errorf("workflow: 未检测到 %s，路由器可能尚未安装 ZTEPlus", ConfigPath)
	}
	Emit(emit, StepPreflight, TotalSteps, "检测到 ZTEPlus 配置", ConfigPath, LevelInfo, 30)

	// Path 1: zero-downtime live reset via the local 0600 Unix control socket.
	// Support both Direct-ELF (/Plugin/zteplus/bin/zteplus) and tmpfs
	// (/var/run/zteplus/bin/zteplus) daemon layouts.
	firstBin, secondBin := runtimeDir+"/bin/zteplus", QDUUZteplusELF
	if profile.DirectFlashELF {
		firstBin, secondBin = QDUUZteplusELF, runtimeDir+"/bin/zteplus"
	}
	ctlBinCmd := fmt.Sprintf(
		"if [ -S %s/control/ctl.sock ]; then if [ -x %s ]; then echo %s; elif [ -x %s ]; then echo %s; fi; fi",
		runtimeDir, firstBin, firstBin, secondBin, secondBin,
	)
	ctlOut, _, ctlCode, ctlErr := tr.Run(ctx, ctlBinCmd)
	if ctlErr != nil || ctlCode != 0 {
		return nil, errors.New("无法确认控制接口状态，未改写配置")
	}
	ctlBin := strings.TrimSpace(lastNonEmptyLineLite(ctlOut))
	if ctlCode == 0 && (ctlBin == QDUUZteplusELF || ctlBin == runtimeDir+"/bin/zteplus") {
		Emit(emit, StepPatch, TotalSteps, "通过本地控制接口热重置密码", "", LevelInfo, 55)
		payloadMap := map[string]any{}
		if opts.Clear {
			payloadMap["clear"] = true
		} else {
			payloadMap["password_hash"] = hash
		}
		payload, marshalErr := json.Marshal(payloadMap)
		if marshalErr == nil {
			tmpPath := runtimeDir + "/tmp/.pwreset.json"
			if writeErr := tr.UploadBytes(ctx, tmpPath, payload, 0o600); writeErr == nil {
				cmd := ctlBin + " ctl auth reset-password <" + tmpPath +
					" >/dev/null 2>&1; rc=$?; rm -f " + tmpPath + "; exit $rc"
				_, _, rc, runErr := tr.Run(ctx, cmd)
				if runErr == nil && rc == 0 {
					res.Path = "ctl"
					res.ConsoleOpen = deps.probe(ctx, host, ConsolePort, 1500*time.Millisecond)
					action := "已设置新面板密码"
					if opts.Clear {
						action = "已清空面板密码（下次访问重新设置）"
					}
					Emit(emit, StepDone, TotalSteps, action, "零中断热生效，旧登录已失效", LevelDone, 100)
					return res, nil
				}
				return nil, errors.New("控制接口请求结果未知，请先核对面板登录状态，不会重复改写配置")
			}
		}
		return nil, errors.New("控制接口请求未完成，未改写配置")
	}

	// Path 2: fallback for older binaries or stopped instances.
	wasRunning := deps.probe(ctx, host, ConsolePort, 1200*time.Millisecond)
	if !wasRunning {
		psCmd := "ps 2>/dev/null | " + BusyBox + " grep '[z]teplus' | " + BusyBox + " grep -v stop.sh"
		if profile.UsesQDUUAutostart() {
			psCmd = "ps 2>/dev/null | grep '[z]teplus' | grep -v stop.sh"
		}
		psOut, _, psCode, _ := tr.Run(ctx, psCmd)
		wasRunning = psCode == 0 && strings.TrimSpace(psOut) != ""
	}
	if wasRunning {
		Emit(emit, StepPatch, TotalSteps, "暂停 ZTEPlus 以安全更新密码配置", "", LevelInfo, 65)
		_, _, _, _ = tr.Run(ctx, "test -f "+AppDir+"/stop.sh && /bin/sh "+AppDir+"/stop.sh >/dev/null 2>&1 || true")
		_, _, _, _ = tr.Run(ctx, stopZTEPlusProcessCmd(profile))
		if err := deps.sleep(ctx, 1500*time.Millisecond); err != nil {
			return nil, err
		}
	}

	if err := verifyMainStopped(ctx, tr); err != nil {
		return nil, err
	}
	rawBytes, readErr := tr.DownloadBytes(ctx, ConfigPath)
	if readErr != nil || len(rawBytes) == 0 {
		return nil, fmt.Errorf("workflow: 无法读取 %s: %v", ConfigPath, readErr)
	}
	var doc map[string]any
	if err := json.Unmarshal(rawBytes, &doc); err != nil {
		return nil, fmt.Errorf("workflow: 解析 %s 失败: %w", ConfigPath, err)
	}
	authMap, _ := doc["auth"].(map[string]any)
	if authMap == nil {
		authMap = map[string]any{}
		doc["auth"] = authMap
	}
	if opts.Clear {
		delete(authMap, "password_hash")
		authMap["setup_complete"] = false
	} else {
		authMap["password_hash"] = hash
		authMap["setup_complete"] = true
	}
	// Increment session_epoch so any persistent signed cookies are invalidated.
	nextEpoch := int64(2)
	if cur, ok := authMap["session_epoch"].(float64); ok && int64(cur) >= 1 {
		nextEpoch = int64(cur) + 1
	}
	authMap["session_epoch"] = nextEpoch

	updated, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("workflow: 编码配置失败: %w", err)
	}
	updated = append(updated, '\n')

	free, spaceErr := dfBytes(ctx, tr, PluginRoot)
	if spaceErr != nil || free < FlashFloorBytes+int64(len(updated))+16384 {
		return nil, ErrFlashFloor
	}
	if err := verifyMainStopped(ctx, tr); err != nil {
		return nil, err
	}
	tmpCfg := ConfigPath + ".pwtmp"
	if err := tr.UploadBytes(ctx, tmpCfg, updated, 0o600); err != nil {
		return nil, fmt.Errorf("workflow: 写入新配置失败: %w", err)
	}
	if _, _, mvCode, mvErr := tr.Run(ctx, "chmod 600 "+tmpCfg+" && mv "+tmpCfg+" "+ConfigPath); mvErr != nil || mvCode != 0 {
		_, _, _, _ = tr.Run(ctx, "rm -f "+tmpCfg)
		return nil, fmt.Errorf("workflow: 原子替换配置失败（rc=%d）: %v", mvCode, mvErr)
	}
	Emit(emit, StepUpload, TotalSteps, "已写入新面板密码配置", "", LevelInfo, 80)

	res.Path = "config"
	if wasRunning {
		Emit(emit, StepVerify, TotalSteps, "重启 ZTEPlus 控制台", "", LevelInfo, 88)
		startCmd := startZTEPlusDetachedCmd(profile)
		if !strings.HasSuffix(startCmd, "&") {
			startCmd += ";"
		}
		if _, _, rc, e := tr.Run(ctx, "if [ -f "+AppDir+"/start.sh ]; then "+startCmd+" else exit 1;fi"); e != nil || rc != 0 {
			return nil, errors.New("密码已更新，主程序启动未确认")
		}

		for i := 0; i < 12; i++ {
			if deps.probe(ctx, host, ConsolePort, 1500*time.Millisecond) {
				res.Restarted = true
				res.ConsoleOpen = true
				break
			}
			if err := deps.sleep(ctx, 1500*time.Millisecond); err != nil {
				return nil, err
			}
		}
		if !res.ConsoleOpen {
			return nil, errors.New("密码已更新，控制台未恢复，请重新检查")
		}
	} else {
		res.ConsoleOpen = deps.probe(ctx, host, ConsolePort, 1200*time.Millisecond)
	}

	action := "已设置新面板密码"
	if opts.Clear {
		action = "已清空面板密码（下次访问重新设置）"
	}
	Emit(emit, StepDone, TotalSteps, action, "旧登录状态已清除", LevelDone, 100)
	return res, nil
}
