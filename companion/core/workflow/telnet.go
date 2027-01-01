package workflow

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"zteplus-companion/core/sshclient"
	"zteplus-companion/core/ztecfg"
)

// SetTelnetResult reports what SetTelnet did.
type SetTelnetResult struct {
	// Enabled is the requested final state.
	Enabled bool `json:"enabled"`
	// Path is "sendcmd" (instant, SSH), "telnet" (instant, existing LAN Telnet),
	// or "config.bin" (web restore + reboot).
	Path string `json:"path"`
	// BackupDir is the cold backup taken before any write.
	BackupDir string `json:"backup_dir,omitempty"`
	// Changes lists the fields that were written (secrets redacted).
	Changes []string `json:"changes,omitempty"`
	// TelnetPassword is the password that is now active. It is returned once to
	// the caller for display and is never written to a log or an event.
	TelnetPassword string `json:"telnet_password,omitempty"`
	// Rebooted is true when the config.bin path rebooted the device.
	Rebooted bool `json:"rebooted"`
	// Verified is true when the final state was confirmed.
	Verified bool `json:"verified"`
}

// SetTelnet enables or disables LAN Telnet.
//
// Two paths, exactly like the reference tooling:
//
//   - SSH already works: `sendcmd 1 DB set TelnetCfg ...` applies instantly, no
//     reboot, no config.bin rewrite.
//   - SSH does not work yet: take a cold config.bin backup, patch TelnetCfg and
//     the PortControl TELNET row, round-trip verify, upload through the stock web
//     UI and wait for the reboot.
func SetTelnet(ctx context.Context, req Request, deps Deps, enable bool, emit ProgressFunc) (*SetTelnetResult, error) {
	return setTelnet(ctx, req, deps, enable, nil, emit)
}

func setTelnet(ctx context.Context, req Request, deps Deps, enable bool, preBackup *BackupResult, emit ProgressFunc) (*SetTelnetResult, error) {
	host := req.HostOrDefault()
	profile, err := resolveProfile(req.ProfileID)
	if err != nil {
		return nil, err
	}
	res := &SetTelnetResult{Enabled: enable}

	// Try the instant path first.
	if tr, sshErr := deps.openSSH(ctx, req); sshErr == nil && tr != nil {
		if isAutoProfileID(req.ProfileID) {
			if btOut, _, btCode, btErr := tr.Run(ctx, "cat /proc/capability/boardtype 2>/dev/null"); btErr == nil && btCode == 0 {
				bt := strings.TrimSpace(btOut)
				if matched, ok := probeTransportProfile(ctx, tr, bt); ok {
					profile = matched
				} else if bt != "" && ztecfg.HasModelIdentifier(bt) {
					_ = tr.Close()
					return nil, fmt.Errorf("workflow: 当前设备底板 %q 暂未登记适配，自动识别已中止切换 Telnet；如确认同平台并愿自担风险尝试，请手动指定固定机型档案", bt)
				}
			}
		}
		path, cmdErr := setTelnetOverSSHProfile(ctx, tr, enable, profile, emit)
		_ = tr.Close()
		if cmdErr == nil {
			res.Path = "sendcmd"
			res.Changes = path
			res.Verified = verifyTelnetPort(ctx, host, enable, deps)
			Emit(emit, StepDone, TotalSteps, "Telnet 已切换",
				fmt.Sprintf("Telnet %s（即时生效）", stateWord(enable)), LevelDone, 100)
			return res, nil
		}
		Emit(emit, StepSSH, TotalSteps, "SSH 命令失败，改用原厂 Web 路径", safeErr(cmdErr), LevelWarn, 35)
	} else if errors.Is(sshErr, sshclient.ErrHostKeyChanged) {
		return nil, fmt.Errorf("workflow: SSH 主机指纹已变更，拒绝回退到明文 Telnet/Web 路径: %w", sshErr)
	}

	// When disabling Telnet without SSH, reuse the already-open LAN Telnet
	// session itself (zero reboot) before falling back to config.bin rewrite.
	if !enable {
		if tr, ok := tryReuseOpenTelnet(ctx, req, deps, preBackup, emit); ok {
			if isAutoProfileID(req.ProfileID) {
				btOut, btErrOut, btCode, btErr := tr.Run(ctx, "cat /proc/capability/boardtype 2>/dev/null")
				if btErr == nil && btCode != 0 && strings.Contains(btOut+btErrOut, "/dev/null") {
					btOut, _, btCode, btErr = tr.Run(ctx, "cat /proc/capability/boardtype")
				}
				if btErr == nil && btCode == 0 {
					bt := strings.TrimSpace(btOut)
					if matched, ok := probeTransportProfile(ctx, tr, bt); ok {
						profile = matched
					} else if bt != "" && ztecfg.HasModelIdentifier(bt) {
						_ = tr.Close()
						return nil, fmt.Errorf("workflow: 当前设备底板 %q 暂未登记适配，自动识别已中止切换 Telnet；如确认同平台并愿自担风险尝试，请手动指定固定机型档案", bt)
					}
				}
			}
			isTier1Config := !profile.SupportsPluginPlatform() && !profile.SupportsLitePlatform()
			nonRootFallback := false
			if isTier1Config && req.WebPassword != "" {
				if uid, uidOK := detectShellUID(ctx, tr); uidOK && uid != "0" {
					nonRootFallback = true
				}
			}
			if nonRootFallback {
				_ = tr.Close()
				Emit(emit, StepTelnet, TotalSteps, "现有 Telnet 为受限权限（非 root），改用原厂 Web 路径",
					"现有 Telnet 为受限权限（非 root），无法直接结束 telnetd，改用原厂 Web 导入关闭配置并重启", LevelWarn, 35)
			} else {
				changes, cmdErr := disableTelnetOverTelnetProfile(ctx, tr, profile, emit)
				if cmdErr == nil {
					// Give the detached setsid subshell a brief window to enter its
					// own session before closing the Telnet socket (avoids SIGHUP
					// racing with fork/exec on BusyBox ash).
					_ = deps.sleep(ctx, 300*time.Millisecond)
				}
				_ = tr.Close()
				if cmdErr == nil {
					_ = deps.sleep(ctx, 1500*time.Millisecond)
					verified := verifyTelnetPort(ctx, host, false, deps)
					if !verified && isTier1Config && req.WebPassword != "" {
						Emit(emit, StepTelnet, TotalSteps, "现有 Telnet 未能关闭内存进程，改用原厂 Web 路径",
							"已保存 TelnetCfg=0 到闪存，但 :23 端口仍在监听，改用原厂 Web 导入关闭配置并重启", LevelWarn, 35)
					} else {
						res.Path = "telnet"
						res.Changes = changes
						res.Rebooted = false
						res.Verified = verified
						if res.Verified {
							Emit(emit, StepDone, TotalSteps, "Telnet 已切换",
								"Telnet 已关闭（直连现有 Telnet 即时生效，免重启）", LevelDone, 100)
						} else {
							Emit(emit, StepDone, TotalSteps, "Telnet 配置已关闭（需重启关闭内存进程）",
								"已保存 TelnetCfg=0 到闪存，但 :23 端口仍在监听，重启路由器后将彻底关闭", LevelWarn, 100)
						}
						return res, nil
					}
				} else {
					Emit(emit, StepTelnet, TotalSteps, "通过现有 Telnet 关闭失败，改用原厂 Web 路径", safeErr(cmdErr), LevelWarn, 35)
				}
			}
		}
	}

	// Stock web path: backup -> patch -> verify -> upload -> reboot.
	res.Path = "config.bin"
	password := req.TelnetPassword
	if enable && password == "" {
		password, err = randomPassword(24)
		if err != nil {
			return nil, err
		}
		res.TelnetPassword = password
	}
	if req.WebPassword == "" {
		return nil, fmt.Errorf("workflow: SSH 不可用时需要原厂管理员密码来改写 config.bin")
	}

	backup := preBackup
	if backup == nil || !backup.Verified || backup.ConfigPath == "" || VerifyManifest(backup.Dir) != nil {
		backup, err = BackupStock(ctx, req, deps, emit)
		if err != nil {
			return nil, fmt.Errorf("%w: 冷备失败，已中止: %w", ErrBackupRequired, err)
		}
	}
	if isAutoProfileID(req.ProfileID) && backup != nil && backup.ProfileID != "" {
		if matched, ok := ztecfg.ProfileByID(backup.ProfileID); ok {
			profile = matched
		}
	}
	res.BackupDir = backup.Dir
	Emit(emit, StepPatch, TotalSteps, "冷备已保存", backup.Dir, LevelInfo, 40)

	blob, err := os.ReadFile(backup.ConfigPath)
	if err != nil {
		return nil, err
	}
	edited, changes, container, err := patchedTelnetXML(blob, password, enable, profile)
	if err != nil {
		return nil, fmt.Errorf("workflow: 改写配置失败: %w", err)
	}
	for _, ch := range changes {
		res.Changes = append(res.Changes, ch.String())
	}
	if !enable {
		res.Changes = changes2Strings(changes)
	}
	Emit(emit, StepPatch, TotalSteps, "已改写 Telnet 配置", fmt.Sprintf("%d 处", len(changes)), LevelInfo, 55)

	rebuilt, err := ztecfg.VerifyRoundTripAfterEdit(container, edited)
	if err != nil {
		return nil, fmt.Errorf("workflow: 往返校验失败，拒绝上传: %w", err)
	}
	Emit(emit, StepPatch, TotalSteps, "往返校验通过", fmt.Sprintf("%d 字节", len(rebuilt)), LevelInfo, 65)

	web, webErr := deps.newWeb(req)
	if webErr != nil {
		return nil, webErr
	}
	defer web.CloseIdleConnections()
	if err := web.Login(ctx, req.WebPassword); err != nil {
		return nil, fmt.Errorf("workflow: 原厂 Web 登录失败: %w", err)
	}
	Emit(emit, StepUpload, TotalSteps, "上传配置备份", "", LevelInfo, 75)
	if err := web.UploadConfig(ctx, rebuilt); err != nil {
		return nil, fmt.Errorf("workflow: 导入配置备份被拒绝: %w", err)
	}
	Emit(emit, StepReboot, TotalSteps, "等待路由器重启（请勿断电）", "网络短暂断开约 1–2 分钟属正常现象", LevelInfo, 78)
	if err := web.WaitForReboot(ctx, WebPort, emitRebootWaitProgress(emit, 78, 95)); err != nil {
		return nil, fmt.Errorf("workflow: 重启等待失败: %w", err)
	}
	res.Rebooted = true
	res.Verified = verifyTelnetPort(ctx, host, enable, deps)
	Emit(emit, StepDone, TotalSteps, "Telnet 已切换",
		fmt.Sprintf("Telnet %s（导入配置重启生效）", stateWord(enable)), LevelDone, 100)
	return res, nil
}

func changes2Strings(changes []ztecfg.Change) []string {
	out := make([]string, 0, len(changes))
	for _, ch := range changes {
		out = append(out, ch.String())
	}
	return out
}

func stateWord(enabled bool) string {
	if enabled {
		return "已开启"
	}
	return "已关闭"
}

// emitRebootWaitProgress wraps a WaitForReboot callback so the UI progress bar
// advances smoothly from startPct to endPct instead of freezing during a 1-2
// minute router reboot.
func emitRebootWaitProgress(emit ProgressFunc, startPct, endPct int) func(string) {
	if endPct < startPct {
		endPct = startPct
	}
	cur := startPct
	return func(msg string) {
		if strings.Contains(msg, "已恢复在线") {
			cur = endPct
		} else if cur < endPct-1 {
			cur++
		}
		Emit(emit, StepReboot, TotalSteps, "路由器重启中（请勿断电）", msg, LevelInfo, cur)
	}
}

// tryReuseOpenTelnet attempts to connect to an already-open LAN Telnet daemon
// (TCP/23) using either the caller's TelnetPassword or active LAN Telnet
// credentials extracted from preBackup or a read-only config.bin download,
// avoiding a disruptive config.bin upload and reboot.
// Passwords are never logged or emitted.
func tryReuseOpenTelnet(ctx context.Context, req Request, deps Deps, preBackup *BackupResult, emit ProgressFunc) (Transport, bool) {
	tr, ok, _ := tryReuseOpenTelnetWithInfo(ctx, req, deps, preBackup, emit)
	return tr, ok
}

func tryReuseOpenTelnetWithInfo(ctx context.Context, req Request, deps Deps, preBackup *BackupResult, emit ProgressFunc) (Transport, bool, bool) {
	if deps.OpenTelnet == nil {
		return nil, false, false
	}
	host := req.HostOrDefault()
	if !deps.probe(ctx, host, TelnetPort, 1200*time.Millisecond) {
		return nil, false, false
	}

	triedCallerPW := false
	if req.TelnetPassword != "" {
		triedCallerPW = true
		if tr, err := deps.openTelnet(ctx, req); err == nil && tr != nil {
			Emit(emit, StepTelnet, TotalSteps, "已直连现有 LAN Telnet（免重启）", host, LevelInfo, 25)
			return tr, true, true
		}
	}

	profile, err := resolveProfile(req.ProfileID)
	if err != nil {
		return nil, false, triedCallerPW
	}

	var user, password string
	if preBackup != nil && preBackup.ConfigPath != "" {
		if blob, readErr := os.ReadFile(preBackup.ConfigPath); readErr == nil && len(blob) > 0 {
			if container, decErr := ztecfg.DecodeAuto(blob); decErr == nil {
				if u, pw, ok := ztecfg.ExtractTelnetCredentialsProfile(container.XML, profile); ok && pw != "" {
					user, password = u, pw
				}
			}
		}
	}

	if password == "" && req.WebPassword != "" && deps.NewWeb != nil {
		if web, webErr := deps.newWeb(req); webErr == nil {
			defer web.CloseIdleConnections()
			if web.Login(ctx, req.WebPassword) == nil {
				if blob, dlErr := web.DownloadConfig(ctx); dlErr == nil && len(blob) > 0 {
					if container, decErr := ztecfg.DecodeAuto(blob); decErr == nil {
						if u, pw, ok := ztecfg.ExtractTelnetCredentialsProfile(container.XML, profile); ok && pw != "" {
							user, password = u, pw
						}
					}
				}
			}
		}
	}

	if password == "" || (triedCallerPW && password == req.TelnetPassword && (user == "" || user == req.TelnetUser)) {
		return nil, false, triedCallerPW
	}

	telReq := req
	if user != "" {
		telReq.TelnetUser = user
	}
	telReq.TelnetPassword = password
	if tr, err := deps.openTelnet(ctx, telReq); err == nil && tr != nil {
		Emit(emit, StepTelnet, TotalSteps, "已直连现有 LAN Telnet（免重启）", host, LevelInfo, 25)
		return tr, true, triedCallerPW
	}
	return nil, false, triedCallerPW
}

// setTelnetOverSSH applies the same field set the config.bin path would.
func setTelnetOverSSH(ctx context.Context, tr Transport, enable bool, emit ProgressFunc) ([]string, error) {
	return setTelnetOverSSHProfile(ctx, tr, enable, ztecfg.DefaultProfiles()[0], emit)
}

func setTelnetOverSSHProfile(ctx context.Context, tr Transport, enable bool, profile ztecfg.DeviceProfile, emit ProgressFunc) ([]string, error) {
	return applyTelnetSendcmd(ctx, tr, enable, false, profile, emit)
}

// disableTelnetOverTelnet disables LAN/WAN Telnet over an active Telnet
// session and detaches killall telnetd so the final command reply returns cleanly.
func disableTelnetOverTelnet(ctx context.Context, tr Transport, emit ProgressFunc) ([]string, error) {
	return disableTelnetOverTelnetProfile(ctx, tr, ztecfg.DefaultProfiles()[0], emit)
}

func disableTelnetOverTelnetProfile(ctx context.Context, tr Transport, profile ztecfg.DeviceProfile, emit ProgressFunc) ([]string, error) {
	return applyTelnetSendcmd(ctx, tr, false, true, profile, emit)
}

func applyTelnetSendcmd(ctx context.Context, tr Transport, enable bool, detachedKill bool, profile ztecfg.DeviceProfile, emit ProgressFunc) ([]string, error) {
	telnetTbl := profile.TelnetTableName()
	pcTbl := profile.PortControlTableName()
	telnetSrv := profile.TelnetServerName()
	rows := []struct {
		field string
		on    string
		off   string
		note  string
	}{
		{"TS_Enable", "1", "0", ""},
		{"Lan_Enable", "1", "0", ""},
		{"Wan_Enable", "0", "0", ""},
	}
	var applied []string
	for _, row := range rows {
		value := row.off
		if enable {
			value = row.on
		}
		cmd := fmt.Sprintf("sendcmd 1 DB set %s 0 %s %s", telnetTbl, row.field, value)
		if _, errOut, code, err := tr.Run(ctx, cmd); err != nil {
			return applied, err
		} else if code != 0 {
			return applied, fmt.Errorf("sendcmd %s failed (rc=%d): %s", row.field, code, truncate(strings.TrimSpace(errOut), 160))
		}
		applied = append(applied, fmt.Sprintf("%s.%s=%s", telnetTbl, row.field, value))
	}
	servMode := "0"
	if enable {
		servMode = "1"
	}
	// Discover the exact PortControl row whose ServName matches the profile
	// (varies by firmware build; e.g. row 3 on BE5100 4B8 / E2633). Never hardcode a row index.
	if rowIdx, ok := findPortControlTelnetRowProfile(ctx, tr, profile); ok {
		if profile.TelnetPortEnable {
			updates := [][2]string{{"PortEnable", servMode}}
			if enable {
				updates = append(updates, [2]string{"PortLANEnable", "1"})
			}
			for _, u := range updates {
				cmd := fmt.Sprintf("sendcmd 1 DB set %s %d %s %s", pcTbl, rowIdx, u[0], u[1])
				if _, _, code, err := tr.Run(ctx, cmd); err != nil {
					return applied, err
				} else if code != 0 {
					Emit(emit, StepTelnet, TotalSteps, pcTbl+" 行未更新", "已尝试，继续", LevelWarn, 45)
				} else {
					applied = append(applied, fmt.Sprintf("%s[%s].%s=%s", pcTbl, telnetSrv, u[0], u[1]))
				}
			}
		} else {
			cmd := fmt.Sprintf("sendcmd 1 DB set %s %d ServIPMode %s", pcTbl, rowIdx, servMode)
			if _, _, code, err := tr.Run(ctx, cmd); err != nil {
				return applied, err
			} else if code != 0 {
				Emit(emit, StepTelnet, TotalSteps, pcTbl+" 行未更新", "已尝试，继续", LevelWarn, 45)
			} else {
				applied = append(applied, fmt.Sprintf("%s[%s].ServIPMode=%s", pcTbl, telnetSrv, servMode))
			}
		}
	}
	if _, _, code, err := tr.Run(ctx, "sendcmd 1 DB save && sync"); err != nil {
		return applied, err
	} else if code != 0 {
		return applied, fmt.Errorf("sendcmd save failed (rc=%d)", code)
	}
	if !enable {
		_, _, _, _ = tr.Run(ctx, stopTelnetdCmdForProfile(profile, detachedKill))
	}
	return applied, nil
}

// stopTelnetdBody terminates stock telnetd with SIGTERM then SIGKILL.
// Falls back to PATH killall on legacy models without /lxc/lxclower/bin/busybox.
func stopTelnetdBody() string {
	return "(" + BusyBox + " killall telnetd 2>/dev/null || killall telnetd 2>/dev/null || true); sleep 1; (" + BusyBox + " killall -9 telnetd 2>/dev/null || killall -9 telnetd 2>/dev/null || true)"
}

// stopTelnetdCmd returns a shell command that stops telnetd. When detached is
// true (running over the Telnet session itself), it uses BusyBox setsid wrapped
// in a subshell so the current command reply returns cleanly without hitting
// POSIX `&;` syntax errors or missing $PATH entries. Falls back to PATH setsid
// on legacy models without /lxc/lxclower/bin/busybox.
func stopTelnetdCmd(detached bool) string {
	if !detached {
		return stopTelnetdBody()
	}
	return "(" + BusyBox + " setsid /bin/sh -c 'sleep 1; " + stopTelnetdBody() + "' </dev/null >/dev/null 2>&1 || setsid /bin/sh -c 'sleep 1; " + stopTelnetdBody() + "' </dev/null >/dev/null 2>&1 &)"
}

// findPortControlTelnetRow locates the PortControl row whose ServName is TELNET.
func findPortControlTelnetRow(ctx context.Context, tr Transport) (int, bool) {
	return findPortControlTelnetRowProfile(ctx, tr, ztecfg.DefaultProfiles()[0])
}

func parseUIDFromIDOutput(out string) (string, bool) {
	trimmed := strings.TrimSpace(out)
	if trimmed == "" {
		return "", false
	}
	isDigits := true
	for i := 0; i < len(trimmed); i++ {
		if trimmed[i] < '0' || trimmed[i] > '9' {
			isDigits = false
			break
		}
	}
	if isDigits {
		return trimmed, true
	}
	if idx := strings.Index(trimmed, "uid="); idx >= 0 {
		rest := trimmed[idx+len("uid="):]
		end := 0
		for end < len(rest) && rest[end] >= '0' && rest[end] <= '9' {
			end++
		}
		if end > 0 {
			return rest[:end], true
		}
	}
	return "", false
}

func detectShellUID(ctx context.Context, tr Transport) (string, bool) {
	if out, _, code, err := tr.Run(ctx, "id -u"); err == nil && code == 0 {
		if uid, ok := parseUIDFromIDOutput(out); ok {
			return uid, true
		}
	}
	if out, _, code, err := tr.Run(ctx, "id"); err == nil && code == 0 {
		if uid, ok := parseUIDFromIDOutput(out); ok {
			return uid, true
		}
	}
	return "", false
}

func findPortControlTelnetRowProfile(ctx context.Context, tr Transport, profile ztecfg.DeviceProfile) (int, bool) {
	pcTbl := profile.PortControlTableName()
	wantSrv := `val="` + profile.TelnetServerName() + `"`
	out, errOut, code, err := tr.Run(ctx, "sendcmd 1 DB p "+pcTbl+" 2>/dev/null")
	if err == nil && code != 0 && (strings.Contains(out+errOut, "/dev/null") || strings.TrimSpace(out+errOut) == "") {
		out, _, code, err = tr.Run(ctx, "sendcmd 1 DB p "+pcTbl)
	}
	if err != nil || code != 0 || out == "" {
		return -1, false
	}
	curRow := -1
	for _, line := range strings.Split(out, "\n") {
		if idx := strings.Index(line, `<Row No="`); idx >= 0 {
			rest := line[idx+len(`<Row No="`):]
			if end := strings.IndexByte(rest, '"'); end > 0 {
				var n int
				if _, scanErr := fmt.Sscanf(rest[:end], "%d", &n); scanErr == nil {
					curRow = n
				}
			}
		}
		if curRow >= 0 && strings.Contains(line, `name="ServName"`) && strings.Contains(line, wantSrv) {
			return curRow, true
		}
	}
	return -1, false
}

// verifyTelnetPort confirms the final listener state.
func verifyTelnetPort(ctx context.Context, host string, enable bool, deps Deps) bool {
	// A short retry loop: the listener may take a moment to bind.
	for attempt := 0; attempt < 5; attempt++ {
		open := deps.probe(ctx, host, TelnetPort, 1200*time.Millisecond)
		if open == enable {
			return true
		}
		if err := deps.sleep(ctx, 400*time.Millisecond); err != nil {
			return false
		}
	}
	return false
}

// randomPassword builds a strong password from the BE5100-verified safe
// alphabet (letters, digits, '-' and '_', matching tools/make_candidate.py so
// embedded ZTE config/telnet parsers never trip over punctuation).
func randomPassword(n int) (string, error) {
	const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789-_"
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("workflow: 无法生成随机口令: %w", err)
	}
	out := make([]byte, n)
	for i := range buf {
		out[i] = alphabet[int(buf[i])%len(alphabet)]
	}
	return string(out), nil
}

// randomHex returns a hex token of n bytes.
func randomHex(n int) (string, error) {
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

// writeFileAtomic writes data to path via a temp sibling + rename.
func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, perm); err != nil {
		return err
	}
	if err := os.Chmod(tmp, perm); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}
