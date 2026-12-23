package localui

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"zteplus-companion/core/workflow"
	"zteplus-companion/core/ztecfg"
)

// One unacknowledged operation per local tool profile. Never persist a
// request, event, credential, serial, address or executable instruction.
// The random nonce also makes a late receipt useless for a later operation.
type pendingChange struct {
	Action   string `json:"action"`
	Nonce    string `json:"nonce"`
	Host     string `json:"host_hash"`
	Profile  string `json:"profile_hash,omitempty"`
	Firmware string `json:"firmware_hash,omitempty"`
	Device   string `json:"device_hash,omitempty"`
	HostKey  string `json:"host_key_hash,omitempty"`
}

type reconnectView struct {
	Pending  bool     `json:"pending"`
	Receipt  string   `json:"receipt,omitempty"`
	Title    string   `json:"title"`
	Identity string   `json:"identity"`
	Steps    []string `json:"steps"`
	Advice   string   `json:"advice"`
	Next     string   `json:"next,omitempty"`
}

var changeNames = map[string]string{
	"ssh": "配置 SSH", "install": "安装或更新面板",
	"telnet-on": "开启 Telnet", "telnet-off": "关闭 Telnet", "upgrade-lock": "关闭原厂自动升级",
	"restore-standard": "卸载面板", "restore-full": "恢复原厂",
	"authorize": "核验原厂设置授权", "rollback": "撤销原厂设置修改",
}

func changeDigest(text string) string {
	sum := sha256.Sum256([]byte(text))
	return hex.EncodeToString(sum[:])
}

func observedIdentity(nonce, host string, res *workflow.InspectResult) pendingChange {
	digest := func(kind, value string) string {
		if value = strings.TrimSpace(value); value == "" {
			return ""
		}
		return changeDigest(nonce + "\x00" + kind + "\x00" + value)
	}
	out := pendingChange{Nonce: nonce, Host: digest("host", strings.ToLower(host))}
	if res == nil || !strings.EqualFold(host, res.Host) || (!res.WebOK && !res.SSH.Authenticated) {
		return out
	}
	out.Profile = digest("profile", res.ProfileID)
	out.Firmware = digest("firmware", res.Firmware)
	serial := strings.TrimSpace(res.Serial)
	if res.WebOK && len(serial) >= 6 && !strings.ContainsAny(serial, "*?") && strings.Trim(serial, "0Xx- ") != "" && !strings.EqualFold(serial, "unknown") {
		out.Device = digest("device", serial)
	}
	if res.SSH.Authenticated && !res.SSH.HostKeyChanged {
		out.HostKey = digest("ssh", res.SSH.HostKeyFingerprint)
	}
	return out
}

func (s *server) changePath() string {
	return filepath.Join(s.profileDir, "pending-operation.json")
}

// Called with the existing exclusive workflow slot held, after request
// decoding and before any router mutation or host-key reset.
// Any leftover marker from a previous run is atomically replaced; active
// concurrency is already guarded by s.setRunning(true).
func (s *server) beginChange(w http.ResponseWriter, req workflow.Request, action string) (string, bool) {
	// A pinned profile can reject an unsupported operation before any
	// possible mutation. Avoid turning that validation error into a marker.
	if p, ok := ztecfg.ProfileByID(req.ProfileID); ok && req.ProfileID != "" {
		c := p.Capabilities()
		if (action == "ssh" && !c.CanSSH) || (action == "install" && !c.CanInstall) ||
			(action == "restore-standard" && !c.CanRestoreStandard) || (action == "upgrade-lock" && !c.CanLockUpgrade) ||
			((action == "authorize" || action == "rollback") && !c.CanStockTuning) {
			writeError(w, http.StatusBadRequest, workflow.ErrPluginPlatformUnsupported)
			return "", false
		}
	}
	nonce, err := randomToken(20)
	if err != nil || changeNames[action] == "" || (s.profileDir != "" && os.MkdirAll(s.profileDir, 0700) != nil) {
		writeError(w, http.StatusInternalServerError, errors.New("无法保存本机任务记录，未开始操作"))
		return "", false
	}
	rec := observedIdentity(nonce, req.HostOrDefault(), s.getLastInspect())
	rec.Action = action
	raw, err := json.Marshal(rec)
	if err != nil {
		writeError(w, http.StatusInternalServerError, errors.New("无法准备本机任务记录"))
		return "", false
	}
	if s.profileDir == "" {
		s.volatileChange = raw
		return changeDigest(string(raw)), true
	}
	target := s.changePath()
	tmp, err := os.CreateTemp(s.profileDir, ".pending-operation-*.tmp")
	if err == nil {
		tmpName := tmp.Name()
		if err = tmp.Chmod(0600); err == nil {
			if _, err = tmp.Write(raw); err == nil {
				err = tmp.Sync()
			}
		}
		err = errors.Join(err, tmp.Close())
		if err == nil {
			err = os.Rename(tmpName, target)
		}
		if err != nil {
			_ = os.Remove(tmpName)
		}
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, errors.New("无法保存本机任务记录，未开始操作"))
		return "", false
	}
	return changeDigest(string(raw)), true
}

func (s *server) pendingChange() (pendingChange, string, error) {
	var rec pendingChange
	raw := s.volatileChange
	if s.profileDir == "" && len(raw) == 0 {
		return rec, "", nil
	}
	if s.profileDir != "" {
		path := s.changePath()
		info, err := os.Lstat(path)
		if errors.Is(err, os.ErrNotExist) {
			return rec, "", nil
		}
		if err != nil || !info.Mode().IsRegular() || info.Size() > 4096 {
			return rec, "", errors.New("本机任务记录无法读取")
		}
		raw, err = os.ReadFile(path)
		if err != nil {
			return rec, "", errors.New("本机任务记录无法读取")
		}
	}
	// A crash can leave a truncated marker. Treat it as unknown, never as
	// an empty queue, and let the user dismiss it after inspecting.
	if json.Unmarshal(raw, &rec) != nil || rec.Nonce == "" || changeNames[rec.Action] == "" {
		rec = pendingChange{}
	}
	return rec, changeDigest(string(raw)), nil
}

func (s *server) removeChangeFile() {
	if s.profileDir == "" {
		s.volatileChange = nil
		return
	}
	_ = os.Remove(s.changePath())
}

func (s *server) clearChange(receipt string) error {
	_, cur, err := s.pendingChange()
	if err != nil || cur == "" || cur != receipt {
		return errors.New("本机任务已变化，请重新检测")
	}
	if s.profileDir == "" {
		s.volatileChange = nil
		return nil
	}
	return os.Remove(s.changePath())
}

// Called inside handleConnect/handleInspect while holding the exclusive
// workflow slot. Clears a pending marker only when live probes unambiguously
// prove the expected end state on the exact same device and firmware.
func (s *server) autoClearCompletedChange(res *workflow.InspectResult) bool {
	if res == nil || (!res.WebOK && !res.SSH.Authenticated) {
		return false
	}
	old, receipt, err := s.pendingChange()
	if err != nil || receipt == "" || old.Nonce == "" {
		return false
	}
	now := observedIdentity(old.Nonce, res.Host, res)
	diff := func(a, b string) bool { return a != "" && b != "" && a != b }
	same := func(a, b string) bool { return a != "" && a == b }
	mismatch := res.SSH.HostKeyChanged || diff(old.Host, now.Host) || diff(old.Profile, now.Profile) || diff(old.Device, now.Device) || diff(old.HostKey, now.HostKey)
	if mismatch || !same(old.Host, now.Host) || !same(old.Profile, now.Profile) || !same(old.Firmware, now.Firmware) {
		return false
	}
	matched := same(old.Device, now.Device) || same(old.HostKey, now.HostKey)
	portClosed := func(port int) bool {
		seen := false
		for _, p := range res.Ports {
			if p.Port == port {
				if p.Open {
					return false
				}
				seen = true
			}
		}
		return seen
	}
	done := false
	switch old.Action {
	case "restore-full":
		restoreFullNoSerial := old.Device == "" || now.Device == ""
		done = (matched || restoreFullNoSerial) &&
			res.WebOK &&
			portClosed(22) && portClosed(23) && portClosed(9099) &&
			!res.SSH.Open && !res.SSH.Authenticated && !res.ZTEPlus.ConsoleOpen
	case "restore-standard":
		done = matched && res.SSH.Authenticated && !res.ZTEPlus.Installed && !res.ZTEPlus.ConsoleOpen &&
			(!res.ZTEPlus.PluginInfoKnown || res.ZTEPlus.PluginInfoRow < 0)
	case "telnet-off":
		done = matched && (res.WebOK || res.SSH.Authenticated) && portClosed(23)
	case "upgrade-lock":
		if matched && res.SSH.Authenticated && len(res.Switches) > 0 {
			done = true
			for _, sw := range res.Switches {
				if sw.Open || sw.Value != "0" {
					done = false
					break
				}
			}
		}
	}
	if !done {
		return false
	}
	return s.clearChange(receipt) == nil
}

// A successful HTTP response is acknowledged only after the client receives
// it. If the response was lost, only a new inspection offers the receipt.
// Closing a marker is local housekeeping and never calls workflow code.
func (s *server) handleCloseChange(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Receipt string `json:"receipt"`
	}
	if err := decodeJSON(r, &body); err != nil || body.Receipt == "" {
		writeError(w, http.StatusBadRequest, errors.New("缺少本机任务回执"))
		return
	}
	if !s.setRunning(true) {
		writeError(w, http.StatusConflict, errors.New("任务还在运行，请等待结束"))
		return
	}
	defer s.setRunning(false)
	_, receipt, err := s.pendingChange()
	if err != nil || receipt != body.Receipt {
		writeError(w, http.StatusConflict, errors.New("本机任务已变化，请重新检测"))
		return
	}
	if err = s.clearChange(receipt); err != nil {
		writeError(w, http.StatusInternalServerError, errors.New("无法清除本机记录，请重新检测"))
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func noManagementContact(res *workflow.InspectResult) bool {
	if res == nil || res.WebOK || res.SSH.Authenticated || len(res.Ports) == 0 {
		return false
	}
	for _, p := range res.Ports {
		if p.Open {
			return false
		}
	}
	return true
}

// Compare only verified, same-host, same-profile backups. A previous firmware
// is useful evidence of change, never a current baseline or a live port fact.
func backupForInspection(req workflow.Request, profile, firmware string, live *workflow.InspectResult) (*BackupEntry, bool) {
	if profile == "" {
		return nil, false
	}
	return verifiedBackup(req.WorkDir, req.HostOrDefault(), profile, strings.TrimSpace(firmware), live)
}

// Must run before PopulateInspectFromConfigBin. Local configuration is
// historical evidence and cannot prove that a port or service is live.
// Only genuine device/host-key mismatches or firmware changes return a view;
// same-device, same-firmware leftover markers and corrupt markers are cleared silently.
func (s *server) reviewChange(res *workflow.InspectResult, backup *BackupEntry, previous bool) *reconnectView {
	if res == nil || (!res.WebOK && !res.SSH.Authenticated) {
		return nil
	}
	old, receipt, err := s.pendingChange()
	if err != nil || (receipt != "" && old.Nonce == "") {
		s.removeChangeFile()
		old, receipt = pendingChange{}, ""
	}
	if receipt == "" && !previous && !res.SSH.HostKeyChanged {
		return nil
	}
	now := observedIdentity(old.Nonce, res.Host, res)
	diff := func(a, b string) bool { return a != "" && b != "" && a != b }
	changed := previous || diff(old.Firmware, now.Firmware)
	mismatch := res.SSH.HostKeyChanged || diff(old.Host, now.Host) || diff(old.Profile, now.Profile) || diff(old.Device, now.Device) || diff(old.HostKey, now.HostKey)
	if !mismatch && !changed {
		if receipt != "" {
			s.removeChangeFile()
		}
		return nil
	}
	v := &reconnectView{
		Pending: receipt != "",
		Receipt: receipt,
	}
	if mismatch {
		v.Title = "检测到设备变化"
		v.Identity = "设备地址、机型、标识或主机指纹不一致"
		if changed {
			v.Identity += " · 固件版本与此前记录不同"
		}
		v.Advice = "当前连接的路由器与上次记录不一致，请确认没有连错设备后再继续操作。"
	} else {
		v.Title = "检测到固件版本已更新"
		v.Identity = "固件版本与此前记录不同"
		if backup == nil {
			v.Advice = "路由器固件与此前备份不同，建议先保存一份新固件配置备份（旧备份会保留）。"
			v.Next = "backup"
		} else {
			v.Advice = "路由器固件与此前记录不同，当前固件已有已校验备份（旧备份会保留）。"
		}
	}
	switch {
	case mismatch:
		v.Steps = append(v.Steps, "旧备份不能作为当前设备的依据")
	case backup == nil || res.Firmware == "":
		v.Steps = append(v.Steps, "尚未保存当前固件的本机备份")
	case backup.CleanStock != nil && *backup.CleanStock:
		v.Steps = append(v.Steps, "当前固件已有已校验的原厂备份")
	default:
		v.Steps = append(v.Steps, "当前固件已有已校验的配置快照")
	}
	if res.SSH.HostKeyChanged {
		v.Steps = append(v.Steps, "SSH 主机指纹已变化")
	} else if res.SSH.Authenticated {
		v.Steps = append(v.Steps, "SSH 已登录")
	}
	for _, p := range res.Ports {
		if p.Port == workflow.TelnetPort && p.Open {
			v.Steps = append(v.Steps, "Telnet 端口当前已开启")
		}
	}
	panel := res.SSH.Authenticated && res.ZTEPlus.Installed
	switch {
	case panel && res.ZTEPlus.ConsoleOpen:
		v.Steps = append(v.Steps, "ZTEPlus 面板运行正常")
	case panel:
		v.Steps = append(v.Steps, "已发现 ZTEPlus 安装目录，面板端口暂未连通")
	case res.ZTEPlus.ConsoleOpen:
		v.Steps = append(v.Steps, "面板端口可达")
	}
	return v
}
