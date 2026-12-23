package localui

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"time"

	"zteplus-companion/core/workflow"
	"zteplus-companion/core/ztecfg"
)

// savedProfile is persisted on disk as <profileDir>/profile.json (0600).
// The router password is always encrypted via protectSecret (Windows DPAPI on
// Windows, AES-256-GCM with a 0600 key file elsewhere) and never stored in
// plaintext.
type savedProfile struct {
	Host              string            `json:"host"`
	ProfileID         string            `json:"profile_id,omitempty"`
	WorkDir           string            `json:"work_dir,omitempty"`
	SSHKeyPath        string            `json:"ssh_key_path,omitempty"`
	SSHHostKey        string            `json:"ssh_host_key,omitempty"`
	SSHHostKeys       map[string]string `json:"ssh_host_keys,omitempty"`
	Dropbear          string            `json:"dropbear,omitempty"`
	MirrorMode        string            `json:"mirror_mode,omitempty"`
	MirrorPrefix      string            `json:"mirror_prefix,omitempty"`
	RememberPassword  bool              `json:"remember_password"`
	AutoBackup        bool              `json:"auto_backup"`
	AutoCheckUpdate   *bool             `json:"auto_check_update,omitempty"`
	ProtectedPassword string            `json:"protected_password,omitempty"`
	LastBackupDir     string            `json:"last_backup_dir,omitempty"`
	LastBackupAt      string            `json:"last_backup_at,omitempty"`
	UpdatedAt         string            `json:"updated_at,omitempty"`
}

func (p savedProfile) autoCheckUpdateEnabled() bool {
	if p.AutoCheckUpdate == nil {
		return true
	}
	return *p.AutoCheckUpdate
}

func (p *savedProfile) hostKeyFor(host string) string {
	h := strings.TrimSpace(host)
	if h == "" {
		h = strings.TrimSpace(p.Host)
	}
	if h == "" {
		h = "192.168.5.1"
	}
	if p.SSHHostKeys != nil {
		if fp := strings.TrimSpace(p.SSHHostKeys[h]); fp != "" {
			return fp
		}
	}
	if strings.TrimSpace(p.Host) == "" || strings.EqualFold(strings.TrimSpace(p.Host), h) {
		return strings.TrimSpace(p.SSHHostKey)
	}
	return ""
}

func (p *savedProfile) setHostKey(host, fingerprint string) {
	h := strings.TrimSpace(host)
	if h == "" {
		h = strings.TrimSpace(p.Host)
	}
	if h == "" {
		h = "192.168.5.1"
	}
	fp := strings.TrimSpace(fingerprint)
	if fp == "" {
		p.clearHostKey(h)
		return
	}
	if p.SSHHostKeys == nil {
		p.SSHHostKeys = map[string]string{}
	}
	p.SSHHostKeys[h] = fp
	if strings.TrimSpace(p.Host) == "" || strings.EqualFold(strings.TrimSpace(p.Host), h) {
		p.SSHHostKey = fp
	}
}

func (p *savedProfile) clearHostKey(host string) {
	h := strings.TrimSpace(host)
	if h == "" {
		h = strings.TrimSpace(p.Host)
	}
	if h == "" {
		h = "192.168.5.1"
	}
	if p.SSHHostKeys != nil {
		delete(p.SSHHostKeys, h)
	}
	if strings.TrimSpace(p.Host) == "" || strings.EqualFold(strings.TrimSpace(p.Host), h) {
		p.SSHHostKey = ""
	}
}

// profileView is the secret-free state returned by GET /api/profile.
// Red line 6: plaintext passwords never leave the local Go process.
type profileView struct {
	Host             string `json:"host"`
	ProfileID        string `json:"profile_id"`
	ActiveProfileID  string `json:"active_profile_id,omitempty"`
	ProfilePinned    bool   `json:"profile_pinned"`
	WorkDir          string `json:"work_dir"`
	EffectiveWorkDir string `json:"effective_work_dir"`
	ProfileDir       string `json:"profile_dir"`
	LegacyWorkDir    string `json:"legacy_work_dir,omitempty"`
	Platform         string `json:"platform"`
	StorageMode      string `json:"storage_mode"`
	SSHKeyPath       string `json:"ssh_key_path"`
	SSHHostKey       string `json:"ssh_host_key,omitempty"`
	Dropbear         string `json:"dropbear"`
	MirrorMode       string `json:"mirror_mode,omitempty"`
	MirrorPrefix     string `json:"mirror_prefix,omitempty"`
	HasSavedProfile  bool   `json:"has_saved_profile"`
	RememberPassword bool   `json:"remember_password"`
	HasSavedPassword bool   `json:"has_saved_password"`
	AutoBackup       bool   `json:"auto_backup"`
	AutoCheckUpdate  bool   `json:"auto_check_update"`
	LastBackupDir    string `json:"last_backup_dir,omitempty"`
	LastBackupAt     string `json:"last_backup_at,omitempty"`
}

// SavedCredentials holds the decrypted companion profile defaults loaded from
// <profileDir>/profile.json for local CLI / MCP workflows. Callers must never
// log or return WebPassword.
type SavedCredentials struct {
	Host        string
	ProfileID   string
	WebPassword string
	WorkDir     string
	SSHKeyPath  string
	SSHHostKey  string
	Dropbear    string
}

const dataDirNoticeName = "重要-备份与密钥请勿随意删除.txt"

const dataDirNoticeContent = "ZTEPlus 本机备份与 SSH 密钥目录（请勿随意删除）\r\n" +
	"==============================================\r\n\r\n" +
	"本目录与 ZTEPlus-Tool 软件本体相互独立，专门用于保存路由器关键恢复与登录文件：\r\n" +
	"  - backups/  原厂配置冷备（config.bin），用于将路由器恢复为原厂配置。\r\n" +
	"  - keys/     本机专属 SSH 私钥（zteplus_ed25519），用于登录路由器、管理与还原。\r\n\r\n" +
	"常见问题：\r\n" +
	"1. 删除、移动或更新 ZTEPlus-Tool 程序会影响这里的文件吗？\r\n" +
	"   不会。软件本体不含你的备份与密钥，可放心替换或删除程序文件。\r\n\r\n" +
	"2. 什么时候可以删除本目录？\r\n" +
	"   仅在你已确认通过工具将路由器「彻底恢复原厂」（卸载面板并关闭 SSH），\r\n" +
	"   且不再需要原厂 config.bin 冷备时，才建议删除本目录。\r\n\r\n" +
	"3. 已记住的路由器原厂管理员密码存在哪里？\r\n" +
	"   未存放在本目录；路由器密码使用本机系统加密（Windows DPAPI 或 AES-256-GCM）保存在\r\n" +
	"   独立的应用配置目录中，随时可在工具界面点击「清除已存密码」移除。\r\n"

// EnsureDataDirNotice writes a one-time Chinese safeguard note inside dir so
// users browsing Documents/ZTEPlus immediately know why backups/ and keys/ exist.
func EnsureDataDirNotice(dir string) {
	if strings.TrimSpace(dir) == "" {
		return
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return
	}
	noticePath := filepath.Join(dir, dataDirNoticeName)
	if _, err := os.Stat(noticePath); err == nil {
		return
	}
	_ = os.WriteFile(noticePath, []byte(dataDirNoticeContent), 0o600)
}

func defaultProfile() savedProfile {
	return savedProfile{
		Host:             "192.168.5.1",
		RememberPassword: true,
		AutoBackup:       true,
	}
}

func profileFilePath(dir string) string {
	return filepath.Join(dir, "profile.json")
}

// loadSavedProfileWithLegacy loads profile.json from profileDir; if absent, it
// checks legacyDir (~/.zteplus-companion) and returns migrated=true so callers
// can save a copy into profileDir without modifying or deleting legacy files.
func loadSavedProfileWithLegacy(profileDir, legacyDir string) (savedProfile, string, bool) {
	if profileDir != "" {
		if _, err := os.Stat(profileFilePath(profileDir)); err == nil {
			p, pw := loadSavedProfile(profileDir)
			return p, pw, false
		}
	}
	if legacyDir != "" && !strings.EqualFold(filepath.Clean(legacyDir), filepath.Clean(profileDir)) {
		if _, err := os.Stat(profileFilePath(legacyDir)); err == nil {
			p, pw := loadSavedProfile(legacyDir)
			return p, pw, true
		}
	}
	return defaultProfile(), "", false
}

// dirHasArtifacts reports whether dir/backups or dir/keys contains at least one entry.
func dirHasArtifacts(dir string) bool {
	if strings.TrimSpace(dir) == "" {
		return false
	}
	for _, sub := range []string{"backups", "keys"} {
		entries, err := os.ReadDir(filepath.Join(dir, sub))
		if err == nil && len(entries) > 0 {
			return true
		}
	}
	return false
}

func loadSavedProfile(dir string) (savedProfile, string) {
	p := defaultProfile()
	if dir == "" {
		return p, ""
	}
	raw, err := os.ReadFile(profileFilePath(dir))
	if err != nil {
		return p, ""
	}
	if err := json.Unmarshal(raw, &p); err != nil {
		return defaultProfile(), ""
	}
	if strings.TrimSpace(p.Host) == "" {
		p.Host = "192.168.5.1"
	}
	if !p.RememberPassword || p.ProtectedPassword == "" {
		return p, ""
	}
	pw, err := unprotectSecret(dir, p.ProtectedPassword)
	if err != nil {
		// Corrupted or different-user vault blob: drop it gracefully so the
		// user is prompted to re-enter their password.
		p.ProtectedPassword = ""
		return p, ""
	}
	return p, pw
}

func saveProfileToDisk(dir string, p savedProfile, plaintextPassword string) error {
	if dir == "" {
		return nil
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if strings.TrimSpace(p.Host) == "" {
		p.Host = "192.168.5.1"
	}
	if p.RememberPassword && plaintextPassword != "" {
		sealed, err := protectSecret(dir, plaintextPassword)
		if err != nil {
			return err
		}
		p.ProtectedPassword = sealed
	} else {
		p.ProtectedPassword = ""
	}
	p.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	data, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	tmp := profileFilePath(dir) + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, profileFilePath(dir)); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

// findExistingVerifiedBackup checks whether <workDir>/backups already contains
// at least one verified cold backup for host so auto-backup on connect saves
// a fresh backup on first connection without spamming duplicates on every launch.
func findExistingVerifiedBackup(workDir, host string) (dir string, createdAt string, ok bool) {
	return findExistingVerifiedBackupForProfile(workDir, host, "")
}

// findExistingVerifiedBackupForProfile is findExistingVerifiedBackup filtered by
// device profile ID when wantProfile is known (non-empty and not "auto"), preventing
// cross-model backup collisions when two router models share the default 192.168.5.1 IP.
func findExistingVerifiedBackupForProfile(workDir, host, wantProfile string) (dir string, createdAt string, ok bool) {
	b, _ := verifiedBackup(workDir, host, wantProfile, "")
	if b == nil {
		return "", "", false
	}
	return filepath.Dir(b.ConfigBinPath), b.CreatedAt, true
}

// Keep the existing container and profile checks for reconnect. A matching
// digest for a different firmware is evidence of a change, not a baseline.
func verifiedBackup(workDir, host, wantProfile, firmware string, live ...*workflow.InspectResult) (*BackupEntry, bool) {
	wd := DefaultWorkDir(workDir)
	bdir := filepath.Join(wd, "backups")
	entries, err := os.ReadDir(bdir)
	if err != nil {
		return nil, false
	}
	previous := false
	wantHost := strings.TrimSpace(host)
	filterProfile := strings.TrimSpace(wantProfile)
	if strings.EqualFold(filterProfile, "auto") {
		filterProfile = ""
	}
	for i := len(entries) - 1; i >= 0; i-- {
		e := entries[i]
		if !e.IsDir() {
			continue
		}
		cand := filepath.Join(bdir, e.Name())
		cfgPath := filepath.Join(cand, "config.bin")
		m, blob, err := workflow.VerifiedBackupConfig(cand)
		if err != nil {
			continue
		}
		if len(live) > 0 && (firmware == "" || !m.MatchesInspection(live[0])) {
			continue
		}
		if len(live) == 0 && wantHost != "" && (m.Host != "" || firmware != "") && !strings.EqualFold(m.Host, wantHost) {
			continue
		}
		if filterProfile != "" {
			candProf := strings.TrimSpace(m.ProfileID)
			if strings.EqualFold(candProf, "auto") {
				candProf = ""
			}
			if candProf == "" {
				devProf, _ := deviceJSONHints(cand)
				candProf = devProf
			}
			// Verify against XML DevInfo hints and the container key so:
			// 1) legacy manifests mislabelled as be5100 cannot collide with SR7410 backups, and
			// 2) sibling models sharing a Type-4 key (e.g. be5100 and sr7310) stay isolated.
			if len(blob) > 72 {
				if c, decErr := ztecfg.DecodeAuto(blob); decErr == nil {
					if matched, ok, _ := workflow.ResolveContainerProfile(candProf, c); ok {
						candProf = matched.ID
					} else {
						candProf = ""
					}
				}
			}
			if candProf == "" || !strings.EqualFold(candProf, filterProfile) {
				continue
			}
		}
		var digest string
		for _, file := range m.Files {
			if file.Path == "config.bin" {
				digest = file.SHA256
				break
			}
		}
		if digest == "" {
			continue
		}
		if firmware != "" && !strings.EqualFold(strings.TrimSpace(m.Firmware), firmware) {
			previous = previous || strings.TrimSpace(m.Firmware) != ""
			continue
		}
		ts := ""
		if !m.CreatedAt.IsZero() {
			ts = m.CreatedAt.Format(time.RFC3339)
		}
		return &BackupEntry{ConfigBinPath: cfgPath, CreatedAt: ts, CleanStock: m.CleanStock, Verified: true, SHA256: digest, Firmware: m.Firmware, FirmwareRecorded: strings.TrimSpace(m.Firmware) != ""}, false
	}
	return nil, previous
}
