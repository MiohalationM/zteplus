package stocktune

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
)

const (
	// AttestationFilename is written exclusively by ZTEPlus-Tool over SSH.
	AttestationFilename = "stock-tuning-attestation.json"
	// JournalFilename persists first-recorded stock baselines + recent audit entries.
	JournalFilename = "stock-tuning-journal.json"
)

// AttestationPath returns the path of the attestation file inside configDir.
func AttestationPath(configDir string) string {
	return filepath.Join(configDir, AttestationFilename)
}

// ReadLiveFirmware reads ONLY the live stock firmware version from
// /proc/zte/verinfo/softVersion. It returns "" when unavailable.
func ReadLiveFirmware(fs FS) string {
	if fs != nil {
		if b, err := fs.ReadFile("/proc/zte/verinfo/softVersion"); err == nil {
			if s := strings.TrimSpace(string(b)); s != "" {
				return s
			}
		}
	}
	return ""
}

// ReadCurrentFirmware reads the live stock firmware version from
// /proc/zte/verinfo/softVersion, falling back to fallback ONLY when the caller
// explicitly supplies one (never used by production write gates).
func ReadCurrentFirmware(fs FS, fallback string) string {
	if live := ReadLiveFirmware(fs); live != "" {
		return live
	}
	return strings.TrimSpace(fallback)
}

// CheckAttestation loads and validates stock-tuning-attestation.json against
// the live firmware version. Any firmware change automatically invalidates
// Level 3 until ZTEPlus-Tool verifies a fresh cold backup for the new firmware.
func CheckAttestation(fs FS, configDir, fallbackFirmware string) AttestationStatus {
	curFW := ReadCurrentFirmware(fs, fallbackFirmware)
	st := AttestationStatus{
		CurrentFirmware: curFW,
	}
	if fs == nil {
		fs = OSFS{}
	}
	raw, err := fs.ReadFile(AttestationPath(configDir))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			st.Reason = "尚未经 ZTEPlus 工具箱校验原厂冷备并签发解锁凭证"
		} else {
			st.Reason = "无法读取原厂调优解锁凭证: " + err.Error()
		}
		return st
	}
	var att Attestation
	if err := json.Unmarshal(raw, &att); err != nil {
		st.Present = true
		st.Reason = "原厂调优解锁凭证格式已损坏，请使用 ZTEPlus 工具箱重新校验解锁"
		return st
	}

	st.Present = true
	st.AttestedBy = strings.TrimSpace(att.AttestedBy)
	st.AttestedAt = strings.TrimSpace(att.AttestedAt)
	st.ProfileID = strings.TrimSpace(att.ProfileID)
	st.AttestedFirmware = strings.TrimSpace(att.Firmware)
	st.CleanStock = att.CleanStock
	st.ExternalExported = att.ExternalExported
	st.SSHVerified = att.SSHVerified

	sha := strings.ToLower(strings.TrimSpace(att.BackupSHA256))
	if len(sha) >= 12 {
		st.BackupSHA256 = sha[:12]
	}

	if att.SchemaVersion != 1 {
		st.Reason = "不支持的解锁凭证版本，请升级 ZTEPlus 工具箱后重新校验"
		return st
	}
	if len(sha) != 64 {
		st.Reason = "解锁凭证缺少有效的 64 位冷备 SHA-256 校验值"
		return st
	}
	if _, err := hex.DecodeString(sha); err != nil {
		st.Reason = "解锁凭证冷备 SHA-256 格式无效"
		return st
	}
	if !att.SSHVerified {
		st.Reason = "解锁前未通过独立 SSH 救援通道体检"
		return st
	}
	if strings.Contains(strings.ToLower(st.AttestedBy), "android") && !att.ExternalExported {
		st.Reason = "Android 端解锁前必须先将原厂冷备导出至外部存储，防止卸载清空备份"
		return st
	}
	if st.AttestedFirmware == "" {
		st.Reason = "解锁凭证缺少绑定的固件版本号"
		return st
	}
	if curFW == "" {
		st.FirmwareMatch = false
		st.Reason = "无法读取当前运行固件版本号，已自动锁定高级调优"
		return st
	}
	if !strings.EqualFold(curFW, st.AttestedFirmware) {
		st.FirmwareMatch = false
		st.Reason = "检测到固件版本已变更（凭证绑定 " + st.AttestedFirmware + "，当前 " + curFW + "），已自动锁定高级调优，请使用 ZTEPlus 工具箱重新冷备新版固件后再解锁"
		return st
	}
	st.FirmwareMatch = true
	st.Valid = true
	return st
}
