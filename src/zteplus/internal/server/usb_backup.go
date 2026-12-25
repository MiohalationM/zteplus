package server

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"

	"zteplus/internal/rpkghost"
	"zteplus/internal/usbstore"
)

const (
	usbBackupNamePrefix = "zteplus-backup-"
	usbBackupNameSuffix = ".json"
	usbBackupNameMaxLen = 128
)

var (
	// ErrUSBBackupSecretsUnsupported indicates a caller requested plaintext
	// secret export to USB, which is disallowed by ZTEPlus's secret-free backup policy.
	ErrUSBBackupSecretsUnsupported = errors.New("USB 备份遵循与面板导出一致的脱敏策略，不支持包含登录密码或访问令牌等敏感凭据")
	// ErrUSBBackupInvalidName indicates a USB backup filename failed strict validation.
	ErrUSBBackupInvalidName = errors.New("无效的 USB 备份文件名")
	// ErrUSBBackupNotFound indicates the requested USB backup file does not exist.
	ErrUSBBackupNotFound = errors.New("未找到该 USB 配置备份")
	// ErrUSBBackupTooLarge indicates a USB backup file exceeds the safe read limit.
	ErrUSBBackupTooLarge = errors.New("USB 备份文件超过安全大小上限")
)

// USBBackupEntry describes one panel configuration backup stored in
// <usb>/.zteplus/backups/.
type USBBackupEntry struct {
	Name      string `json:"name"`
	SizeBytes int64  `json:"size_bytes"`
	ModTime   string `json:"mod_time"`
}

// USBBackupStatus is returned by GET /api/v1/system/backup/usb.
type USBBackupStatus struct {
	Available  bool             `json:"available"`
	MountPoint string           `json:"mount_point,omitempty"`
	Items      []USBBackupEntry `json:"items"`
}

// ValidUSBBackupName checks that name matches ^zteplus-backup-[0-9A-Za-z._-]+\.json$
// and contains no path separators or parent-directory segments.
func ValidUSBBackupName(name string) bool {
	if len(name) <= len(usbBackupNamePrefix)+len(usbBackupNameSuffix) || len(name) > usbBackupNameMaxLen {
		return false
	}
	if !strings.HasPrefix(name, usbBackupNamePrefix) || !strings.HasSuffix(name, usbBackupNameSuffix) {
		return false
	}
	if strings.Contains(name, "..") || strings.ContainsAny(name, "/\\") {
		return false
	}
	mid := name[len(usbBackupNamePrefix) : len(name)-len(usbBackupNameSuffix)]
	for i := 0; i < len(mid); i++ {
		c := mid[i]
		ok := (c >= '0' && c <= '9') ||
			(c >= 'A' && c <= 'Z') ||
			(c >= 'a' && c <= 'z') ||
			c == '.' || c == '_' || c == '-'
		if !ok {
			return false
		}
	}
	return true
}

type usbBackupBackend interface {
	USBBackupStatus() (USBBackupStatus, error)
	ListUSBBackups() ([]USBBackupEntry, error)
	SyncBackupToUSB(ctx context.Context, includeSecrets bool) (USBBackupEntry, error)
	ReadUSBBackup(name string) ([]byte, error)
	DeleteUSBBackup(name string) error
}

func writeUSBBackupError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, ErrUSBBackupInvalidName):
		writeError(w, http.StatusBadRequest, "invalid_name", err.Error())
	case errors.Is(err, ErrUSBBackupSecretsUnsupported):
		writeError(w, http.StatusBadRequest, "secrets_unsupported", err.Error())
	case errors.Is(err, ErrUSBBackupNotFound), errors.Is(err, os.ErrNotExist):
		writeError(w, http.StatusNotFound, "not_found", ErrUSBBackupNotFound.Error())
	case errors.Is(err, ErrUSBBackupTooLarge):
		writeError(w, http.StatusRequestEntityTooLarge, "backup_too_large", err.Error())
	case errors.Is(err, rpkghost.ErrUSBUnavailable):
		writeError(w, http.StatusConflict, "usb_unavailable", err.Error())
	case errors.Is(err, usbstore.ErrInsufficientSpace):
		writeError(w, http.StatusConflict, "usb_insufficient_space", err.Error())
	case errors.Is(err, rpkghost.ErrUSBIntegrity):
		writeError(w, http.StatusConflict, "usb_integrity", err.Error())
	default:
		writeError(w, http.StatusBadRequest, "usb_backup_failed", err.Error())
	}
}

func (s *Server) handleUSBBackupList(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	be, ok := s.be.(usbBackupBackend)
	if !ok {
		writeJSON(w, http.StatusOK, USBBackupStatus{
			Available: false,
			Items:     []USBBackupEntry{},
		})
		return
	}
	st, err := be.USBBackupStatus()
	if err != nil {
		if errors.Is(err, rpkghost.ErrUSBUnavailable) {
			writeJSON(w, http.StatusOK, USBBackupStatus{
				Available: false,
				Items:     []USBBackupEntry{},
			})
			return
		}
		writeUSBBackupError(w, err)
		return
	}
	if st.Items == nil {
		st.Items = []USBBackupEntry{}
	}
	writeJSON(w, http.StatusOK, st)
}

func (s *Server) handleUSBBackupSync(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	be, ok := s.be.(usbBackupBackend)
	if !ok {
		writeError(w, http.StatusNotImplemented, "not_supported", "当前环境不支持同步配置备份到 USB")
		return
	}
	if !s.backupGate.TryLock() {
		writeError(w, http.StatusConflict, "backup_busy", "已有备份或恢复任务正在进行")
		return
	}
	defer s.backupGate.Unlock()
	var req struct {
		IncludeSecrets bool `json:"include_secrets"`
	}
	if !decodeOptionalJSON(w, r, &req, 4096) {
		return
	}
	item, err := be.SyncBackupToUSB(r.Context(), req.IncludeSecrets)
	if err != nil {
		writeUSBBackupError(w, err)
		return
	}
	items, err := be.ListUSBBackups()
	if err != nil || items == nil {
		items = []USBBackupEntry{item}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"item":  item,
		"items": items,
	})
}

func (s *Server) handleUSBBackupDownload(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	be, ok := s.be.(usbBackupBackend)
	if !ok {
		writeError(w, http.StatusNotImplemented, "not_supported", "当前环境不支持读取 USB 配置备份")
		return
	}
	name := r.PathValue("name")
	if !ValidUSBBackupName(name) {
		writeError(w, http.StatusBadRequest, "invalid_name", ErrUSBBackupInvalidName.Error())
		return
	}
	data, err := be.ReadUSBBackup(name)
	if err != nil {
		writeUSBBackupError(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, name))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}

func (s *Server) handleUSBBackupDelete(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	be, ok := s.be.(usbBackupBackend)
	if !ok {
		writeError(w, http.StatusNotImplemented, "not_supported", "当前环境不支持删除 USB 配置备份")
		return
	}
	name := r.PathValue("name")
	if !ValidUSBBackupName(name) {
		writeError(w, http.StatusBadRequest, "invalid_name", ErrUSBBackupInvalidName.Error())
		return
	}
	if !s.backupGate.TryLock() {
		writeError(w, http.StatusConflict, "backup_busy", "已有备份或恢复任务正在进行")
		return
	}
	defer s.backupGate.Unlock()
	if err := be.DeleteUSBBackup(name); err != nil {
		writeUSBBackupError(w, err)
		return
	}
	items, err := be.ListUSBBackups()
	if err != nil || items == nil {
		items = []USBBackupEntry{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":    true,
		"items": items,
	})
}
