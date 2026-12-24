package server

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
)

const (
	backupPlainHeader = "ZTEP0"
	backupHeader      = "ZTEP1"
	maxBackup         = 14 << 20
	// MaxBackupLocalAdBytes bounds raw gzipped local adblock payloads embedded in
	// portable JSON exports so base64 (+33.3%) stays safely inside maxBackup (14 MiB)
	// and the outer HTTP/Web UI 20 MiB upload ceiling across Standard/Pro/Ultra tiers.
	MaxBackupLocalAdBytes = 10 << 20

	// MaxSnapshots and MaxSnapshotsBytes bound built-in router snapshots on Standard JFFS2 flash.
	MaxSnapshots      = 5
	MaxSnapshotsBytes = 512 << 10
)

// ErrSnapshotNotFound is returned when a requested snapshot ID does not exist.
var ErrSnapshotNotFound = errors.New("未找到该配置快照")

type BackupRequest struct {
	Action   string `json:"action"`
	Password string `json:"password"`
	Data     []byte `json:"data,omitempty"`
	Confirm  string `json:"confirm,omitempty"`
	ClientIP string `json:"-"`
}

type BackupResult struct {
	Routing          string `json:"routing,omitempty"`
	SiteCount        int    `json:"site_count"`
	Automatic        bool   `json:"automatic"`
	Encrypted        bool   `json:"encrypted"`
	ProxyEnabled     *bool  `json:"proxy_enabled,omitempty"`
	ProxyMode        string `json:"proxy_mode,omitempty"`
	DNSEnabled       *bool  `json:"dns_enabled,omitempty"`
	AdblockEnabled   *bool  `json:"adblock_enabled,omitempty"`
	IPv6Rules        int    `json:"ipv6_rules,omitempty"`
	SideStoreEnabled *bool  `json:"sidestore_enabled,omitempty"`
	PluginRecipes    int    `json:"plugin_recipes,omitempty"`
	Data             []byte `json:"data,omitempty"`
	Confirm          string `json:"confirm,omitempty"`
	Created          string `json:"created,omitempty"`
	Devices          int    `json:"devices"`
	Paused           int    `json:"paused"`
	Sources          int    `json:"sources"`
	Lists            int    `json:"lists"`
	Rules            int    `json:"rules"`
	Chains           int    `json:"chains"`
	WOL              int    `json:"wol"`
}

func backupCipher(password string, salt []byte) (cipher.AEAD, error) {
	if len(password) == 0 {
		return nil, errors.New("备份口令不能为空")
	}
	if len(password) > 512 {
		return nil, errors.New("备份口令不能超过 512 字节")
	}
	key, err := pbkdf2.Key(sha256.New, password, salt, 600000, 32)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCMWithRandomNonce(block)
}

func (r BackupRequest) Seal(settings any) (BackupResult, error) {
	data, err := json.Marshal(settings)
	if err != nil {
		return BackupResult{}, err
	}
	if len(data) > maxBackup-64 {
		return BackupResult{}, errors.New("备份超过 14 MiB，请精简本地订阅或过滤列表")
	}
	if r.Password == "" {
		sum := sha256.Sum256(data)
		out := make([]byte, 0, len(backupPlainHeader)+len(sum)+len(data))
		out = append(out, backupPlainHeader...)
		out = append(out, sum[:]...)
		out = append(out, data...)
		return BackupResult{Data: out, Encrypted: false}, nil
	}
	header := make([]byte, len(backupHeader)+16)
	copy(header, backupHeader)
	salt := header[len(backupHeader):]
	rand.Read(salt)
	box, err := backupCipher(r.Password, salt)
	if err != nil {
		return BackupResult{}, err
	}
	return BackupResult{Data: box.Seal(header, nil, data, header), Encrypted: true}, nil
}

func (r BackupRequest) Open(settings any) error {
	if len(r.Data) > maxBackup || len(r.Data) < len(backupPlainHeader) {
		return errors.New("备份格式或版本不支持")
	}
	switch string(r.Data[:len(backupPlainHeader)]) {
	case backupPlainHeader:
		const plainHeaderLen = len(backupPlainHeader) + sha256.Size // 5 + 32 = 37
		if len(r.Data) < plainHeaderLen || len(r.Data) > maxBackup {
			return errors.New("备份格式或版本不支持")
		}
		wantSum := r.Data[len(backupPlainHeader):plainHeaderLen]
		payload := r.Data[plainHeaderLen:]
		gotSum := sha256.Sum256(payload)
		if !bytes.Equal(wantSum, gotSum[:]) || json.Unmarshal(payload, settings) != nil {
			return errors.New("备份文件校验失败或已损坏")
		}
		return nil
	case backupHeader:
		n := len(backupHeader) + 16
		if len(r.Data) < n+28 || len(r.Data) > maxBackup {
			return errors.New("备份格式或版本不支持")
		}
		if r.Password == "" {
			return errors.New("该备份已加密，请输入备份口令")
		}
		header := r.Data[:n]
		box, err := backupCipher(r.Password, header[len(backupHeader):])
		if err != nil {
			return err
		}
		data, err := box.Open(nil, nil, r.Data[n:], header)
		if err != nil || json.Unmarshal(data, settings) != nil {
			return errors.New("口令错误或备份文件损坏")
		}
		return nil
	default:
		return errors.New("备份格式或版本不支持")
	}
}

type backupBackend interface {
	Backup(context.Context, BackupRequest) (BackupResult, error)
}

func (s *Server) handleBackup(w http.ResponseWriter, r *http.Request) {
	be, ok := s.be.(backupBackend)
	if !ok {
		writeError(w, 400, "backup_failed", "模拟环境不支持配置备份")
		return
	}
	if !s.backupGate.TryLock() {
		writeError(w, 409, "backup_busy", "已有备份任务正在进行")
		return
	}
	defer s.backupGate.Unlock()
	var req BackupRequest
	if !decodeJSON(w, r, &req, 20<<20) {
		return
	}
	req.ClientIP = clientIP(r)
	resp, err := be.Backup(r.Context(), req)
	if err != nil {
		writeError(w, 400, "backup_failed", err.Error())
		return
	}
	writeJSON(w, 200, resp)
	if req.Action == "restore" && s.cfg.Restart != nil {
		_ = http.NewResponseController(w).Flush()
		s.cfg.Restart()
	}
}

// ---- Built-in Router Configuration Snapshots ----

// ConfigSnapshot describes one gzip-compressed router configuration snapshot stored on flash.
type ConfigSnapshot struct {
	ID               string `json:"id"`
	Name             string `json:"name"`
	Note             string `json:"note,omitempty"`
	Source           string `json:"source"` // manual | ai | auto
	Pinned           bool   `json:"pinned"`
	CreatedAt        string `json:"created_at"`
	SizeBytes        int64  `json:"size_bytes"`
	SHA256           string `json:"sha256"`
	Version          string `json:"version,omitempty"`
	Routing          string `json:"routing,omitempty"`
	ProxyMode        string `json:"proxy_mode,omitempty"`
	ProxyEnabled     *bool  `json:"proxy_enabled,omitempty"`
	DNSEnabled       *bool  `json:"dns_enabled,omitempty"`
	AdblockEnabled   *bool  `json:"adblock_enabled,omitempty"`
	SideStoreEnabled *bool  `json:"sidestore_enabled,omitempty"`
	Devices          int    `json:"devices"`
	Sources          int    `json:"sources"`
	Lists            int    `json:"lists"`
	Rules            int    `json:"rules"`
	Chains           int    `json:"chains"`
	WOL              int    `json:"wol"`
	IPv6Rules        int    `json:"ipv6_rules"`
}

// SnapshotListResult is returned by GET /api/v1/system/snapshots and MCP config_backups_list.
type SnapshotListResult struct {
	Snapshots   []ConfigSnapshot `json:"snapshots"`
	Count       int              `json:"count"`
	MaxCount    int              `json:"max_count"`
	TotalBytes  int64            `json:"total_bytes"`
	MaxBytes    int64            `json:"max_bytes"`
	HasBaseline bool             `json:"has_baseline"`
}

// SnapshotCreateRequest creates a new built-in router configuration snapshot.
type SnapshotCreateRequest struct {
	Name   string `json:"name,omitempty"`
	Note   string `json:"note,omitempty"`
	Source string `json:"source,omitempty"` // manual | ai | auto
	Pinned bool   `json:"pinned,omitempty"`
	Pin    *bool  `json:"pin,omitempty"`
}

// SnapshotPinRequest toggles the pinned/locked state of a snapshot.
type SnapshotPinRequest struct {
	Pinned *bool `json:"pinned,omitempty"`
	Pin    *bool `json:"pin,omitempty"`
}

// SnapshotPreviewResult validates a snapshot and returns human-readable diffs against live config.
type SnapshotPreviewResult struct {
	Snapshot ConfigSnapshot `json:"snapshot"`
	Summary  BackupResult   `json:"summary"`
	Changes  []string       `json:"changes"`
	Valid    bool           `json:"valid"`
}

// SnapshotRestoreResult reports an in-process hot-reloaded snapshot restore.
type SnapshotRestoreResult struct {
	Snapshot  ConfigSnapshot `json:"snapshot"`
	Summary   BackupResult   `json:"summary"`
	Changes   []string       `json:"changes"`
	Warnings  []string       `json:"warnings,omitempty"`
	Restored  bool           `json:"restored"`
	Restarted bool           `json:"restarted"`
}

type snapshotBackend interface {
	ListSnapshots() (SnapshotListResult, error)
	CreateSnapshot(ctx context.Context, req SnapshotCreateRequest) (ConfigSnapshot, error)
	PreviewSnapshot(ctx context.Context, id, clientIP string) (SnapshotPreviewResult, error)
	RestoreSnapshot(ctx context.Context, id, clientIP string) (SnapshotRestoreResult, error)
	PinSnapshot(id string, pinned bool) (ConfigSnapshot, error)
	DeleteSnapshot(id string, force bool) error
	ExportSnapshot(id, password string) (BackupResult, ConfigSnapshot, error)
}

func decodeOptionalJSON(w http.ResponseWriter, r *http.Request, v any, maxBytes int64) bool {
	if r.Body == nil {
		return true
	}
	if maxBytes <= 0 {
		maxBytes = 1 << 20
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxBytes)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		if errors.Is(err, io.EOF) {
			return true
		}
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return false
	}
	return true
}

func writeSnapshotError(w http.ResponseWriter, err error) {
	if errors.Is(err, ErrSnapshotNotFound) {
		writeError(w, http.StatusNotFound, "snapshot_not_found", err.Error())
		return
	}
	writeError(w, http.StatusBadRequest, "snapshot_failed", err.Error())
}

func (s *Server) handleSnapshotsList(w http.ResponseWriter, r *http.Request) {
	be, ok := s.be.(snapshotBackend)
	if !ok {
		writeJSON(w, http.StatusOK, SnapshotListResult{
			Snapshots: []ConfigSnapshot{},
			MaxCount:  MaxSnapshots,
			MaxBytes:  MaxSnapshotsBytes,
		})
		return
	}
	res, err := be.ListSnapshots()
	if err != nil {
		writeSnapshotError(w, err)
		return
	}
	if res.Snapshots == nil {
		res.Snapshots = []ConfigSnapshot{}
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleSnapshotCreate(w http.ResponseWriter, r *http.Request) {
	be, ok := s.be.(snapshotBackend)
	if !ok {
		writeError(w, http.StatusBadRequest, "snapshot_unsupported", "当前环境不支持配置快照")
		return
	}
	var req SnapshotCreateRequest
	if !decodeOptionalJSON(w, r, &req, 16384) {
		return
	}
	if req.Pin != nil && !req.Pinned {
		req.Pinned = *req.Pin
	}
	if strings.TrimSpace(req.Source) == "" {
		req.Source = "manual"
	}
	snap, err := be.CreateSnapshot(r.Context(), req)
	if err != nil {
		writeSnapshotError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, snap)
}

func (s *Server) handleSnapshotPreview(w http.ResponseWriter, r *http.Request) {
	be, ok := s.be.(snapshotBackend)
	if !ok {
		writeError(w, http.StatusBadRequest, "snapshot_unsupported", "当前环境不支持配置快照")
		return
	}
	res, err := be.PreviewSnapshot(r.Context(), r.PathValue("id"), clientIP(r))
	if err != nil {
		writeSnapshotError(w, err)
		return
	}
	if res.Changes == nil {
		res.Changes = []string{}
	}
	writeJSON(w, http.StatusOK, res)
}

type aiRestoreKey struct{}

// IsAIRestore distinguishes the internal AI handler from a panel request.
func IsAIRestore(ctx context.Context) bool {
	return ctx.Value(aiRestoreKey{}) == true
}

func (s *Server) handleSnapshotRestore(w http.ResponseWriter, r *http.Request) {
	be, ok := s.be.(snapshotBackend)
	if !ok {
		writeError(w, http.StatusBadRequest, "snapshot_unsupported", "当前环境不支持配置快照")
		return
	}
	if !s.backupGate.TryLock() {
		writeError(w, http.StatusConflict, "backup_busy", "已有备份或恢复任务正在进行")
		return
	}
	defer s.backupGate.Unlock()
	res, err := be.RestoreSnapshot(r.Context(), r.PathValue("id"), clientIP(r))
	if err != nil {
		writeSnapshotError(w, err)
		return
	}
	if res.Changes == nil {
		res.Changes = []string{}
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleSnapshotPin(w http.ResponseWriter, r *http.Request) {
	be, ok := s.be.(snapshotBackend)
	if !ok {
		writeError(w, http.StatusBadRequest, "snapshot_unsupported", "当前环境不支持配置快照")
		return
	}
	var req SnapshotPinRequest
	if !decodeOptionalJSON(w, r, &req, 4096) {
		return
	}
	pinned := true
	if req.Pinned != nil {
		pinned = *req.Pinned
	} else if req.Pin != nil {
		pinned = *req.Pin
	}
	snap, err := be.PinSnapshot(r.PathValue("id"), pinned)
	if err != nil {
		writeSnapshotError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, snap)
}

func (s *Server) handleSnapshotDownload(w http.ResponseWriter, r *http.Request) {
	be, ok := s.be.(snapshotBackend)
	if !ok {
		writeError(w, http.StatusBadRequest, "snapshot_unsupported", "当前环境不支持配置快照")
		return
	}
	res, snap, err := be.ExportSnapshot(r.PathValue("id"), "")
	if err != nil {
		writeSnapshotError(w, err)
		return
	}
	encoded := base64.StdEncoding.EncodeToString(res.Data)
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="zteplus-snapshot-%s.zteplus"`, snap.ID))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(encoded))
}

func (s *Server) handleSnapshotDelete(w http.ResponseWriter, r *http.Request) {
	be, ok := s.be.(snapshotBackend)
	if !ok {
		writeError(w, http.StatusBadRequest, "snapshot_unsupported", "当前环境不支持配置快照")
		return
	}
	q := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("force")))
	force := q == "1" || q == "true"
	id := r.PathValue("id")
	if err := be.DeleteSnapshot(id, force); err != nil {
		writeSnapshotError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "id": id, "deleted": true})
}
