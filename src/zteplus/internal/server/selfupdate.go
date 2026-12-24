package server

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"strings"
	"time"
)

// MaxSelfUpdatePackageBytes is the hard compressed size ceiling for a
// zteplus release archive.
const MaxSelfUpdatePackageBytes int64 = 5 << 20

// UpdateState is persisted in <BinDir>/update-state.json.  All fields are
// always serialized by the daemon so the POSIX shutdown/startup scripts can
// update the document without a JSON tool.
type UpdateState struct {
	Pending            bool   `json:"pending"`
	PreviousSHA256     string `json:"previous_sha256,omitempty"`
	PreviousVersion    string `json:"previous_version,omitempty"`
	TargetSHA256       string `json:"target_sha256,omitempty"`
	TargetVersion      string `json:"target_version,omitempty"`
	AppliedAt          string `json:"applied_at,omitempty"`
	BootAttempts       int    `json:"boot_attempts"`
	ConfirmedAt        string `json:"confirmed_at,omitempty"`
	LastRollbackReason string `json:"last_rollback_reason"`
}

// UpdateBackupInfo describes the single-slot .prev archive.
type UpdateBackupInfo struct {
	Path    string `json:"path,omitempty"`
	Exists  bool   `json:"exists"`
	Size    int64  `json:"size"`
	SHA256  string `json:"sha256,omitempty"`
	Version string `json:"version,omitempty"`
	ModTime string `json:"mod_time,omitempty"`
}

// UpdateManifestFile describes one release artifact entry in manifest.json's
// files array (used by companion installers and canonical manifest signing).
type UpdateManifestFile struct {
	Name   string `json:"name"`
	Kind   string `json:"kind"`
	URL    string `json:"url"`
	SHA256 string `json:"sha256"`
}

// UpdateManifest is the JSON release manifest format.  Signature is optional
// base64 Ed25519 over the raw .xz archive bytes; ManifestSignature is optional
// base64 Ed25519 over the canonical ZTEPLUS-MANIFEST-V1 payload.
type UpdateManifest struct {
	Version           string               `json:"version"`
	Build             string               `json:"build,omitempty"`
	CoreVersion       string               `json:"core_version,omitempty"`
	PublishedAt       string               `json:"published_at,omitempty"`
	Notes             string               `json:"notes,omitempty"`
	URL               string               `json:"url"`
	SHA256            string               `json:"sha256"`
	Size              int64                `json:"size,omitempty"`
	Signature         string               `json:"signature,omitempty"`
	ManifestSignature string               `json:"manifest_signature,omitempty"`
	Files             []UpdateManifestFile `json:"files,omitempty"`
}

// UpdateCheck is the result of an online manifest check.  It never implies a
// download or install.
type UpdateCheck struct {
	CurrentVersion string `json:"current_version"`
	CurrentBuild   string `json:"current_build,omitempty"`
	ManifestURL    string `json:"manifest_url"`
	LatestVersion  string `json:"latest_version"`
	LatestBuild    string `json:"latest_build,omitempty"`
	PublishedAt    string `json:"published_at,omitempty"`
	Notes          string `json:"notes,omitempty"`
	URL            string `json:"url,omitempty"`
	SHA256         string `json:"sha256,omitempty"`
	Size           int64  `json:"size,omitempty"`
	Signature      string `json:"signature,omitempty"`
	HasUpdate      bool   `json:"has_update"`
	Comparison     int    `json:"comparison"` // 1 manifest newer, 0 equal, -1 manifest older
	CheckedAt      string `json:"checked_at"`
}

// UpdateStatus is the GET /api/v1/system/update view.
type UpdateStatus struct {
	Version            string            `json:"version"`
	Build              string            `json:"build"`
	PackagePath        string            `json:"package_path"`
	PackageExists      bool              `json:"package_exists"`
	PackageSHA256      string            `json:"package_sha256,omitempty"`
	PackageSize        int64             `json:"package_size"`
	Backup             *UpdateBackupInfo `json:"backup,omitempty"`
	State              UpdateState       `json:"state"`
	Pending            bool              `json:"pending"`
	CheckState         string            `json:"check_state,omitempty"` // unchecked | up_to_date | update_available | source_unreachable | disabled
	LastCheckError     string            `json:"last_check_error,omitempty"`
	LastCheck          *UpdateCheck      `json:"last_check,omitempty"`
	ManifestURL        string            `json:"manifest_url"`
	DefaultManifestURL string            `json:"default_manifest_url"`
	OnlineEnabled      bool              `json:"online_enabled"`
	AutoCheck          bool              `json:"auto_check"`
	ReclaimableBytes   int64             `json:"reclaimable_bytes"`
}

// UpdateSettingsPatch is the PATCH /api/v1/system/update body.
type UpdateSettingsPatch struct {
	OnlineEnabled *bool   `json:"online_enabled,omitempty"`
	AutoCheck     *bool   `json:"auto_check,omitempty"`
	ManifestURL   *string `json:"manifest_url,omitempty"`
}

// UpdatePreviewRequest accepts either an uploaded archive (Data/Action
// upload) or a fetch action with a manifest URL or direct package URL.
type UpdatePreviewRequest struct {
	Action      string `json:"action,omitempty"`
	OpID        string `json:"op_id,omitempty"`
	ManifestURL string `json:"manifest_url,omitempty"`
	URL         string `json:"url,omitempty"`
	SHA256      string `json:"sha256,omitempty"`
	Signature   string `json:"signature,omitempty"`
	Version     string `json:"version,omitempty"`
	Build       string `json:"build,omitempty"`
	PublishedAt string `json:"published_at,omitempty"`
	Notes       string `json:"notes,omitempty"`
	Data        []byte `json:"-"`
}

// UpdateProgress reports the live state of an online OTA fetch/verify request.
type UpdateProgress struct {
	Active          bool   `json:"active"`
	OpID            string `json:"op_id,omitempty"`
	Phase           string `json:"phase,omitempty"` // manifest | downloading | verifying | done | canceled | error
	Source          string `json:"source,omitempty"`
	FileName        string `json:"file_name,omitempty"`
	DownloadedBytes int64  `json:"downloaded_bytes"`
	TotalBytes      int64  `json:"total_bytes"`
	SpeedBps        int64  `json:"speed_bps,omitempty"`
	StalledSec      int    `json:"stalled_sec,omitempty"`
	StartedAt       int64  `json:"started_at,omitempty"`
	Error           string `json:"error,omitempty"`
}

// UpdateProgressHooks carries optional progress and pre-verify transition
// callbacks into Backend.PreviewUpdate without extending the Backend interface.
type UpdateProgressHooks struct {
	Update       func(func(*UpdateProgress))
	MarkByteAt   func(time.Time)
	BeforeVerify func() error
}

type updateProgressCtxKey struct{}

// WithUpdateProgress attaches OTA download progress hooks to ctx.
func WithUpdateProgress(ctx context.Context, h UpdateProgressHooks) context.Context {
	return context.WithValue(ctx, updateProgressCtxKey{}, h)
}

// UpdateProgressFromContext retrieves OTA download progress hooks from ctx.
func UpdateProgressFromContext(ctx context.Context) UpdateProgressHooks {
	if ctx == nil {
		return UpdateProgressHooks{}
	}
	h, _ := ctx.Value(updateProgressCtxKey{}).(UpdateProgressHooks)
	return h
}

const (
	updatePreCancelMaxEntries = 16
	updatePreCancelTTL        = 30 * time.Second
	updateRecentOpMaxEntries  = 16
	updateRecentOpTTL         = 5 * time.Minute
)

var (
	updateFetchMaxTimeout = 300 * time.Second
	errUpdateCanceled     = errors.New("已取消下载")
)

type updateDownloadOp struct {
	opID      string
	sessionID string
	state     marketDownloadState
	cancel    context.CancelFunc
}

// UpdatePreview is returned after every gate passes and carries the one-shot
// confirm token bound to the staged package SHA-256.
type UpdatePreview struct {
	Source             string `json:"source"`
	Confirm            string `json:"confirm"`
	ExpiresAt          string `json:"expires_at"`
	Version            string `json:"version,omitempty"`
	Build              string `json:"build,omitempty"`
	PublishedAt        string `json:"published_at,omitempty"`
	Notes              string `json:"notes,omitempty"`
	PackageSHA256      string `json:"package_sha256"`
	PackageSize        int64  `json:"package_size"`
	BinarySHA256       string `json:"binary_sha256"`
	BinarySize         int64  `json:"binary_size"`
	Signed             bool   `json:"signed"`
	SignatureState     string `json:"signature_state"`
	ManifestURL        string `json:"manifest_url,omitempty"`
	PluginFreeBytes    int64  `json:"plugin_free_bytes"`
	PluginFreeAfter    int64  `json:"plugin_free_after_bytes"`
	PluginFloorBytes   int64  `json:"plugin_floor_bytes"`
	CurrentPackageSHA  string `json:"current_package_sha256,omitempty"`
	CurrentPackageSize int64  `json:"current_package_size,omitempty"`
}

// UpdateResult is the common mutation response for apply/confirm/rollback/
// delete-backup.
type UpdateResult struct {
	OK         bool        `json:"ok"`
	Pending    bool        `json:"pending"`
	Restart    bool        `json:"restart,omitempty"`
	FreedBytes int64       `json:"freed_bytes,omitempty"`
	State      UpdateState `json:"state"`
}

// UpdateCheckRequest is the POST /api/v1/system/update/check body.
type UpdateCheckRequest struct {
	ManifestURL string `json:"manifest_url,omitempty"`
}

// UpdateApplyRequest is the POST /api/v1/system/update/apply body.
type UpdateApplyRequest struct {
	Confirm string `json:"confirm"`
}

// UpdateRollbackRequest is the optional POST /api/v1/system/update/rollback body.
type UpdateRollbackRequest struct {
	Reason string `json:"reason,omitempty"`
}

func (s *Server) handleUpdateStatus(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.be.UpdateStatus())
}

func (s *Server) handleUpdateSettings(w http.ResponseWriter, r *http.Request) {
	var patch UpdateSettingsPatch
	if !decodeJSON(w, r, &patch, 8<<10) {
		return
	}
	st, err := s.be.UpdateSettings(r.Context(), patch)
	if err != nil {
		writeError(w, http.StatusBadRequest, "update_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, st)
}

func (s *Server) handleUpdateCheck(w http.ResponseWriter, r *http.Request) {
	var req UpdateCheckRequest
	if r.Body != nil && r.ContentLength != 0 {
		if !decodeJSON(w, r, &req, 8<<10) {
			return
		}
	}
	check, err := s.be.CheckUpdate(r.Context(), req.ManifestURL)
	if err != nil {
		writeError(w, http.StatusBadRequest, "update_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, check)
}

func readUpdateSignature(r *http.Request, req *UpdatePreviewRequest) error {
	if r.MultipartForm == nil {
		return nil
	}
	if vals, ok := r.MultipartForm.Value["signature"]; ok && len(vals) > 0 {
		req.Signature = strings.TrimSpace(vals[0])
	}
	if files, ok := r.MultipartForm.File["signature"]; ok && len(files) > 0 {
		f, err := files[0].Open()
		if err != nil {
			return errors.New("无法读取签名文件")
		}
		defer f.Close()
		data, err := io.ReadAll(io.LimitReader(f, 4097))
		if err != nil || len(data) > 4096 {
			return errors.New("签名文件格式无效")
		}
		if isBinarySignature(data) {
			req.Signature = base64.StdEncoding.EncodeToString(data)
		} else {
			req.Signature = strings.TrimSpace(string(data))
		}
	}
	return nil
}

func isBinarySignature(data []byte) bool {
	if len(data) != 64 {
		return false
	}
	for _, b := range data {
		// Printable base64 text is 64 bytes only in the single-line unpadded
		// case with no "="; detect that explicitly instead of treating it raw.
		if !((b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') || b == '+' || b == '/' || b == '-' || b == '_') {
			return true
		}
	}
	return false
}

func multipartFile(r *http.Request, names ...string) (*multipart.FileHeader, error) {
	for _, name := range names {
		if files, ok := r.MultipartForm.File[name]; ok && len(files) > 0 {
			return files[0], nil
		}
	}
	return nil, errors.New("缺少安装包文件")
}

func (s *Server) setUpdateLastByteAt(t time.Time) {
	s.updateProgMu.Lock()
	s.updateLastByteAt = t
	s.updateProgMu.Unlock()
}

func (s *Server) setUpdateProgress(fn func(*UpdateProgress)) {
	s.updateProgMu.Lock()
	fn(&s.updateProg)
	s.updateProgMu.Unlock()
}

func (s *Server) setUpdateProgressForSession(sessionID string, fn func(*UpdateProgress)) {
	s.updateProgMu.Lock()
	s.updateProgSession = sessionID
	fn(&s.updateProg)
	s.updateProgMu.Unlock()
}

func (s *Server) pruneUpdateDlMapsLocked(now time.Time) {
	for k, v := range s.updatePreCanceled {
		if !now.Before(v.expires) {
			delete(s.updatePreCanceled, k)
		}
	}
	for k, v := range s.updateDlRecent {
		if !now.Before(v.expires) {
			delete(s.updateDlRecent, k)
		}
	}
}

func (s *Server) recordUpdatePreCancelLocked(opID, sessionID string, now time.Time) {
	if s.updatePreCanceled == nil {
		s.updatePreCanceled = make(map[string]marketPreCancelEntry, updatePreCancelMaxEntries)
	}
	if _, exists := s.updatePreCanceled[opID]; !exists && len(s.updatePreCanceled) >= updatePreCancelMaxEntries {
		var oldestKey string
		var oldestExp time.Time
		first := true
		for k, v := range s.updatePreCanceled {
			if first || v.expires.Before(oldestExp) || (v.expires.Equal(oldestExp) && k < oldestKey) {
				oldestKey = k
				oldestExp = v.expires
				first = false
			}
		}
		if !first {
			delete(s.updatePreCanceled, oldestKey)
		}
	}
	s.updatePreCanceled[opID] = marketPreCancelEntry{
		sessionID: sessionID,
		expires:   now.Add(updatePreCancelTTL),
	}
}

func (s *Server) recordUpdateRecentOpLocked(opID, sessionID string, state marketDownloadState, now time.Time) {
	if s.updateDlRecent == nil {
		s.updateDlRecent = make(map[string]marketRecentOpEntry, updateRecentOpMaxEntries)
	}
	if _, exists := s.updateDlRecent[opID]; !exists && len(s.updateDlRecent) >= updateRecentOpMaxEntries {
		var oldestKey string
		var oldestExp time.Time
		first := true
		for k, v := range s.updateDlRecent {
			if first || v.expires.Before(oldestExp) || (v.expires.Equal(oldestExp) && k < oldestKey) {
				oldestKey = k
				oldestExp = v.expires
				first = false
			}
		}
		if !first {
			delete(s.updateDlRecent, oldestKey)
		}
	}
	s.updateDlRecent[opID] = marketRecentOpEntry{
		sessionID: sessionID,
		state:     state,
		expires:   now.Add(updateRecentOpTTL),
	}
}

func (s *Server) finalizeUpdateDownloadOp(op *updateDownloadOp, finalState marketDownloadState) {
	if op == nil {
		return
	}
	now := time.Now()
	s.updateDlMu.Lock()
	if s.updateDlOp != op {
		s.updateDlMu.Unlock()
		return
	}
	s.pruneUpdateDlMapsLocked(now)
	if op.state != marketDlCanceled && op.state != marketDlDone {
		op.state = finalState
	}
	s.recordUpdateRecentOpLocked(op.opID, op.sessionID, op.state, now)
	s.updateDlOp = nil
	s.updateDlMu.Unlock()
}

func (s *Server) finalizeUpdateDownloadResult(op *updateDownloadOp, err error, dlCtx, reqCtx context.Context) bool {
	now := time.Now()
	s.updateDlMu.Lock()
	s.pruneUpdateDlMapsLocked(now)
	canceled := false
	if err == nil {
		if op.state != marketDlCanceled && op.state != marketDlDone {
			op.state = marketDlDone
		}
	} else {
		isTimeout := errors.Is(err, context.DeadlineExceeded) || errors.Is(dlCtx.Err(), context.DeadlineExceeded)
		canceled = op.state == marketDlCanceled ||
			(op.state != marketDlInstalling && !isTimeout &&
				(errors.Is(err, errUpdateCanceled) || errors.Is(err, context.Canceled) || reqCtx.Err() != nil))
		if canceled {
			op.state = marketDlCanceled
		} else if op.state != marketDlCanceled && op.state != marketDlDone {
			op.state = marketDlDone
		}
	}
	s.recordUpdateRecentOpLocked(op.opID, op.sessionID, op.state, now)
	if s.updateDlOp == op {
		s.setUpdateLastByteAt(time.Time{})
		switch {
		case err == nil:
			s.setUpdateProgress(func(p *UpdateProgress) {
				p.Active = false
				p.Phase = "done"
				p.SpeedBps = 0
				p.StalledSec = 0
				if p.TotalBytes > 0 {
					p.DownloadedBytes = p.TotalBytes
				}
				p.Error = ""
			})
		case canceled:
			s.setUpdateProgress(func(p *UpdateProgress) {
				p.Active = false
				p.Phase = "canceled"
				p.SpeedBps = 0
				p.StalledSec = 0
				p.Error = errUpdateCanceled.Error()
			})
		default:
			s.setUpdateProgress(func(p *UpdateProgress) {
				p.Active = false
				p.Phase = "error"
				p.SpeedBps = 0
				p.StalledSec = 0
				p.Error = err.Error()
			})
		}
		s.updateDlOp = nil
	}
	s.updateDlMu.Unlock()
	return canceled
}

func (s *Server) transitionUpdateBeforeVerify(op *updateDownloadOp, dlCtx, reqCtx context.Context) error {
	s.updateDlMu.Lock()
	if op.state != marketDlActive {
		s.updateDlMu.Unlock()
		return errUpdateCanceled
	}
	if errors.Is(dlCtx.Err(), context.DeadlineExceeded) {
		op.state = marketDlDone
		s.updateDlMu.Unlock()
		return errors.New("下载升级包超时，请检查联网后重试")
	}
	if dlCtx.Err() != nil || reqCtx.Err() != nil {
		op.state = marketDlCanceled
		s.updateDlMu.Unlock()
		return errUpdateCanceled
	}
	op.state = marketDlInstalling
	s.updateDlMu.Unlock()
	return nil
}

func (s *Server) handleUpdateProgress(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	callerSess := marketRequestSessionID(r)
	s.updateProgMu.RLock()
	if s.updateProgSession != "" && callerSess != s.updateProgSession {
		s.updateProgMu.RUnlock()
		writeJSON(w, http.StatusOK, UpdateProgress{})
		return
	}
	snap := s.updateProg
	lastByte := s.updateLastByteAt
	s.updateProgMu.RUnlock()
	if snap.Active && snap.Phase == "downloading" && !lastByte.IsZero() {
		if idle := time.Since(lastByte); idle >= 3*time.Second {
			snap.StalledSec = int(idle / time.Second)
			snap.SpeedBps = 0
		}
	}
	writeJSON(w, http.StatusOK, snap)
}

func (s *Server) handleUpdateCancel(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	var req struct {
		OpID string `json:"op_id"`
	}
	if r.Body == nil {
		writeError(w, http.StatusBadRequest, "invalid_update", "缺少有效的操作标识")
		return
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 512))
	if err != nil || len(strings.TrimSpace(string(raw))) == 0 || json.Unmarshal(raw, &req) != nil || !marketOpIDRE.MatchString(req.OpID) {
		writeError(w, http.StatusBadRequest, "invalid_update", "缺少有效的操作标识")
		return
	}
	callerSess := marketRequestSessionID(r)
	now := time.Now()
	s.updateDlMu.Lock()
	s.pruneUpdateDlMapsLocked(now)
	if op := s.updateDlOp; op != nil && op.opID == req.OpID {
		if op.sessionID != "" && callerSess != op.sessionID {
			s.updateDlMu.Unlock()
			writeError(w, http.StatusForbidden, "forbidden", "无权取消其他会话的更新任务")
			return
		}
		switch op.state {
		case marketDlActive:
			op.state = marketDlCanceled
			cancelFn := op.cancel
			s.updateDlMu.Unlock()
			if cancelFn != nil {
				cancelFn()
			}
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "canceled": true, "status": "canceled", "op_id": op.opID})
		case marketDlCanceled:
			s.updateDlMu.Unlock()
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "canceled": true, "status": "canceled", "op_id": op.opID})
		case marketDlInstalling:
			s.updateDlMu.Unlock()
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "canceled": false, "status": "verifying", "op_id": op.opID})
		default:
			s.updateDlMu.Unlock()
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "canceled": false, "status": "done", "op_id": op.opID})
		}
		return
	}
	if rec, ok := s.updateDlRecent[req.OpID]; ok {
		if rec.sessionID != "" && callerSess != rec.sessionID {
			s.updateDlMu.Unlock()
			writeError(w, http.StatusForbidden, "forbidden", "无权取消其他会话的更新任务")
			return
		}
		if rec.state == marketDlCanceled {
			s.updateDlMu.Unlock()
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "canceled": true, "status": "canceled", "op_id": req.OpID})
		} else {
			s.updateDlMu.Unlock()
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "canceled": false, "status": "done", "op_id": req.OpID})
		}
		return
	}
	if s.updateDlOp != nil {
		s.updateDlMu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "canceled": false, "status": "mismatch", "op_id": req.OpID})
		return
	}
	if pc, ok := s.updatePreCanceled[req.OpID]; ok && pc.sessionID != "" && pc.sessionID != callerSess {
		s.updateDlMu.Unlock()
		writeError(w, http.StatusForbidden, "forbidden", "无权取消其他会话的更新任务")
		return
	}
	s.recordUpdatePreCancelLocked(req.OpID, callerSess, now)
	s.updateDlMu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "canceled": true, "status": "canceled", "op_id": req.OpID})
}

func (s *Server) handleUpdatePreview(w http.ResponseWriter, r *http.Request) {
	if strings.HasPrefix(strings.ToLower(r.Header.Get("Content-Type")), "multipart/form-data") {
		r.Body = http.MaxBytesReader(w, r.Body, (5<<20)+(256<<10))
		if err := r.ParseMultipartForm(6 << 20); err != nil {
			writeError(w, http.StatusBadRequest, "invalid_upload", err.Error())
			return
		}
		hdr, err := multipartFile(r, "package", "file")
		if err != nil {
			writeError(w, http.StatusBadRequest, "missing_package", err.Error())
			return
		}
		if !strings.HasSuffix(strings.ToLower(hdr.Filename), ".xz") {
			writeError(w, http.StatusBadRequest, "invalid_package", "升级包必须为 .xz 文件")
			return
		}
		f, err := hdr.Open()
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid_upload", err.Error())
			return
		}
		defer f.Close()
		data, err := io.ReadAll(io.LimitReader(f, MaxSelfUpdatePackageBytes+1))
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid_upload", err.Error())
			return
		}
		if int64(len(data)) > MaxSelfUpdatePackageBytes {
			writeError(w, http.StatusBadRequest, "update_failed", "升级包超过 5 MiB 限制")
			return
		}
		req := UpdatePreviewRequest{
			Action:      "upload",
			Data:        data,
			SHA256:      strings.TrimSpace(r.FormValue("sha256")),
			Version:     strings.TrimSpace(r.FormValue("version")),
			Build:       strings.TrimSpace(r.FormValue("build")),
			PublishedAt: strings.TrimSpace(r.FormValue("published_at")),
			Notes:       r.FormValue("notes"),
		}
		if err := readUpdateSignature(r, &req); err != nil {
			writeError(w, http.StatusBadRequest, "invalid_signature", err.Error())
			return
		}
		preview, err := s.be.PreviewUpdate(r.Context(), req)
		if err != nil {
			writeError(w, http.StatusConflict, "update_rejected", err.Error())
			return
		}
		writeJSON(w, http.StatusOK, preview)
		return
	}
	var req UpdatePreviewRequest
	if !decodeJSON(w, r, &req, 16<<10) {
		return
	}
	if req.Action != "fetch" {
		writeError(w, http.StatusBadRequest, "invalid_action", "JSON 预览仅支持 action=fetch")
		return
	}
	if req.OpID != "" && !marketOpIDRE.MatchString(req.OpID) {
		writeError(w, http.StatusBadRequest, "invalid_update", "缺少有效的操作标识")
		return
	}
	if r.Context().Err() != nil {
		writeError(w, statusClientClosedRequest, "canceled", errUpdateCanceled.Error())
		return
	}
	sessionID := marketRequestSessionID(r)
	nowTime := time.Now()
	s.updateDlMu.Lock()
	s.pruneUpdateDlMapsLocked(nowTime)
	if req.OpID != "" {
		if pc, ok := s.updatePreCanceled[req.OpID]; ok && (pc.sessionID == "" || pc.sessionID == sessionID) {
			delete(s.updatePreCanceled, req.OpID)
			s.recordUpdateRecentOpLocked(req.OpID, sessionID, marketDlCanceled, nowTime)
			if s.updateDlOp == nil {
				s.setUpdateLastByteAt(time.Time{})
				s.setUpdateProgressForSession(sessionID, func(p *UpdateProgress) {
					*p = UpdateProgress{
						Active: false,
						OpID:   req.OpID,
						Phase:  "canceled",
						Error:  errUpdateCanceled.Error(),
					}
				})
			}
			s.updateDlMu.Unlock()
			writeError(w, statusClientClosedRequest, "canceled", errUpdateCanceled.Error())
			return
		}
	}
	if s.updateDlOp != nil {
		s.updateDlMu.Unlock()
		writeError(w, http.StatusConflict, "busy", "已有更新下载正在进行，请稍后重试")
		return
	}
	s.updateDlSeq++
	opID := req.OpID
	if opID == "" {
		opID = fmt.Sprintf("upd-%d", s.updateDlSeq)
	}
	dlCtx, dlCancel := context.WithTimeout(r.Context(), updateFetchMaxTimeout)
	defer dlCancel()
	op := &updateDownloadOp{
		opID:      opID,
		sessionID: sessionID,
		state:     marketDlActive,
		cancel:    dlCancel,
	}
	initialPhase := "manifest"
	if strings.TrimSpace(req.URL) != "" {
		initialPhase = "downloading"
	}
	startedUnix := nowTime.Unix()
	s.updateDlOp = op
	s.setUpdateLastByteAt(time.Time{})
	s.setUpdateProgressForSession(sessionID, func(p *UpdateProgress) {
		*p = UpdateProgress{
			Active:    true,
			OpID:      opID,
			Phase:     initialPhase,
			StartedAt: startedUnix,
		}
	})
	s.updateDlMu.Unlock()
	defer s.finalizeUpdateDownloadOp(op, marketDlDone)

	hooks := UpdateProgressHooks{
		Update: func(fn func(*UpdateProgress)) {
			s.updateDlMu.Lock()
			if s.updateDlOp != op {
				s.updateDlMu.Unlock()
				return
			}
			s.setUpdateProgress(func(p *UpdateProgress) {
				fn(p)
				if p.OpID == "" {
					p.OpID = opID
				}
				if p.StartedAt == 0 {
					p.StartedAt = startedUnix
				}
			})
			s.updateDlMu.Unlock()
		},
		MarkByteAt: func(t time.Time) {
			s.updateDlMu.Lock()
			if s.updateDlOp == op {
				s.setUpdateLastByteAt(t)
			}
			s.updateDlMu.Unlock()
		},
		BeforeVerify: func() error {
			return s.transitionUpdateBeforeVerify(op, dlCtx, r.Context())
		},
	}

	preview, err := s.be.PreviewUpdate(WithUpdateProgress(dlCtx, hooks), req)
	canceled := s.finalizeUpdateDownloadResult(op, err, dlCtx, r.Context())
	if err != nil {
		if canceled {
			writeError(w, statusClientClosedRequest, "canceled", errUpdateCanceled.Error())
			return
		}
		writeError(w, http.StatusConflict, "update_rejected", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, preview)
}

func (s *Server) handleUpdateApply(w http.ResponseWriter, r *http.Request) {
	var req UpdateApplyRequest
	if !decodeJSON(w, r, &req, 4096) {
		return
	}
	res, err := s.be.ApplyUpdate(r.Context(), req.Confirm)
	if err != nil {
		writeError(w, http.StatusConflict, "update_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
	if res.Restart && s.cfg.Restart != nil {
		_ = http.NewResponseController(w).Flush()
		s.cfg.Restart()
	}
}

func (s *Server) handleUpdateConfirm(w http.ResponseWriter, r *http.Request) {
	res, err := s.be.ConfirmUpdate(r.Context())
	if err != nil {
		writeError(w, http.StatusConflict, "update_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleUpdateRollback(w http.ResponseWriter, r *http.Request) {
	req := UpdateRollbackRequest{}
	if r.Body != nil && r.ContentLength != 0 {
		if !decodeJSON(w, r, &req, 4096) {
			return
		}
	}
	res, err := s.be.RollbackUpdate(r.Context(), req.Reason)
	if err != nil {
		writeError(w, http.StatusConflict, "update_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
	if res.Restart && s.cfg.Restart != nil {
		_ = http.NewResponseController(w).Flush()
		s.cfg.Restart()
	}
}

func (s *Server) handleUpdateDeleteBackup(w http.ResponseWriter, r *http.Request) {
	res, err := s.be.DeleteUpdateBackup(r.Context())
	if err != nil {
		writeError(w, http.StatusConflict, "update_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}

// OnboardingRequest is the POST /api/v1/system/onboarding body.
type OnboardingRequest struct {
	Action string `json:"action"`
}

func (s *Server) handleOnboarding(w http.ResponseWriter, r *http.Request) {
	var req OnboardingRequest
	if !decodeJSON(w, r, &req, 1024) {
		return
	}
	status, err := s.be.SetOnboarding(req.Action)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_action", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, status)
}
