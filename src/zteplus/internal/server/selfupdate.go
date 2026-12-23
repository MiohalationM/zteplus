package server

import (
	"encoding/base64"
	"errors"
	"io"
	"mime/multipart"
	"net/http"
	"strings"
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
	preview, err := s.be.PreviewUpdate(r.Context(), req)
	if err != nil {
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
