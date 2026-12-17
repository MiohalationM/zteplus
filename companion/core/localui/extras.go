package localui

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"path/filepath"
	"strings"
	"time"

	"zteplus-companion/core/workflow"
)

func (s *server) gatewayInfo() GatewayInfo {
	s.mu.Lock()
	probe := s.gatewayProbe
	s.mu.Unlock()
	if probe == nil {
		return GatewayInfo{Candidates: []string{"192.168.5.1"}}
	}
	return probe()
}

func (s *server) setLastInspect(res *workflow.InspectResult) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if res == nil {
		s.lastInspect = nil
		return
	}
	cp := *res
	cp.NetworkHints = append([]string(nil), res.NetworkHints...)
	cp.Warnings = append([]string(nil), res.Warnings...)
	s.lastInspect = &cp
}

func (s *server) getLastInspect() *workflow.InspectResult {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.lastInspect == nil {
		return nil
	}
	cp := *s.lastInspect
	cp.NetworkHints = append([]string(nil), s.lastInspect.NetworkHints...)
	cp.Warnings = append([]string(nil), s.lastInspect.Warnings...)
	return &cp
}

func (s *server) effectiveSSHKeyForDisplay(req workflow.Request) string {
	if strings.TrimSpace(req.SSHKeyPath) != "" {
		return strings.TrimSpace(req.SSHKeyPath)
	}
	rep := discoverLocalResources(s.baseWorkDir, s.config().WorkDir, s.profileDir, s.legacyWorkDir, s.platform)
	if rep.DefaultKey != "" {
		return rep.DefaultKey
	}
	return filepath.Join(req.WorkDir, "keys", "zteplus_ed25519")
}

// handleSSHKeys lists the authorized public keys currently stored on the router
// and returns a ready-to-copy OpenSSH command for the active local key.
func (s *server) handleSSHKeys(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	req := s.requestFromConfig()
	keyPath := s.effectiveSSHKeyForDisplay(req)
	req.SSHKeyPath = keyPath
	last := s.getLastInspect()
	user := firstNonEmpty(req.SSHUser)
	if user == "" && last != nil {
		user = last.SSH.User
	}
	sshCmd := BuildSSHCommand(req.Host, user, keyPath)

	entries, err := workflow.ListAuthorizedKeys(r.Context(), req, s.deps)
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":          false,
			"error":       workflow.Redact(err.Error()),
			"ssh_command": sshCmd,
			"key_path":    keyPath,
			"host":        req.Host,
			"user":        firstNonEmpty(user, "Z500_w9bZ"),
		})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":          true,
		"data":        entries,
		"ssh_command": sshCmd,
		"key_path":    keyPath,
		"host":        req.Host,
		"user":        firstNonEmpty(user, "Z500_w9bZ"),
	})
}

// handleSSHKeyRemove revokes a non-active, non-last SSH public key on the router.
func (s *server) handleSSHKeyRemove(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Fingerprint string `json:"fingerprint"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	fp := strings.TrimSpace(body.Fingerprint)
	if fp == "" {
		writeError(w, http.StatusBadRequest, errors.New("缺少要移除的公钥指纹"))
		return
	}
	req := s.requestFromConfig()
	if strings.TrimSpace(req.SSHKeyPath) == "" {
		req.SSHKeyPath = s.effectiveSSHKeyForDisplay(req)
	}
	remaining, err := workflow.RemoveAuthorizedKey(r.Context(), req, s.deps, fp)
	if err != nil {
		status := http.StatusInternalServerError
		if errors.Is(err, workflow.ErrCannotRemoveLastKey) || errors.Is(err, workflow.ErrCannotRemoveActiveKey) {
			status = http.StatusConflict
		}
		writeError(w, status, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": remaining})
}

// handleSSHWriteConfig writes an idempotent Host block into ~/.ssh/config on
// desktop platforms so users can log in with `ssh zteplus-router`.
func (s *server) handleSSHWriteConfig(w http.ResponseWriter, r *http.Request) {
	if s.storageMode() == "app_internal" || strings.EqualFold(s.platform, "android") {
		writeError(w, http.StatusNotImplemented, errors.New("手机端不支持写入 ~/.ssh/config，请直接复制 SSH 命令"))
		return
	}
	var body struct {
		Alias   string `json:"alias"`
		Host    string `json:"host"`
		User    string `json:"user"`
		KeyPath string `json:"key_path"`
	}
	if r.Body != nil {
		if err := decodeJSON(r, &body); err != nil && !errors.Is(err, io.EOF) {
			writeError(w, http.StatusBadRequest, err)
			return
		}
	}
	req := s.requestFromConfig()
	last := s.getLastInspect()
	host := firstNonEmpty(strings.TrimSpace(body.Host), req.Host, "192.168.5.1")
	user := firstNonEmpty(strings.TrimSpace(body.User), req.SSHUser)
	if user == "" && last != nil {
		user = last.SSH.User
	}
	if user == "" {
		user = "Z500_w9bZ"
	}
	keyPath := firstNonEmpty(strings.TrimSpace(body.KeyPath), s.effectiveSSHKeyForDisplay(req))
	alias, err := ValidateSSHAlias(body.Alias)
	if err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	writtenPath, err := WriteSSHConfigEntry("", alias, host, user, keyPath)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"path":    writtenPath,
		"alias":   alias,
		"command": "ssh " + alias,
	})
}

// handleMigrationExport downloads a portable zip archive containing ZTEPlus
// clean stock backups (and optional snapshots) plus ZTEPlus-managed SSH keys.
func (s *server) handleMigrationExport(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	includeSnapshots := r.URL.Query().Get("include_snapshots") == "1" ||
		strings.EqualFold(r.URL.Query().Get("include_snapshots"), "true")
	wd := s.effectiveWorkDir(s.config().WorkDir)
	zipBytes, manifest, err := ExportMigrationBundle(wd, s.version, includeSnapshots)
	if err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	fileName := fmt.Sprintf("zteplus-migration-%s.zip", time.Now().Format("20060102-150405"))
	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, fileName))
	w.Header().Set("X-Migration-Backups", fmt.Sprintf("%d", len(manifest.BackupDirs)))
	w.Header().Set("X-Migration-Keys", fmt.Sprintf("%d", len(manifest.KeyFiles)))
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(zipBytes)
}

// handleMigrationImport accepts a multipart upload of a ZTEPlus migration zip
// and safely restores backups and keys into the active workDir.
func (s *server) handleMigrationImport(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxMigrationZipBytes+1024*1024)
	if err := r.ParseMultipartForm(4 << 20); err != nil {
		writeError(w, http.StatusBadRequest, fmt.Errorf("解析迁移包上传失败: %w", err))
		return
	}
	if r.MultipartForm != nil {
		defer r.MultipartForm.RemoveAll()
	}
	file, _, err := r.FormFile("file")
	if err != nil {
		writeError(w, http.StatusBadRequest, errors.New("请选择要导入的迁移包 (.zip)"))
		return
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, maxMigrationZipBytes+1))
	if err != nil {
		writeError(w, http.StatusBadRequest, fmt.Errorf("读取迁移包失败: %w", err))
		return
	}
	if len(data) > maxMigrationZipBytes {
		writeError(w, http.StatusRequestEntityTooLarge, errors.New("迁移包超过 16 MiB 大小限制"))
		return
	}
	wd := s.effectiveWorkDir(s.config().WorkDir)
	res, err := ImportMigrationBundle(wd, data)
	if err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": res})
}

// handleDiagnostics generates a strictly redacted troubleshooting snapshot for
// pasting into GitHub Issues or device-adaptation requests.
func (s *server) handleDiagnostics(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	cfg := s.config()
	wd := s.effectiveWorkDir(cfg.WorkDir)
	backups, _ := ListBackups(wd)
	last := s.getLastInspect()
	gw := s.gatewayInfo()
	var netHints []string
	if last != nil && len(last.NetworkHints) > 0 {
		netHints = last.NetworkHints
	} else if s.gatewayProbe != nil {
		netHints = workflow.DetectNetworkHints(firstNonEmpty(cfg.Host, "192.168.5.1"))
	}
	rep := buildDiagnosticReport(diagnosticBuildInput{
		ToolVersion:     s.version,
		Platform:        s.platform,
		WorkDir:         wd,
		DetectedGateway: gw.Detected,
		MirrorMode:      firstNonEmpty(cfg.MirrorMode, "auto"),
		LastInspect:     last,
		NetworkHints:    netHints,
		Events:          s.snapshotEvents(),
		Backups:         backups,
	})
	if r.URL.Query().Get("download") == "1" {
		fileName := fmt.Sprintf("zteplus-diagnostics-%s.md", time.Now().Format("20060102-150405"))
		w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, fileName))
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, rep.Markdown)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": rep})
}

// handleUpdatesCheck performs a gentle, signed manifest check against GitHub
// Releases (with configured mirror fallback) and reports whether a newer
// version of zteplus-tool or the router zteplus daemon is available.
func (s *server) handleUpdatesCheck(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	cfg := s.config()
	last := s.getLastInspect()
	routerVer := ""
	if last != nil && last.ZTEPlus.Installed {
		routerVer = last.ZTEPlus.Version
	}
	mirrorMode := firstNonEmpty(strings.TrimSpace(r.URL.Query().Get("mirror_mode")), cfg.MirrorMode, "auto")
	mirrorPrefix := firstNonEmpty(strings.TrimSpace(r.URL.Query().Get("mirror_prefix")), cfg.MirrorPrefix)
	res, err := workflow.CheckUpdates(r.Context(), s.deps, workflow.UpdateCheckOptions{
		ManifestURL:          cfg.ManifestURL,
		MirrorMode:           mirrorMode,
		MirrorPrefix:         mirrorPrefix,
		CurrentToolVersion:   s.version,
		CurrentRouterVersion: routerVer,
	})
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":    false,
			"error": workflow.Redact(err.Error()),
		})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": res})
}
