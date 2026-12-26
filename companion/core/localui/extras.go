package localui

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"zteplus-companion/core/workflow"
	"zteplus-companion/core/ztecfg"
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
		status := http.StatusOK
		if errors.Is(err, workflow.ErrPluginPlatformUnsupported) {
			status = http.StatusBadRequest
		}
		writeJSON(w, status, map[string]any{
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
		status := workflowErrorStatus(err)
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
	w.Header().Set("Content-Length", fmt.Sprint(len(zipBytes)))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(zipBytes)
}

// handleMigrationImport accepts a multipart upload of a ZTEPlus migration zip
// and safely restores backups and keys into the active workDir.
func (s *server) handleMigrationImport(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxMigrationZipBytes+1024*1024)
	mr, err := r.MultipartReader()
	if err != nil {
		writeError(w, http.StatusBadRequest, fmt.Errorf("解析迁移包上传失败: %w", err))
		return
	}
	var file io.ReadCloser
	for {
		part, perr := mr.NextPart()
		if errors.Is(perr, io.EOF) {
			break
		}
		if perr != nil {
			var maxErr *http.MaxBytesError
			if errors.As(perr, &maxErr) {
				writeError(w, http.StatusRequestEntityTooLarge, errors.New("迁移包超过 16 MiB 大小限制"))
				return
			}
			writeError(w, http.StatusBadRequest, fmt.Errorf("解析迁移包上传失败: %w", perr))
			return
		}
		if part.FormName() == "file" {
			file = part
			break
		}
		_ = part.Close()
	}
	if file == nil {
		writeError(w, http.StatusBadRequest, errors.New("请选择要导入的迁移包 (.zip)"))
		return
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, maxMigrationZipBytes+1))
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			writeError(w, http.StatusRequestEntityTooLarge, errors.New("迁移包超过 16 MiB 大小限制"))
			return
		}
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
	// Project directly from cached fields under the lock. Avoid copying any
	// raw inspect, events, gateway information or backup manifests.
	s.mu.Lock()
	diagCfg := &DiagnosticConfigSummary{
		MirrorMode:     firstNonEmpty(s.cfg.MirrorMode, "auto"),
		ProfilePinned:  s.cfg.ProfilePinned,
		BackupRecorded: strings.TrimSpace(s.profile.LastBackupDir) != "",
		SSHKeyReady:    strings.TrimSpace(s.cfg.SSHKeyPath) != "",
	}
	rep := buildDiagnosticReport(diagnosticBuildInput{
		ToolVersion:   s.version,
		Platform:      s.platform,
		Config:        diagCfg,
		LastInspect:   s.lastInspect,
		LastOperation: cloneDiagnosticOp(s.lastOp),
		LastFailure:   cloneDiagnosticOp(s.lastFailure),
	})
	s.mu.Unlock()
	if r.URL.Query().Get("download") == "1" {
		fileName := fmt.Sprintf("zteplus-diagnostics-%s.md", time.Now().Format("20060102-150405"))
		w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, fileName))
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Length", fmt.Sprint(len(rep.Markdown)))
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, rep.Markdown)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": rep})
}

func (s *server) resolveToolTarget() (targetOS, targetArch string) {
	p := strings.ToLower(strings.TrimSpace(s.platform))
	switch p {
	case "windows", "darwin", "linux", "android", "ios":
		targetOS = p
	default:
		targetOS = runtime.GOOS
	}
	if targetOS == "android" || targetOS == "ios" {
		return targetOS, "arm64"
	}
	return targetOS, runtime.GOARCH
}

// handleRestorePlan evaluates the latest read-only device inspect snapshot and
// returns a structured preflight execution plan (channel, reboot expectation,
// skipped vs executed steps, and already-clean fast path) without mutating the
// router.
func (s *server) handleRestorePlan(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Tier                 string `json:"tier"`
		RestoreConfig        bool   `json:"restore_config"`
		ConfigBinPath        string `json:"config_bin_path"`
		DeletePreExistingSSH bool   `json:"delete_pre_existing_ssh"`
		AllowTelnetFallback  *bool  `json:"allow_telnet_fallback"`
		RebootAfter          bool   `json:"reboot_after"`
	}
	if r.Body != nil {
		if err := decodeJSON(r, &body); err != nil && !errors.Is(err, io.EOF) {
			writeError(w, http.StatusBadRequest, err)
			return
		}
	}
	allowTelnetFallback := true
	if body.AllowTelnetFallback != nil {
		allowTelnetFallback = *body.AllowTelnetFallback
	}
	tier := workflow.RestoreTier(firstNonEmpty(strings.TrimSpace(body.Tier), string(workflow.RestoreStandard)))
	opts := workflow.RestoreOptions{
		Tier:                 tier,
		ConfirmFull:          tier == workflow.RestoreFull,
		RestoreConfigBin:     body.RestoreConfig,
		ConfigBinPath:        strings.TrimSpace(body.ConfigBinPath),
		DeletePreExistingSSH: body.DeletePreExistingSSH,
		AllowTelnetFallback:  allowTelnetFallback,
		RebootAfter:          body.RebootAfter,
	}
	hasWebPassword := strings.TrimSpace(s.config().WebPassword) != ""
	plan := workflow.PlanRestore(s.getLastInspect(), opts, hasWebPassword)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":   true,
		"data": plan,
	})
}

func (s *server) activeRouterProduct(last *workflow.InspectResult) string {
	if last != nil {
		if id := strings.TrimSpace(last.ProfileID); id != "" {
			if prof, ok := ztecfg.ProfileByID(id); ok {
				if kind := prof.LiteArtifactKind(); kind != "" {
					return kind
				}
				return "zteplus"
			}
		}
		if strings.EqualFold(strings.TrimSpace(last.SupportTier), "lite_beta") {
			return "zteplus-lite"
		}
		if strings.TrimSpace(last.SupportTier) != "" {
			return "zteplus"
		}
	}
	cfg := s.config()
	if id := strings.TrimSpace(cfg.ProfileID); id != "" && !strings.EqualFold(id, "auto") {
		if prof, ok := ztecfg.ProfileByID(id); ok {
			if kind := prof.LiteArtifactKind(); kind != "" {
				return kind
			}
		}
	}
	return "zteplus"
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
	targetOS, targetArch := s.resolveToolTarget()
	mirrorMode := firstNonEmpty(strings.TrimSpace(r.URL.Query().Get("mirror_mode")), cfg.MirrorMode, "auto")
	mirrorPrefix := firstNonEmpty(strings.TrimSpace(r.URL.Query().Get("mirror_prefix")), cfg.MirrorPrefix)
	res, err := workflow.CheckUpdates(r.Context(), s.deps, workflow.UpdateCheckOptions{
		ManifestURL:          cfg.ManifestURL,
		MirrorMode:           mirrorMode,
		MirrorPrefix:         mirrorPrefix,
		CurrentToolVersion:   s.version,
		CurrentRouterVersion: routerVer,
		RouterProduct:        s.activeRouterProduct(last),
		TargetOS:             targetOS,
		TargetArch:           targetArch,
		ReleasePublicKeys:    s.releasePublicKeys,
	})
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":     false,
			"status": "source_unreachable",
			"error":  workflow.Redact(err.Error()),
		})
		return
	}
	if targetOS == "ios" || (targetOS == "android" && s.hooks.InstallAPK == nil) {
		res.SelfUpdateSupported = false
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": res})
}

// handleToolSelfUpdate downloads the Ed25519+SHA256 verified release artifact
// for the current OS/arch. On desktop it atomically replaces the running
// executable in place (avoiding macOS com.apple.quarantine and Windows
// Zone.Identifier on upgrades) and triggers HostHooks.Relaunch. On Android it
// stages the verified APK under <workDir>/updates/ and triggers HostHooks.InstallAPK
// to launch the system package installer.
func (s *server) handleToolSelfUpdate(w http.ResponseWriter, r *http.Request) {
	targetOS, targetArch := s.resolveToolTarget()
	if targetOS == "ios" {
		writeError(w, http.StatusNotImplemented, errors.New("iOS 端不支持应用内覆盖安装，请前往 GitHub Releases 下载新版 IPA 后通过 SideStore / AltStore / TrollStore 更新"))
		return
	}
	isAndroid := targetOS == "android"
	if isAndroid && s.hooks.InstallAPK == nil {
		writeError(w, http.StatusNotImplemented, errors.New("当前 Android 环境暂不支持应用内安装，请前往 GitHub Releases 下载最新 APK 覆盖安装"))
		return
	}
	var body struct {
		ManifestURL  string `json:"manifest_url"`
		MirrorMode   string `json:"mirror_mode"`
		MirrorPrefix string `json:"mirror_prefix"`
	}
	if r.Body != nil {
		if err := decodeJSON(r, &body); err != nil && !errors.Is(err, io.EOF) {
			writeError(w, http.StatusBadRequest, err)
			return
		}
	}

	var opErr error
	emit, done, ok := s.startWorkflow(w, "tool-update", "正在更新 ZTEPlus 工具箱")
	if !ok {
		return
	}
	defer func() { done(opErr) }()

	cfg := s.config()
	manifestURL := firstNonEmpty(strings.TrimSpace(body.ManifestURL), cfg.ManifestURL)
	mirrorMode := firstNonEmpty(strings.TrimSpace(body.MirrorMode), cfg.MirrorMode, "auto")
	mirrorPrefix := firstNonEmpty(strings.TrimSpace(body.MirrorPrefix), cfg.MirrorPrefix)

	dl, err := workflow.DownloadVerifiedToolUpdate(r.Context(), s.deps, workflow.UpdateCheckOptions{
		ManifestURL:        manifestURL,
		MirrorMode:         mirrorMode,
		MirrorPrefix:       mirrorPrefix,
		CurrentToolVersion: s.version,
		TargetOS:           targetOS,
		TargetArch:         targetArch,
		ReleasePublicKeys:  s.releasePublicKeys,
	}, emit)
	if err != nil {
		opErr = err
		writeError(w, http.StatusBadGateway, err)
		return
	}

	if isAndroid {
		workflow.Emit(emit, workflow.StepVerify, workflow.TotalSteps, "正在校验并准备 Android 安装包", dl.AssetName, workflow.LevelInfo, 90)
		apkPath, err := StageAndroidAPKUpdate(s.effectiveWorkDir(cfg.WorkDir), dl.Data, dl.AssetName)
		if err != nil {
			opErr = err
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		if err := s.hooks.InstallAPK(apkPath); err != nil {
			opErr = fmt.Errorf("安装包已校验通过，但无法唤起系统安装器: %w", err)
			writeError(w, http.StatusInternalServerError, opErr)
			return
		}
		res := ToolSelfUpdateResult{
			Updated:     true,
			Version:     dl.Version,
			AssetName:   dl.AssetName,
			Executable:  apkPath,
			UsedMirror:  dl.UsedMirror,
			Relaunching: false,
			ManualHint:  "已完成 Ed25519 签名与 SHA-256 校验并唤起系统安装器，请在弹窗中点击「更新」完成覆盖安装（已保存的冷备、私钥与设置完整保留）。",
		}
		workflow.Emit(emit, workflow.StepDone, workflow.TotalSteps, "已唤起系统安装器", fmt.Sprintf("v%s", strings.TrimPrefix(dl.Version, "v")), workflow.LevelDone, 100)
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": res})
		return
	}

	exeFn := s.selfUpdateExePath
	if exeFn == nil {
		exeFn = os.Executable
	}
	currentExe, err := exeFn()
	if err != nil {
		opErr = fmt.Errorf("无法定位当前程序路径: %w", err)
		writeError(w, http.StatusInternalServerError, opErr)
		return
	}

	workflow.Emit(emit, workflow.StepVerify, workflow.TotalSteps, "正在原地替换新版程序", dl.AssetName, workflow.LevelInfo, 90)
	appliedPath, err := ApplyToolSelfUpdate(currentExe, dl.Data, dl.AssetName, targetOS)
	if err != nil {
		opErr = err
		writeError(w, http.StatusInternalServerError, err)
		return
	}

	relaunch := s.hooks.Relaunch
	res := ToolSelfUpdateResult{
		Updated:     true,
		Version:     dl.Version,
		AssetName:   dl.AssetName,
		Executable:  appliedPath,
		UsedMirror:  dl.UsedMirror,
		Relaunching: relaunch != nil,
	}
	if relaunch == nil {
		res.ManualHint = "已原地替换程序文件，请重新打开 ZTEPlus 工具箱以启用新版本。"
	}

	doneDetail := fmt.Sprintf("v%s", strings.TrimPrefix(dl.Version, "v"))
	if relaunch != nil {
		doneDetail += "（即将自动重启）"
	}
	workflow.Emit(emit, workflow.StepDone, workflow.TotalSteps, "工具箱已原地验签更新完成", doneDetail, workflow.LevelDone, 100)

	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": res})
	if flusher, ok := w.(http.Flusher); ok {
		flusher.Flush()
	}

	if relaunch != nil {
		go func(exe string) {
			time.Sleep(350 * time.Millisecond)
			_ = relaunch(exe)
		}(appliedPath)
	}
}
