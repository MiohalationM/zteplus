package devmock

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"zteplus/internal/config"
	"zteplus/internal/model"
	"zteplus/internal/server"
	"zteplus/internal/stewards"
	"zteplus/internal/util"
)

type devUpdatePreview struct {
	confirm     string
	expires     time.Time
	pkgSHA      string
	pkgSize     int64
	version     string
	build       string
	notes       string
	publishedAt string
	source      string
	manifestURL string
}

type devRulesPreview struct {
	confirm string
	expires time.Time
	sha256  string
	size    int64
	source  string
}

func (b *Backend) onboardingStatusLocked() model.OnboardingStatus {
	return model.OnboardingStatus{
		Needed:          b.onboardingForced && !b.onboardingDone && !b.onboardingDismissed,
		Completed:       b.onboardingDone,
		HasSubscription: true,
		SmartRouting:    b.cfg.Proxy.Daily && b.cfg.Proxy.Automatic,
		HasAdblock:      false,
	}
}

// SetOnboarding simulates the persisted first-run wizard state.  The mock has
// an example subscription, so needed is false until an explicit reopen.
func (b *Backend) SetOnboarding(action string) (model.OnboardingStatus, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	switch action {
	case "complete":
		b.onboardingDone, b.onboardingDismissed, b.onboardingForced = true, false, false
	case "dismiss":
		b.onboardingDismissed, b.onboardingForced = true, false
	case "reopen":
		b.onboardingDone, b.onboardingDismissed, b.onboardingForced = false, false, true
	default:
		return model.OnboardingStatus{}, errors.New("未知引导操作")
	}
	return b.onboardingStatusLocked(), nil
}

func validMockHTTPS(raw string) bool {
	raw = strings.TrimSpace(raw)
	return len(raw) <= 4096 && strings.HasPrefix(strings.ToLower(raw), "https://") && !strings.ContainsAny(raw, " \r\n\t")
}

func (b *Backend) UpdatePending() bool {
	return b.updatePending.Load()
}

func (b *Backend) UpdateStatus() server.UpdateStatus {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := server.UpdateStatus{
		Version: model.Version, Build: "dev-mock",
		PackagePath: "/Plugin/zteplus/bin/zteplus.xz", PackageExists: true,
		PackageSHA256: b.updatePkgSHA, PackageSize: b.updatePkgSize,
		State: b.updateState, Pending: b.updateState.Pending,
		ManifestURL:        b.cfg.Update.ManifestURL,
		DefaultManifestURL: config.DefaultUpdateManifestURL,
		OnlineEnabled:      b.cfg.Update.OnlineEnabledOrDefault(),
		AutoCheck:          b.cfg.Update.AutoCheckOrDefault(),
	}
	if b.updateBackup != nil && b.updateBackup.Exists {
		cp := *b.updateBackup
		out.Backup = &cp
		out.ReclaimableBytes = cp.Size + 80
	}
	if b.updateLastCheck != nil {
		cp := *b.updateLastCheck
		out.LastCheck = &cp
	}
	return out
}

func (b *Backend) UpdateSettings(_ context.Context, patch server.UpdateSettingsPatch) (server.UpdateStatus, error) {
	b.mu.Lock()
	if patch.ManifestURL != nil {
		u := strings.TrimSpace(*patch.ManifestURL)
		if u != "" && !validMockHTTPS(u) {
			b.mu.Unlock()
			return server.UpdateStatus{}, errors.New("仅支持公网 HTTPS 地址（443 端口）")
		}
		if u == config.DefaultUpdateManifestURL {
			u = ""
		}
		b.cfg.Update.ManifestURL = u
	}
	if patch.OnlineEnabled != nil {
		v := *patch.OnlineEnabled
		b.cfg.Update.OnlineEnabled = &v
		if !v {
			f := false
			b.cfg.Update.AutoCheck = &f
			b.updateLastCheck = nil
		}
	}
	if patch.AutoCheck != nil {
		v := *patch.AutoCheck
		b.cfg.Update.AutoCheck = &v
		if v && !b.cfg.Update.OnlineEnabledOrDefault() {
			t := true
			b.cfg.Update.OnlineEnabled = &t
		}
	}
	b.mu.Unlock()
	return b.UpdateStatus(), nil
}

func (b *Backend) CheckUpdate(_ context.Context, manifestURL string) (server.UpdateCheck, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.cfg.Update.OnlineEnabledOrDefault() {
		return server.UpdateCheck{}, errors.New("已关闭在线更新，请先开启「启用在线更新」或使用本地离线升级包")
	}
	raw := strings.TrimSpace(manifestURL)
	if raw == "" {
		raw = b.cfg.Update.EffectiveManifestURL()
	}
	if !validMockHTTPS(raw) {
		return server.UpdateCheck{}, errors.New("仅支持公网 HTTPS 地址（443 端口）")
	}
	if raw != config.DefaultUpdateManifestURL {
		b.cfg.Update.ManifestURL = raw
	}
	check := server.UpdateCheck{
		CurrentVersion: model.Version, CurrentBuild: "dev-mock",
		ManifestURL: raw, LatestVersion: "1.0.0-dev-mock", LatestBuild: "dev-mock+build",
		PublishedAt: b.now().Add(-24 * time.Hour).UTC().Format(time.RFC3339),
		Notes:       "dev-mock 模拟发布：包含新功能与修复。\n升级前请核对 SHA-256 与签名状态。",
		URL:         "https://example.invalid/zteplus-1.0.0-dev-mock.xz",
		SHA256:      strings.Repeat("b2", 32), Size: 1_600_000,
		HasUpdate: true, Comparison: 1, CheckedAt: b.now().UTC().Format(time.RFC3339),
	}
	cp := check
	b.updateLastCheck = &cp
	return check, nil
}

func (b *Backend) PreviewUpdate(_ context.Context, req server.UpdatePreviewRequest) (server.UpdatePreview, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	now := b.now()
	var (
		sha, version, build, notes, publishedAt, source, manifestURL string
		size                                                         int64
	)
	switch req.Action {
	case "", "upload":
		if len(req.Data) == 0 {
			return server.UpdatePreview{}, errors.New("请选择非空的 zteplus.xz 升级包")
		}
		if len(req.Data) > 5<<20 {
			return server.UpdatePreview{}, errors.New("升级包超过 5 MiB 限制")
		}
		sha = util.SHA256Hex(req.Data)
		size = int64(len(req.Data))
		version = strings.TrimSpace(req.Version)
		if version == "" {
			version = "1.0.0-dev-mock"
		}
		build, notes, publishedAt, source = strings.TrimSpace(req.Build), req.Notes, strings.TrimSpace(req.PublishedAt), "upload"
		if want := strings.ToLower(strings.TrimSpace(req.SHA256)); want != "" && want != sha {
			return server.UpdatePreview{}, errors.New("升级包 SHA-256 与预期不一致")
		}
	case "fetch":
		if !b.cfg.Update.OnlineEnabledOrDefault() {
			return server.UpdatePreview{}, errors.New("已关闭在线更新，请先开启「启用在线更新」或使用本地离线升级包")
		}
		rawManifest := strings.TrimSpace(req.ManifestURL)
		if rawManifest == "" {
			rawManifest = b.cfg.Update.EffectiveManifestURL()
		}
		target := strings.TrimSpace(req.URL)
		if target == "" {
			if rawManifest == "" {
				return server.UpdatePreview{}, errors.New("缺少发布清单或安装包地址")
			}
			if !validMockHTTPS(rawManifest) {
				return server.UpdatePreview{}, errors.New("仅支持公网 HTTPS 地址（443 端口）")
			}
			target = "https://example.invalid/zteplus-1.0.0-dev-mock.xz"
			manifestURL = rawManifest
		} else if !validMockHTTPS(target) {
			return server.UpdatePreview{}, errors.New("仅支持公网 HTTPS 地址（443 端口）")
		}
		sha = strings.ToLower(strings.TrimSpace(req.SHA256))
		if sha == "" {
			sha = strings.Repeat("b2", 32)
		}
		if len(sha) != 64 {
			return server.UpdatePreview{}, errors.New("预期 SHA-256 必须为 64 位十六进制")
		}
		size = 1_600_000
		version = strings.TrimSpace(req.Version)
		if version == "" {
			version = "1.0.0-dev-mock"
		}
		build, notes, publishedAt, source = strings.TrimSpace(req.Build), req.Notes, strings.TrimSpace(req.PublishedAt), "fetch"
		if build == "" {
			build = "dev-mock"
		}
		if notes == "" {
			notes = "dev-mock 模拟在线升级包，不会访问外网。"
		}
	default:
		return server.UpdatePreview{}, errors.New("未知预览来源")
	}
	token, err := util.RandomToken(18)
	if err != nil {
		return server.UpdatePreview{}, err
	}
	expires := now.Add(10 * time.Minute)
	b.updatePreview = &devUpdatePreview{
		confirm: token, expires: expires, pkgSHA: sha, pkgSize: size,
		version: version, build: build, notes: notes, publishedAt: publishedAt,
		source: source, manifestURL: manifestURL,
	}
	sigText := strings.TrimSpace(req.Signature)
	signed := false
	sigState := "unsigned"
	if sigText != "" {
		validSig := false
		if len(sigText) == 128 {
			if raw, err := hex.DecodeString(sigText); err == nil && len(raw) == ed25519.SignatureSize {
				validSig = true
			}
		}
		if !validSig {
			for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
				if raw, err := enc.DecodeString(sigText); err == nil && len(raw) == ed25519.SignatureSize {
					validSig = true
					break
				}
			}
		}
		if !validSig {
			return server.UpdatePreview{}, errors.New("签名格式无效（需要 base64 或 hex 编码的 Ed25519 签名）")
		}
		signed = true
		sigState = "verified"
	} else if len(req.Data) > 0 && bytes.Contains(req.Data, []byte("ZTEPSIG1")) {
		signed = true
		sigState = "verified"
	}
	const free = int64(22_564_480)
	const floor = config.DefaultFlashFloorBytes
	preview := server.UpdatePreview{
		Source: source, Confirm: token, ExpiresAt: expires.UTC().Format(time.RFC3339),
		Version: version, Build: build, PublishedAt: publishedAt, Notes: notes,
		PackageSHA256: sha, PackageSize: size,
		BinarySHA256: strings.Repeat("d4", 32), BinarySize: 2_400_000,
		Signed: signed, SignatureState: sigState, ManifestURL: manifestURL,
		PluginFreeBytes: free, PluginFreeAfter: free - size, PluginFloorBytes: floor,
		CurrentPackageSHA: b.updatePkgSHA, CurrentPackageSize: b.updatePkgSize,
	}
	return preview, nil
}

func (b *Backend) ApplyUpdate(_ context.Context, confirm string) (server.UpdateResult, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	p := b.updatePreview
	now := b.now()
	if p == nil || strings.TrimSpace(confirm) == "" || p.confirm != confirm || now.After(p.expires) {
		return server.UpdateResult{}, errors.New("预览已失效，请重新校验升级包")
	}
	oldSHA, oldSize := b.updatePkgSHA, b.updatePkgSize
	b.updateBackup = &server.UpdateBackupInfo{
		Path: "/Plugin/zteplus/bin/zteplus.xz.prev", Exists: true,
		Size: oldSize, SHA256: oldSHA, Version: model.Version,
		ModTime: now.UTC().Format(time.RFC3339),
	}
	b.updatePkgSHA, b.updatePkgSize = p.pkgSHA, p.pkgSize
	state := server.UpdateState{
		Pending: true, PreviousSHA256: oldSHA, PreviousVersion: model.Version,
		TargetSHA256: p.pkgSHA, TargetVersion: p.version,
		AppliedAt: now.UTC().Format(time.RFC3339), BootAttempts: 0,
		LastRollbackReason: b.updateState.LastRollbackReason,
	}
	b.updateState = state
	b.updatePending.Store(true)
	b.updatePreview = nil
	return server.UpdateResult{OK: true, Pending: true, Restart: true, State: state}, nil
}

func (b *Backend) ConfirmUpdate(_ context.Context) (server.UpdateResult, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.updateState.Pending {
		b.updateState.Pending = false
		b.updateState.ConfirmedAt = b.now().UTC().Format(time.RFC3339)
	}
	b.updatePending.Store(false)
	return server.UpdateResult{OK: true, Pending: b.updateState.Pending, State: b.updateState}, nil
}

func (b *Backend) RollbackUpdate(_ context.Context, reason string) (server.UpdateResult, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.updateBackup == nil || !b.updateBackup.Exists {
		return server.UpdateResult{}, errors.New("回退备份缺失，无法还原")
	}
	b.updatePkgSHA, b.updatePkgSize = b.updateBackup.SHA256, b.updateBackup.Size
	if strings.TrimSpace(reason) == "" {
		reason = "手动回退"
	}
	b.updateState.Pending = false
	b.updateState.ConfirmedAt = ""
	b.updateState.LastRollbackReason = reason
	b.updatePending.Store(false)
	return server.UpdateResult{OK: true, Pending: false, Restart: true, State: b.updateState}, nil
}

func (b *Backend) DeleteUpdateBackup(_ context.Context) (server.UpdateResult, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.updateState.Pending {
		return server.UpdateResult{}, errors.New("当前有待确认的更新，请先确认稳定或立即回退")
	}
	var freed int64
	if b.updateBackup != nil && b.updateBackup.Exists {
		freed = b.updateBackup.Size + 80
		b.updateBackup = nil
	}
	return server.UpdateResult{OK: true, FreedBytes: freed, State: b.updateState}, nil
}

func cloneChinaIPStatus(st server.ChinaIPStatus) server.ChinaIPStatus {
	if st.LoadedRules != nil {
		n := *st.LoadedRules
		st.LoadedRules = &n
	}
	if st.Backup != nil {
		cp := *st.Backup
		st.Backup = &cp
	}
	st.Presets = append([]server.ChinaIPPreset(nil), st.Presets...)
	return st
}

func (b *Backend) ChinaIPRulesStatus() server.ChinaIPStatus {
	b.mu.Lock()
	defer b.mu.Unlock()
	return cloneChinaIPStatus(b.chinaIP)
}

func (b *Backend) ChinaDomainRulesStatus() server.ChinaIPStatus {
	b.mu.Lock()
	defer b.mu.Unlock()
	return cloneChinaIPStatus(b.chinaDomain)
}

func (b *Backend) GFWRulesStatus() server.ChinaIPStatus {
	b.mu.Lock()
	defer b.mu.Unlock()
	return cloneChinaIPStatus(b.gfw)
}

func (b *Backend) previewMockRuleSet(st *server.ChinaIPStatus, prev **devRulesPreview, tag string, req server.ChinaIPRequest) (server.ChinaIPPreview, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	now := b.now()
	var data []byte
	var source string
	switch {
	case len(req.Data) > 0:
		if int64(len(req.Data)) > server.MaxChinaIPRuleBytes {
			return server.ChinaIPPreview{}, errors.New("规则库超过 4 MiB 限制")
		}
		data, source = req.Data, "upload"
	case strings.TrimSpace(req.URL) != "":
		if !validMockHTTPS(req.URL) {
			return server.ChinaIPPreview{}, errors.New("仅支持公网 HTTPS 地址（443 端口）")
		}
		data, source = []byte("dev-mock-"+tag+"-fetched"), "fetch"
	default:
		return server.ChinaIPPreview{}, errors.New("请选择 .mrs 文件或填写 HTTPS 下载地址")
	}
	sha := util.SHA256Hex(data)
	if want := strings.ToLower(strings.TrimSpace(req.SHA256)); want != "" && want != sha {
		return server.ChinaIPPreview{}, errors.New("规则库 SHA-256 与预期不一致")
	}
	token, err := util.RandomToken(18)
	if err != nil {
		return server.ChinaIPPreview{}, err
	}
	expires := now.Add(10 * time.Minute)
	*prev = &devRulesPreview{confirm: token, expires: expires, sha256: sha, size: int64(len(data)), source: source}
	preview := server.ChinaIPPreview{
		Confirm: token, ExpiresAt: expires.UTC().Format(time.RFC3339), Source: source,
		SHA256: sha, Size: int64(len(data)),
		PluginFreeBytes: st.PluginFreeBytes, PluginFloorBytes: config.DefaultFlashFloorBytes,
		CurrentSHA256: st.SHA256, CurrentSize: st.Size,
	}
	return preview, nil
}

func (b *Backend) PreviewChinaIPRules(_ context.Context, req server.ChinaIPRequest) (server.ChinaIPPreview, error) {
	return b.previewMockRuleSet(&b.chinaIP, &b.chinaIPPreview, "china-ip", req)
}

func (b *Backend) PreviewChinaDomainRules(_ context.Context, req server.ChinaIPRequest) (server.ChinaIPPreview, error) {
	return b.previewMockRuleSet(&b.chinaDomain, &b.chinaDomainPreview, "china-domain", req)
}

func (b *Backend) PreviewGFWRules(_ context.Context, req server.ChinaIPRequest) (server.ChinaIPPreview, error) {
	return b.previewMockRuleSet(&b.gfw, &b.gfwPreview, "gfw", req)
}

func (b *Backend) applyMockRuleSet(st *server.ChinaIPStatus, prev **devRulesPreview, confirm string) (server.ChinaIPApplyResult, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	p := *prev
	now := b.now()
	if p == nil || strings.TrimSpace(confirm) == "" || p.confirm != confirm || now.After(p.expires) {
		return server.ChinaIPApplyResult{}, errors.New("规则库预览已失效，请重新校验文件")
	}
	backup := &server.ChinaIPBackup{
		Path: st.Path + ".prev", Exists: st.Exists,
		Size: st.Size, SHA256: st.SHA256, ModTime: st.ModTime,
	}
	st.Exists = true
	st.Size = p.size
	st.SHA256 = p.sha256
	st.ModTime = now.UTC().Format(time.RFC3339)
	st.Backup = backup
	st.RuntimeReady = true
	*prev = nil
	return server.ChinaIPApplyResult{OK: true, Status: cloneChinaIPStatus(*st)}, nil
}

func (b *Backend) ApplyChinaIPRules(_ context.Context, confirm string) (server.ChinaIPApplyResult, error) {
	return b.applyMockRuleSet(&b.chinaIP, &b.chinaIPPreview, confirm)
}

func (b *Backend) ApplyChinaDomainRules(_ context.Context, confirm string) (server.ChinaIPApplyResult, error) {
	return b.applyMockRuleSet(&b.chinaDomain, &b.chinaDomainPreview, confirm)
}

func (b *Backend) ApplyGFWRules(_ context.Context, confirm string) (server.ChinaIPApplyResult, error) {
	return b.applyMockRuleSet(&b.gfw, &b.gfwPreview, confirm)
}

func (b *Backend) updateMockRuleSet(
	st *server.ChinaIPStatus,
	prev **devRulesPreview,
	tag, label string,
	presetByID func(string) (server.ChinaIPPreset, bool),
	presetIDForURL func(string) string,
	req server.ChinaIPRequest,
) (server.ChinaIPApplyResult, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	now := b.now()
	rawURL := strings.TrimSpace(req.URL)
	if rawURL == "" && strings.TrimSpace(req.PresetID) != "" {
		preset, ok := presetByID(req.PresetID)
		if !ok {
			return server.ChinaIPApplyResult{}, errors.New("未知的" + label + "预设")
		}
		rawURL = preset.URL
	}
	var data []byte
	switch {
	case len(req.Data) > 0:
		if int64(len(req.Data)) > server.MaxChinaIPRuleBytes {
			return server.ChinaIPApplyResult{}, errors.New("规则库超过 4 MiB 限制")
		}
		data = req.Data
	case rawURL != "":
		if !validMockHTTPS(rawURL) {
			return server.ChinaIPApplyResult{}, errors.New("仅支持公网 HTTPS 地址（443 端口）")
		}
		data = []byte("dev-mock-" + tag + "-updated:" + rawURL)
	default:
		return server.ChinaIPApplyResult{}, errors.New("请选择 .mrs 文件或填写 HTTPS 下载地址")
	}
	sha := util.SHA256Hex(data)
	if want := strings.ToLower(strings.TrimSpace(req.SHA256)); want != "" && want != sha {
		return server.ChinaIPApplyResult{}, errors.New("规则库 SHA-256 与预期不一致")
	}
	if pid := presetIDForURL(rawURL); pid != "" {
		st.PresetID = pid
	} else if req.PresetID != "" {
		st.PresetID = req.PresetID
	}
	st.LastCheck = now.UTC().Format(time.RFC3339)
	st.LastError = ""
	if st.AutoUpdate {
		hours := st.IntervalHours
		if hours <= 0 {
			hours = config.DefaultChinaIPIntervalHours
		}
		st.NextCheck = now.Add(time.Duration(hours) * time.Hour).UTC().Format(time.RFC3339)
	}
	if st.Exists && strings.EqualFold(st.SHA256, sha) {
		return server.ChinaIPApplyResult{OK: true, Unchanged: true, Status: cloneChinaIPStatus(*st)}, nil
	}
	backup := &server.ChinaIPBackup{
		Path: st.Path + ".prev", Exists: st.Exists,
		Size: st.Size, SHA256: st.SHA256, ModTime: st.ModTime,
	}
	st.Exists = true
	st.Size = int64(len(data))
	st.SHA256 = sha
	st.ModTime = now.UTC().Format(time.RFC3339)
	st.Backup = backup
	st.RuntimeReady = true
	*prev = nil
	return server.ChinaIPApplyResult{OK: true, Status: cloneChinaIPStatus(*st)}, nil
}

func (b *Backend) UpdateChinaIPRules(_ context.Context, req server.ChinaIPRequest) (server.ChinaIPApplyResult, error) {
	return b.updateMockRuleSet(&b.chinaIP, &b.chinaIPPreview, "china-ip", "大陆 IP 规则库", server.ChinaIPPresetByID, server.ChinaIPPresetIDForURL, req)
}

func (b *Backend) UpdateChinaDomainRules(_ context.Context, req server.ChinaIPRequest) (server.ChinaIPApplyResult, error) {
	return b.updateMockRuleSet(&b.chinaDomain, &b.chinaDomainPreview, "china-domain", "国内域名规则库", server.ChinaDomainPresetByID, server.ChinaDomainPresetIDForURL, req)
}

func (b *Backend) UpdateGFWRules(_ context.Context, req server.ChinaIPRequest) (server.ChinaIPApplyResult, error) {
	return b.updateMockRuleSet(&b.gfw, &b.gfwPreview, "gfw", "海外加速规则库", server.GFWPresetByID, server.GFWPresetIDForURL, req)
}

func (b *Backend) updateMockRuleSetSettings(
	st *server.ChinaIPStatus,
	label string,
	presetByID func(string) (server.ChinaIPPreset, bool),
	req server.ChinaIPRequest,
) (server.ChinaIPStatus, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if req.PresetID != "" {
		if _, ok := presetByID(req.PresetID); !ok {
			return server.ChinaIPStatus{}, errors.New("未知的" + label + "预设")
		}
		st.PresetID = req.PresetID
	}
	if req.IntervalHours != 0 {
		if req.IntervalHours < 24 || req.IntervalHours > 720 {
			return server.ChinaIPStatus{}, errors.New("自动更新周期必须为 24 至 720 小时")
		}
		st.IntervalHours = req.IntervalHours
	}
	if req.AutoUpdate != nil {
		st.AutoUpdate = *req.AutoUpdate
		if *req.AutoUpdate {
			hours := st.IntervalHours
			if hours <= 0 {
				hours = config.DefaultChinaIPIntervalHours
			}
			st.NextCheck = b.now().Add(time.Duration(hours) * time.Hour).UTC().Format(time.RFC3339)
		} else {
			st.NextCheck = ""
			st.LastError = ""
		}
	}
	return cloneChinaIPStatus(*st), nil
}

func (b *Backend) UpdateChinaIPSettings(_ context.Context, req server.ChinaIPRequest) (server.ChinaIPStatus, error) {
	return b.updateMockRuleSetSettings(&b.chinaIP, "大陆 IP 规则库", server.ChinaIPPresetByID, req)
}

func (b *Backend) UpdateChinaDomainSettings(_ context.Context, req server.ChinaIPRequest) (server.ChinaIPStatus, error) {
	return b.updateMockRuleSetSettings(&b.chinaDomain, "国内域名规则库", server.ChinaDomainPresetByID, req)
}

func (b *Backend) UpdateGFWSettings(_ context.Context, req server.ChinaIPRequest) (server.ChinaIPStatus, error) {
	return b.updateMockRuleSetSettings(&b.gfw, "海外加速规则库", server.GFWPresetByID, req)
}

func (b *Backend) rollbackMockRuleSet(st *server.ChinaIPStatus, label, reason string) (server.ChinaIPApplyResult, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if st.Backup == nil || !st.Backup.Exists {
		return server.ChinaIPApplyResult{}, errors.New("没有可回退的" + label + "备份")
	}
	st.Exists = true
	st.Size = st.Backup.Size
	st.SHA256 = st.Backup.SHA256
	st.ModTime = b.now().UTC().Format(time.RFC3339)
	st.RuntimeReady = true
	_ = reason
	return server.ChinaIPApplyResult{OK: true, Status: cloneChinaIPStatus(*st)}, nil
}

func (b *Backend) RollbackChinaIPRules(_ context.Context, reason string) (server.ChinaIPApplyResult, error) {
	return b.rollbackMockRuleSet(&b.chinaIP, "大陆 IP 规则库", reason)
}

func (b *Backend) RollbackChinaDomainRules(_ context.Context, reason string) (server.ChinaIPApplyResult, error) {
	return b.rollbackMockRuleSet(&b.chinaDomain, "国内域名规则库", reason)
}

func (b *Backend) RollbackGFWRules(_ context.Context, reason string) (server.ChinaIPApplyResult, error) {
	return b.rollbackMockRuleSet(&b.gfw, "海外加速规则库", reason)
}

func (b *Backend) mockMirrorLocked() string {
	id := strings.ToLower(strings.TrimSpace(b.chinaIP.PresetID))
	switch {
	case strings.Contains(id, "fastly"):
		return "fastly"
	case strings.Contains(id, "github"):
		return "github"
	default:
		return "jsdelivr"
	}
}

func mockResolveCustomOutlet(action string) string {
	switch {
	case action == "" || action == "proxy" || action == "direct" || strings.HasPrefix(action, "ZTEPLUS-R"):
		return ""
	case action == "region:JP":
		return "[S1] 日本 02"
	case action == "region:HK":
		return "[S1] 香港 01"
	case strings.HasPrefix(action, "region:"):
		return "[S1] 香港 01"
	default:
		return action
	}
}

func (b *Backend) customRuleSetsViewLocked() server.CustomRuleSetsView {
	items := make([]server.CustomRuleSetStatus, len(b.customRuleSets))
	for i, it := range b.customRuleSets {
		cp := it
		if it.LoadedRules != nil {
			n := *it.LoadedRules
			cp.LoadedRules = &n
		}
		items[i] = cp
	}
	return server.CustomRuleSetsView{
		MaxItems:         config.MaxCustomRuleSets,
		Mirror:           b.mockMirrorLocked(),
		Items:            items,
		Presets:          server.CustomRuleSetPresets(),
		PluginFreeBytes:  b.chinaIP.PluginFreeBytes,
		PluginFloorBytes: config.DefaultFlashFloorBytes,
	}
}

func (b *Backend) CustomRuleSets() server.CustomRuleSetsView {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.customRuleSetsViewLocked()
}

func (b *Backend) AddCustomRuleSet(_ context.Context, req server.CustomRuleSetAddRequest) (server.CustomRuleSetsView, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	now := b.now().UTC().Format(time.RFC3339)
	mirror := strings.TrimSpace(req.Mirror)
	if mirror == "" {
		mirror = b.mockMirrorLocked()
	}
	switch strings.TrimSpace(req.Action) {
	case "refresh_all":
		for i := range b.customRuleSets {
			if b.customRuleSets[i].PresetID != "" || b.customRuleSets[i].URL != "" {
				b.customRuleSets[i].ModTime = now
				b.customRuleSets[i].LastError = ""
			}
		}
		return b.customRuleSetsViewLocked(), nil
	case "batch_presets":
		seen := map[string]bool{}
		for _, it := range b.customRuleSets {
			seen[it.ID] = true
			if it.PresetID != "" {
				seen[it.PresetID] = true
			}
		}
		for _, rawID := range req.Presets {
			id := strings.TrimSpace(rawID)
			if id == "" || seen[id] {
				continue
			}
			p, ok := server.CustomRuleSetPresetByID(id)
			if !ok {
				return server.CustomRuleSetsView{}, errors.New("未知的场景规则库预设")
			}
			if len(b.customRuleSets) >= config.MaxCustomRuleSets {
				return server.CustomRuleSetsView{}, fmt.Errorf("最多支持 %d 个场景或自定义规则库", config.MaxCustomRuleSets)
			}
			seen[id] = true
			exit := strings.TrimSpace(req.Exit)
			if exit == "" {
				exit = p.DefaultAction
			}
			cnt := 256
			b.customRuleSets = append(b.customRuleSets, server.CustomRuleSetStatus{
				ID: p.ID, Name: p.Name, Behavior: p.Behavior, PresetID: p.ID,
				URL:    server.CustomRuleSetMirrorURL(p.Path, mirror),
				Action: exit, Enabled: true, Exists: true, Size: 1800,
				SHA256:  util.SHA256Hex([]byte("devmock-preset-" + p.ID)),
				ModTime: now, RulesCount: cnt, LoadedRules: &cnt,
				CurrentOutlet: mockResolveCustomOutlet(exit),
			})
		}
		return b.customRuleSetsViewLocked(), nil
	case "", "add":
		if len(b.customRuleSets) >= config.MaxCustomRuleSets {
			return server.CustomRuleSetsView{}, fmt.Errorf("最多支持 %d 个场景或自定义规则库", config.MaxCustomRuleSets)
		}
		id := strings.TrimSpace(req.ID)
		name := strings.TrimSpace(req.Name)
		behavior := strings.TrimSpace(req.Behavior)
		exit := strings.TrimSpace(req.Exit)
		rawURL := strings.TrimSpace(req.URL)
		if req.PresetID != "" {
			p, ok := server.CustomRuleSetPresetByID(req.PresetID)
			if !ok {
				return server.CustomRuleSetsView{}, errors.New("未知的场景规则库预设")
			}
			if id == "" {
				id = p.ID
			}
			if name == "" {
				name = p.Name
			}
			if behavior == "" {
				behavior = p.Behavior
			}
			if exit == "" {
				exit = p.DefaultAction
			}
			rawURL = server.CustomRuleSetMirrorURL(p.Path, mirror)
		} else {
			if len(req.Data) == 0 && !validMockHTTPS(rawURL) {
				return server.CustomRuleSetsView{}, errors.New("仅支持公网 HTTPS 地址（443 端口）或上传本地 .mrs 文件")
			}
			if name == "" {
				return server.CustomRuleSetsView{}, errors.New("请填写规则库名称")
			}
			if behavior == "" {
				behavior = "domain"
			}
			if exit == "" {
				exit = "proxy"
			}
			if id == "" {
				id = "custom-" + strings.ReplaceAll(strings.ToLower(now[len(now)-7:len(now)-1]), ":", "")
			}
		}
		for _, it := range b.customRuleSets {
			if it.ID == id {
				return server.CustomRuleSetsView{}, errors.New("该规则库已存在")
			}
		}
		enabled := true
		if req.Enabled != nil {
			enabled = *req.Enabled
		}
		size := int64(len(req.Data))
		if size == 0 {
			size = 2048
		}
		cnt := 180
		b.customRuleSets = append(b.customRuleSets, server.CustomRuleSetStatus{
			ID: id, Name: name, Behavior: behavior, PresetID: req.PresetID,
			URL: rawURL, Action: exit, Enabled: enabled, Exists: true, Size: size,
			SHA256:  util.SHA256Hex([]byte("devmock-custom-" + id)),
			ModTime: now, RulesCount: cnt, LoadedRules: &cnt,
			CurrentOutlet: mockResolveCustomOutlet(exit),
		})
		return b.customRuleSetsViewLocked(), nil
	default:
		return server.CustomRuleSetsView{}, errors.New("未知自定义规则库操作")
	}
}

func (b *Backend) UpdateCustomRuleSet(_ context.Context, id string, patch server.CustomRuleSetPatch) (server.CustomRuleSetsView, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for i := range b.customRuleSets {
		if b.customRuleSets[i].ID != id {
			continue
		}
		if patch.Name != nil && strings.TrimSpace(*patch.Name) != "" {
			b.customRuleSets[i].Name = strings.TrimSpace(*patch.Name)
		}
		if patch.Exit != nil && strings.TrimSpace(*patch.Exit) != "" {
			b.customRuleSets[i].Action = strings.TrimSpace(*patch.Exit)
			b.customRuleSets[i].CurrentOutlet = mockResolveCustomOutlet(b.customRuleSets[i].Action)
		}
		if patch.URL != nil {
			u := strings.TrimSpace(*patch.URL)
			if u != "" && !validMockHTTPS(u) {
				return server.CustomRuleSetsView{}, errors.New("仅支持公网 HTTPS 地址（443 端口）")
			}
			b.customRuleSets[i].URL = u
		}
		if patch.Enabled != nil {
			b.customRuleSets[i].Enabled = *patch.Enabled
		}
		if patch.Refresh || len(patch.Data) > 0 {
			b.customRuleSets[i].ModTime = b.now().UTC().Format(time.RFC3339)
			if len(patch.Data) > 0 {
				b.customRuleSets[i].Size = int64(len(patch.Data))
				b.customRuleSets[i].SHA256 = util.SHA256Hex(patch.Data)
			}
		}
		return b.customRuleSetsViewLocked(), nil
	}
	return server.CustomRuleSetsView{}, errors.New("未找到该自定义规则库")
}

func (b *Backend) DeleteCustomRuleSet(_ context.Context, id string) (server.CustomRuleSetsView, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	next := make([]server.CustomRuleSetStatus, 0, len(b.customRuleSets))
	found := false
	for _, it := range b.customRuleSets {
		if it.ID == id {
			found = true
			continue
		}
		next = append(next, it)
	}
	if !found {
		return server.CustomRuleSetsView{}, errors.New("未找到该自定义规则库")
	}
	b.customRuleSets = next
	return b.customRuleSetsViewLocked(), nil
}

func (b *Backend) sideStoreStatusLocked() stewards.SideStoreStatus {
	return stewards.SideStoreStatus{
		Enabled:          b.sideStoreEnabled,
		Running:          b.sideStoreEnabled,
		Supported:        true,
		Iface:            stewards.SideStoreIface,
		TargetIP:         stewards.SideStorePeerIP,
		PacketsReflected: b.sideStorePackets,
		BytesReflected:   b.sideStoreBytes,
		LastActive:       b.sideStoreLastAt,
	}
}

func (b *Backend) SideStore() stewards.SideStoreStatus {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.sideStoreStatusLocked()
}

func (b *Backend) SetSideStore(_ context.Context, enabled bool) (stewards.SideStoreStatus, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.sideStoreEnabled = enabled
	if enabled && b.sideStorePackets == 0 {
		b.sideStorePackets = 12
		b.sideStoreBytes = 3840
		b.sideStoreLastAt = b.now().UTC().Format(time.RFC3339)
	}
	return b.sideStoreStatusLocked(), nil
}
