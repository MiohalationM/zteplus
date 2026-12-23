package devmock

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"errors"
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

func (b *Backend) onboardingStatusLocked() model.OnboardingStatus {
	return model.OnboardingStatus{
		Needed:          b.onboardingForced && !b.onboardingDone && !b.onboardingDismissed,
		Completed:       b.onboardingDone,
		HasSubscription: false,
		SmartRouting:    false,
		HasAdblock:      b.cfg.Adblock.Enabled,
	}
}

// SetOnboarding simulates the persisted first-run wizard state.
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
	checkState := "unchecked"
	if !b.cfg.Update.OnlineEnabledOrDefault() {
		checkState = "disabled"
	} else if b.updateLastCheck != nil {
		if b.updateLastCheck.HasUpdate {
			checkState = "update_available"
		} else {
			checkState = "up_to_date"
		}
	}
	out := server.UpdateStatus{
		Version: model.Version, Build: "dev-mock",
		PackagePath: "/Plugin/zteplus/bin/zteplus.xz", PackageExists: true,
		PackageSHA256: b.updatePkgSHA, PackageSize: b.updatePkgSize,
		State: b.updateState, Pending: b.updateState.Pending,
		ManifestURL:        b.cfg.Update.ManifestURL,
		DefaultManifestURL: config.DefaultUpdateManifestURL,
		OnlineEnabled:      b.cfg.Update.OnlineEnabledOrDefault(),
		AutoCheck:          b.cfg.Update.AutoCheckOrDefault(),
		CheckState:         checkState,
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
		if u != b.cfg.Update.ManifestURL {
			b.updateLastCheck = nil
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
