package workflow

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"path"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
)

// DefaultOfficialCDNBase is the official Cloudflare-accelerated mirror origin
// for MiohalationM/zteplus GitHub Releases assets.
const DefaultOfficialCDNBase = "https://dl.zteplus.org/"

// DefaultGitHubMirrorPrefixes are the built-in HTTPS acceleration prefixes used
// as primary/fallback mirrors for GitHub Releases downloads.
// All fetched manifests remain Ed25519-verified against BuiltinReleasePublicKey
// and all binaries remain SHA-256 verified.
var DefaultGitHubMirrorPrefixes = []string{
	DefaultOfficialCDNBase,
	"https://gh-proxy.org/",
	"https://edgeone.gh-proxy.org/",
	"https://gh-proxy.com/",
}

// DefaultReleasePageURL is the official GitHub Releases page shown in update checks.
const DefaultReleasePageURL = "https://github.com/MiohalationM/zteplus/releases/latest"

type mirrorCandidate struct {
	URL    string
	Prefix string // empty for direct canonical URL
}

// IsGitHubReleaseURL reports whether rawURL points to a GitHub Releases host
// eligible for HTTPS mirror prefix acceleration.
func IsGitHubReleaseURL(rawURL string) bool {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" {
		return false
	}
	u, err := url.Parse(trimmed)
	if err != nil || !strings.EqualFold(u.Scheme, "https") || u.User != nil {
		return false
	}
	switch strings.ToLower(u.Host) {
	case "github.com", "objects.githubusercontent.com", "release-assets.githubusercontent.com":
		return strings.HasPrefix(u.Path, "/") && len(u.Path) > 1
	default:
		return false
	}
}

func normalizeCustomMirrorPrefix(customPrefix string) (string, error) {
	if customPrefix == "" {
		return "", nil
	}
	for _, r := range customPrefix {
		if r < 0x20 || r == 0x7f || unicode.IsSpace(r) {
			return "", fmt.Errorf("workflow: 自定义加速镜像前缀包含非法空白或控制字符")
		}
	}
	u, err := url.Parse(customPrefix)
	if err != nil || u.Scheme == "" || u.Host == "" || u.Hostname() == "" || u.Opaque != "" {
		return "", fmt.Errorf("workflow: 自定义加速镜像前缀格式无效，请使用完整的 https:// 地址")
	}
	if !strings.EqualFold(u.Scheme, "https") {
		return "", fmt.Errorf("workflow: 自定义加速镜像前缀必须使用 https:// 协议")
	}
	if u.User != nil {
		return "", fmt.Errorf("workflow: 自定义加速镜像前缀不允许包含用户名或密码凭据")
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return "", fmt.Errorf("workflow: 自定义加速镜像前缀不允许包含查询参数或锚点")
	}
	normalized := customPrefix
	if !strings.HasSuffix(normalized, "/") {
		normalized += "/"
	}
	if _, err := url.Parse(normalized + "https://github.com/test"); err != nil {
		return "", fmt.Errorf("workflow: 自定义加速镜像前缀无法拼接有效下载地址: %w", err)
	}
	return normalized, nil
}

func normalizeBuiltinMirrorPrefix(prefix string) string {
	p := strings.TrimSpace(prefix)
	if p == "" {
		return ""
	}
	if !strings.HasSuffix(p, "/") {
		p += "/"
	}
	return p
}

func validateMirrorConfig(mode, customPrefix string) (string, string, error) {
	normMode := strings.ToLower(strings.TrimSpace(mode))
	switch normMode {
	case "", "auto", "mirror", "direct":
	default:
		return "", "", fmt.Errorf("workflow: 未知的下载加速模式 %q（支持 auto | mirror | direct）", mode)
	}
	normPrefix, err := normalizeCustomMirrorPrefix(customPrefix)
	if err != nil {
		return "", "", err
	}
	return normMode, normPrefix, nil
}

// MirrorCandidates builds the ordered, deduplicated download URL list for rawURL
// according to mode (""/"auto", "mirror", "direct") and an optional custom HTTPS
// mirror prefix. Non-GitHub URLs are never proxied.
func MirrorCandidates(rawURL, mode, customPrefix string) ([]string, error) {
	cands, err := mirrorCandidatesWithPreferred(rawURL, mode, customPrefix, "")
	if err != nil {
		return nil, err
	}
	out := make([]string, len(cands))
	for i, c := range cands {
		out[i] = c.URL
	}
	return out, nil
}

// OfficialCDNURL maps an official MiohalationM/zteplus GitHub Releases URL to
// its corresponding path on https://dl.zteplus.org/ ("/<tag|latest>/<asset>").
// Non-official URLs return ("", false).
func OfficialCDNURL(rawURL string) (string, bool) {
	trimmed := strings.TrimSpace(rawURL)
	u, err := url.Parse(trimmed)
	if err != nil || !strings.EqualFold(u.Scheme, "https") || !strings.EqualFold(u.Host, "github.com") ||
		u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return "", false
	}
	const latestPrefix = "/MiohalationM/zteplus/releases/latest/download/"
	if strings.HasPrefix(u.Path, latestPrefix) {
		asset := strings.TrimPrefix(u.Path, latestPrefix)
		if asset != "" && !strings.Contains(asset, "/") && asset != "." && asset != ".." {
			return DefaultOfficialCDNBase + "latest/" + asset, true
		}
		return "", false
	}
	const tagPrefix = "/MiohalationM/zteplus/releases/download/"
	if strings.HasPrefix(u.Path, tagPrefix) {
		rest := strings.TrimPrefix(u.Path, tagPrefix)
		parts := strings.Split(rest, "/")
		if len(parts) == 2 && parts[0] != "" && parts[1] != "" &&
			parts[0] != "." && parts[0] != ".." && parts[1] != "." && parts[1] != ".." {
			return DefaultOfficialCDNBase + parts[0] + "/" + parts[1], true
		}
	}
	return "", false
}

func rewriteMirrorURL(prefix, rawURL string) (string, bool) {
	if prefix == "" {
		return rawURL, true
	}
	if strings.EqualFold(prefix, DefaultOfficialCDNBase) {
		return OfficialCDNURL(rawURL)
	}
	return prefix + rawURL, true
}

func mirrorCandidatesWithPreferred(rawURL, mode, customPrefix, preferredPrefix string) ([]mirrorCandidate, error) {
	normMode, normCustom, err := validateMirrorConfig(mode, customPrefix)
	if err != nil {
		return nil, err
	}
	trimmed := strings.TrimSpace(rawURL)
	if !IsGitHubReleaseURL(trimmed) {
		return []mirrorCandidate{{URL: trimmed}}, nil
	}
	if normMode == "direct" {
		return []mirrorCandidate{{URL: trimmed}}, nil
	}

	var ordered []mirrorCandidate
	seen := map[string]bool{}
	add := func(prefix string) {
		u, ok := rewriteMirrorURL(prefix, trimmed)
		if !ok || seen[u] {
			return
		}
		seen[u] = true
		ordered = append(ordered, mirrorCandidate{URL: u, Prefix: prefix})
	}

	if pref := normalizeBuiltinMirrorPrefix(preferredPrefix); pref != "" {
		add(pref)
	}

	switch normMode {
	case "mirror":
		if normCustom != "" {
			add(normCustom)
		}
		for _, p := range DefaultGitHubMirrorPrefixes {
			if np := normalizeBuiltinMirrorPrefix(p); np != "" {
				add(np)
			}
		}
		add("")
	default: // "" or "auto"
		if normCustom != "" {
			add(normCustom)
		}
		// Prefer official Cloudflare-accelerated mirror first when applicable,
		// then GitHub direct, then third-party proxy fallbacks.
		add(DefaultOfficialCDNBase)
		add("")
		for _, p := range DefaultGitHubMirrorPrefixes {
			if np := normalizeBuiltinMirrorPrefix(p); np != "" {
				add(np)
			}
		}
	}
	return ordered, nil
}

// unwrapMirroredURL strips a known or generic HTTPS mirror prefix wrapping an
// official GitHub URL so signature policy cannot be bypassed via mirror URLs.
func unwrapMirroredURL(rawURL string) string {
	trimmed := strings.TrimSpace(rawURL)
	low := strings.ToLower(trimmed)
	if strings.HasPrefix(low, strings.ToLower(DefaultOfficialCDNBase)) {
		rest := trimmed[len(DefaultOfficialCDNBase):]
		parts := strings.Split(rest, "/")
		if len(parts) == 2 && parts[0] != "" && parts[1] != "" {
			if parts[0] == "latest" {
				return "https://github.com/MiohalationM/zteplus/releases/latest/download/" + parts[1]
			}
			return "https://github.com/MiohalationM/zteplus/releases/download/" + parts[0] + "/" + parts[1]
		}
	}
	for _, prefix := range DefaultGitHubMirrorPrefixes {
		np := normalizeBuiltinMirrorPrefix(prefix)
		if np != "" && !strings.EqualFold(np, DefaultOfficialCDNBase) && strings.HasPrefix(low, strings.ToLower(np)) {
			return trimmed[len(np):]
		}
	}
	if strings.HasPrefix(low, "https://") {
		if idx := strings.Index(low, "/https://github.com/"); idx > len("https://") {
			return trimmed[idx+1:]
		}
	}
	return trimmed
}

func mirrorSourceLabel(prefix string) string {
	if prefix == "" {
		return "GitHub 直连"
	}
	if strings.EqualFold(prefix, DefaultOfficialCDNBase) {
		return "官方加速 dl.zteplus.org"
	}
	if u, err := url.Parse(prefix); err == nil && u.Host != "" {
		return "镜像 " + u.Host
	}
	return "加速镜像"
}

// fetchManifestWithMirror fetches and validates a release manifest using mirror
// fallback according to opts.MirrorMode / opts.MirrorPrefix.
//
// Security invariant: validateReleaseManifest is ALWAYS called with canonicalURL
// (never the rewritten mirror URL), so official GitHub release feeds always
// enforce Ed25519 signature verification against BuiltinReleasePublicKey.
func fetchManifestWithMirror(ctx context.Context, deps Deps, canonicalURL string, opts InstallOptions, emit ProgressFunc) (releaseManifest, string, error) {
	if deps.DownloadArtifact == nil {
		return releaseManifest{}, "", fmt.Errorf("workflow: 未配置在线下载客户端")
	}
	cands, err := mirrorCandidatesWithPreferred(canonicalURL, opts.MirrorMode, opts.MirrorPrefix, "")
	if err != nil {
		return releaseManifest{}, "", err
	}

	var (
		lastErr error
		sigErr  error
	)
	for i, cand := range cands {
		if ctxErr := ctx.Err(); ctxErr != nil {
			if lastErr != nil {
				return releaseManifest{}, "", lastErr
			}
			return releaseManifest{}, "", fmt.Errorf("workflow: 下载发布清单已取消: %w", ctxErr)
		}
		data, dlErr := deps.DownloadArtifact(ctx, cand.URL, "")
		if dlErr != nil {
			lastErr = fmt.Errorf("workflow: 下载发布清单失败: %w", dlErr)
			if ctx.Err() != nil || errors.Is(dlErr, context.Canceled) {
				return releaseManifest{}, "", lastErr
			}
			if i < len(cands)-1 {
				Emit(emit, StepUpload, TotalSteps, "发布清单源不可用，切换备用源",
					fmt.Sprintf("%s 失败，尝试 %s", mirrorSourceLabel(cand.Prefix), mirrorSourceLabel(cands[i+1].Prefix)),
					LevelWarn, 16)
			}
			continue
		}

		var m releaseManifest
		if unmarshalErr := json.Unmarshal(data, &m); unmarshalErr != nil {
			lastErr = fmt.Errorf("workflow: 发布清单格式错误: %w", unmarshalErr)
			if i < len(cands)-1 {
				Emit(emit, StepUpload, TotalSteps, "发布清单格式异常，切换备用源",
					fmt.Sprintf("%s 返回非预期内容，尝试 %s", mirrorSourceLabel(cand.Prefix), mirrorSourceLabel(cands[i+1].Prefix)),
					LevelWarn, 16)
			}
			continue
		}

		if valErr := validateReleaseManifest(m, canonicalURL, opts); valErr != nil {
			if errors.Is(valErr, ErrManifestSignature) {
				sigErr = valErr
			}
			lastErr = valErr
			// Fail closed immediately when the direct canonical origin itself
			// returns a manifest that fails cryptographic signature or schema checks.
			if cand.Prefix == "" {
				return releaseManifest{}, "", valErr
			}
			if i < len(cands)-1 {
				Emit(emit, StepUpload, TotalSteps, "镜像发布清单校验未通过，切换备用源",
					fmt.Sprintf("%s 校验失败，尝试 %s", mirrorSourceLabel(cand.Prefix), mirrorSourceLabel(cands[i+1].Prefix)),
					LevelWarn, 16)
			}
			continue
		}

		if cand.Prefix != "" {
			Emit(emit, StepUpload, TotalSteps, "已通过加速镜像验证发布清单", mirrorSourceLabel(cand.Prefix), LevelInfo, 17)
		}
		return m, cand.Prefix, nil
	}

	if sigErr != nil {
		return releaseManifest{}, "", sigErr
	}
	if lastErr != nil {
		return releaseManifest{}, "", lastErr
	}
	return releaseManifest{}, "", fmt.Errorf("workflow: 下载发布清单失败")
}

const (
	maxReleaseNotesRunes     = 4000
	dlProgressEmitInterval   = 150 * time.Millisecond
	dlProgressEmitBytesDelta = int64(64 << 10)
)

// DownloadProgressFunc receives live artifact download progress metrics.
// total is -1 when the server omits Content-Length.
type DownloadProgressFunc func(downloaded, total, speedBps int64)

type downloadProgressCtxKey struct{}

// WithDownloadProgress attaches a live download progress callback to ctx.
func WithDownloadProgress(ctx context.Context, fn DownloadProgressFunc) context.Context {
	if fn == nil {
		return ctx
	}
	return context.WithValue(ctx, downloadProgressCtxKey{}, fn)
}

// DownloadProgressFromContext retrieves the DownloadProgressFunc stored in ctx, if any.
func DownloadProgressFromContext(ctx context.Context) DownloadProgressFunc {
	if ctx == nil {
		return nil
	}
	fn, _ := ctx.Value(downloadProgressCtxKey{}).(DownloadProgressFunc)
	return fn
}

func formatCompactBytes(b int64) string {
	if b < 0 {
		b = 0
	}
	switch {
	case b >= 1<<20:
		return fmt.Sprintf("%.2f MiB", float64(b)/(1<<20))
	case b >= 1<<10:
		return fmt.Sprintf("%.1f KiB", float64(b)/(1<<10))
	default:
		return fmt.Sprintf("%d B", b)
	}
}

func sanitizeReleaseNotes(raw string) string {
	s := strings.ReplaceAll(raw, "\r\n", "\n")
	s = strings.ReplaceAll(s, "\r", "\n")
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	runes := []rune(s)
	if len(runes) > maxReleaseNotesRunes {
		return strings.TrimRightFunc(string(runes[:maxReleaseNotesRunes-1]), unicode.IsSpace) + "…"
	}
	return s
}

// downloadArtifactWithMirror downloads a release binary verified by wantSHA256,
// preferring preferredPrefix (the mirror that won during manifest fetch) before
// trying the remaining mirrors and direct GitHub.
func downloadArtifactWithMirror(
	ctx context.Context,
	deps Deps,
	rawURL string,
	wantSHA256 string,
	opts InstallOptions,
	preferredPrefix string,
	emit ProgressFunc,
) ([]byte, string, error) {
	if deps.DownloadArtifact == nil {
		return nil, "", fmt.Errorf("workflow: 未配置在线下载客户端")
	}
	cands, err := mirrorCandidatesWithPreferred(rawURL, opts.MirrorMode, opts.MirrorPrefix, preferredPrefix)
	if err != nil {
		return nil, "", err
	}

	parentProgress := DownloadProgressFromContext(ctx)
	var lastErr error
	for i, cand := range cands {
		if ctxErr := ctx.Err(); ctxErr != nil {
			if lastErr != nil {
				return nil, "", lastErr
			}
			return nil, "", ctxErr
		}
		dlCtx := ctx
		if emit != nil {
			srcLabel := mirrorSourceLabel(cand.Prefix)
			title := "正在下载并校验更新包（" + srcLabel + "）"
			var (
				mu            sync.Mutex
				lastEmitAt    time.Time
				lastEmitBytes int64
			)
			dlCtx = WithDownloadProgress(ctx, func(downloaded, total, speedBps int64) {
				if parentProgress != nil {
					parentProgress(downloaded, total, speedBps)
				}
				now := time.Now()
				isFinal := total > 0 && downloaded >= total
				mu.Lock()
				if !lastEmitAt.IsZero() && !isFinal &&
					now.Sub(lastEmitAt) < dlProgressEmitInterval &&
					downloaded-lastEmitBytes < dlProgressEmitBytesDelta {
					mu.Unlock()
					return
				}
				lastEmitAt = now
				lastEmitBytes = downloaded
				mu.Unlock()

				detail := "已下载 " + formatCompactBytes(downloaded)
				pct := 45
				if total > 0 {
					detail = formatCompactBytes(downloaded) + " / " + formatCompactBytes(total)
					ratio := float64(downloaded) / float64(total)
					if ratio < 0 {
						ratio = 0
					} else if ratio > 1 {
						ratio = 1
					}
					pct = 20 + int(ratio*68+0.5)
					if pct < 20 {
						pct = 20
					} else if pct > 88 {
						pct = 88
					}
				}
				if speedBps > 0 {
					detail += " · " + formatCompactBytes(speedBps) + "/s"
				}
				Emit(emit, StepUpload, TotalSteps, title, detail, LevelInfo, pct)
			})
		}
		data, dlErr := deps.DownloadArtifact(dlCtx, cand.URL, wantSHA256)
		if dlErr == nil {
			return data, cand.Prefix, nil
		}
		lastErr = dlErr
		if ctx.Err() != nil || errors.Is(dlErr, context.Canceled) {
			return nil, "", dlErr
		}
		if i < len(cands)-1 {
			Emit(emit, StepUpload, TotalSteps, "产物下载失败，切换备用源",
				fmt.Sprintf("%s 失败，尝试 %s", mirrorSourceLabel(cand.Prefix), mirrorSourceLabel(cands[i+1].Prefix)),
				LevelWarn, 18)
		}
	}
	return nil, "", lastErr
}

// UpdateCheckOptions configures CheckUpdates and DownloadVerifiedToolUpdate.
type UpdateCheckOptions struct {
	ManifestURL          string   `json:"manifest_url,omitempty"`
	MirrorMode           string   `json:"mirror_mode,omitempty"`
	MirrorPrefix         string   `json:"mirror_prefix,omitempty"`
	CurrentToolVersion   string   `json:"current_tool_version,omitempty"`
	CurrentRouterVersion string   `json:"current_router_version,omitempty"`
	RouterProduct        string   `json:"router_product,omitempty"`
	TargetOS             string   `json:"target_os,omitempty"`
	TargetArch           string   `json:"target_arch,omitempty"`
	ReleasePublicKeys    []string `json:"release_public_keys,omitempty"`
}

// UpdateCheckResult reports the signed latest release version compared against
// the current ZTEPlus-Tool and router daemon versions.
type UpdateCheckResult struct {
	Status                string `json:"status,omitempty"` // "up_to_date" | "update_available" | "source_unreachable" | "unchecked"
	LatestVersion         string `json:"latest_version"`
	LatestRouterVersion   string `json:"latest_router_version,omitempty"`
	Build                 string `json:"build,omitempty"`
	PublishedAt           string `json:"published_at,omitempty"`
	Notes                 string `json:"notes,omitempty"`
	CurrentToolVersion    string `json:"current_tool_version,omitempty"`
	CurrentRouterVersion  string `json:"current_router_version,omitempty"`
	ToolUpdateAvailable   bool   `json:"tool_update_available"`
	RouterUpdateAvailable bool   `json:"router_update_available"`
	ToolAssetName         string `json:"tool_asset_name,omitempty"`
	ToolAssetURL          string `json:"tool_asset_url,omitempty"`
	ToolAssetSHA256       string `json:"tool_asset_sha256,omitempty"`
	SelfUpdateSupported   bool   `json:"self_update_supported"`
	UsedMirror            string `json:"used_mirror,omitempty"`
	ReleasePageURL        string `json:"release_page_url"`
}

// DownloadedToolUpdate holds an Ed25519-manifest + SHA-256 verified ZTEPlus-Tool
// release asset downloaded in memory for safe self-update staging.
type DownloadedToolUpdate struct {
	Version    string `json:"version"`
	AssetName  string `json:"asset_name"`
	SHA256     string `json:"sha256"`
	UsedMirror string `json:"used_mirror,omitempty"`
	Data       []byte `json:"-"`
}

func resolveToolTarget(opts UpdateCheckOptions) (string, string) {
	targetOS := strings.ToLower(strings.TrimSpace(opts.TargetOS))
	if targetOS == "" {
		targetOS = runtime.GOOS
	}
	targetArch := strings.ToLower(strings.TrimSpace(opts.TargetArch))
	if targetArch == "" {
		targetArch = runtime.GOARCH
	}
	return targetOS, targetArch
}

func isSelfUpdateOS(goos string) bool {
	switch goos {
	case "windows", "darwin", "linux", "android":
		return true
	default:
		return false
	}
}

func isValidHTTPSAssetURL(rawURL string) bool {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	return err == nil && strings.EqualFold(u.Scheme, "https") && u.Host != ""
}

func pickToolEntry(m releaseManifest, targetOS, targetArch string) (releaseEntry, bool) {
	wantKind := "tool-" + targetOS + "-" + targetArch
	for _, e := range m.Files {
		if strings.EqualFold(strings.TrimSpace(e.Kind), wantKind) {
			return e, true
		}
	}
	prefix := "zteplus-tool-" + targetOS + "-" + targetArch
	for _, e := range m.Files {
		nameLower := strings.ToLower(strings.TrimSpace(e.Name))
		if !strings.HasPrefix(nameLower, prefix) {
			continue
		}
		if len(nameLower) == len(prefix) {
			return e, true
		}
		switch nameLower[len(prefix)] {
		case '.', '-', '_':
			return e, true
		}
	}
	return releaseEntry{}, false
}

func resolveToolAssetName(entry releaseEntry) string {
	if name := strings.TrimSpace(entry.Name); name != "" {
		return name
	}
	if u, err := url.Parse(strings.TrimSpace(entry.URL)); err == nil {
		if base := path.Base(u.Path); base != "" && base != "." && base != "/" {
			return base
		}
	}
	return ""
}

// CheckUpdates fetches and verifies the signed release manifest (with mirror
// fallback) and compares its version against the local tool and router versions.
func CheckUpdates(ctx context.Context, deps Deps, opts UpdateCheckOptions) (*UpdateCheckResult, error) {
	manifestURL := strings.TrimSpace(opts.ManifestURL)
	if manifestURL == "" {
		manifestURL = DefaultManifestURL
	}
	instOpts := InstallOptions{
		ManifestURL:       manifestURL,
		MirrorMode:        opts.MirrorMode,
		MirrorPrefix:      opts.MirrorPrefix,
		ReleasePublicKeys: opts.ReleasePublicKeys,
	}
	m, usedPrefix, err := fetchManifestWithMirror(ctx, deps, manifestURL, instOpts, nil)
	if err != nil {
		return nil, err
	}

	latest := strings.TrimSpace(m.Version)
	curTool := strings.TrimSpace(opts.CurrentToolVersion)
	curRouter := strings.TrimSpace(opts.CurrentRouterVersion)

	_, latestOK := parseSemver(latest)
	toolAvail := false
	if latestOK {
		if _, ok := parseSemver(curTool); ok && CompareSemver(curTool, latest) < 0 {
			toolAvail = true
		}
	}
	routerProduct := strings.ToLower(strings.TrimSpace(opts.RouterProduct))
	if routerProduct == "" {
		routerProduct = "zteplus"
	}
	routerEntry, hasRouterEntry := m.pick(routerProduct)
	var targetRouterVer string
	if routerProduct == "zteplus-lite" || routerProduct == "zteplus-lite-arm64" {
		targetRouterVer = strings.TrimSpace(firstNonEmpty(routerEntry.Version, m.LiteVersion, m.Version))
	} else {
		targetRouterVer = strings.TrimSpace(m.Version)
	}
	routerAvail := false
	if hasRouterEntry && isValidSHA256Hex(routerEntry.SHA256) {
		if _, ok := parseSemver(targetRouterVer); ok {
			if _, ok := parseSemver(curRouter); ok && CompareSemver(curRouter, targetRouterVer) < 0 {
				routerAvail = true
			}
		}
	}

	targetOS, targetArch := resolveToolTarget(opts)
	var (
		assetName           string
		assetURL            string
		assetSHA            string
		selfUpdateSupported bool
	)
	manifestVerified := strings.TrimSpace(m.ManifestSignature) != ""
	if entry, ok := pickToolEntry(m, targetOS, targetArch); ok {
		assetName = resolveToolAssetName(entry)
		assetURL = strings.TrimSpace(entry.URL)
		assetSHA = strings.ToLower(strings.TrimSpace(entry.SHA256))
		if manifestVerified && isSelfUpdateOS(targetOS) && isValidHTTPSAssetURL(assetURL) && isValidSHA256Hex(assetSHA) {
			selfUpdateSupported = true
		}
	}

	status := "up_to_date"
	if toolAvail || routerAvail {
		status = "update_available"
	}
	return &UpdateCheckResult{
		Status:                status,
		LatestVersion:         latest,
		LatestRouterVersion:   targetRouterVer,
		Build:                 strings.TrimSpace(m.Build),
		PublishedAt:           strings.TrimSpace(m.PublishedAt),
		Notes:                 sanitizeReleaseNotes(m.Notes),
		CurrentToolVersion:    curTool,
		CurrentRouterVersion:  curRouter,
		ToolUpdateAvailable:   toolAvail,
		RouterUpdateAvailable: routerAvail,
		ToolAssetName:         assetName,
		ToolAssetURL:          assetURL,
		ToolAssetSHA256:       assetSHA,
		SelfUpdateSupported:   selfUpdateSupported,
		UsedMirror:            usedPrefix,
		ReleasePageURL:        DefaultReleasePageURL,
	}, nil
}

// DownloadVerifiedToolUpdate fetches and Ed25519-verifies manifest.json,
// locates the matching tool-<os>-<arch> release asset, downloads it with mirror
// fallback (preferring the mirror that won during manifest fetch), and verifies
// its SHA-256 digest before returning the payload.
func DownloadVerifiedToolUpdate(ctx context.Context, deps Deps, opts UpdateCheckOptions, emit ProgressFunc) (*DownloadedToolUpdate, error) {
	targetOS, targetArch := resolveToolTarget(opts)
	if !isSelfUpdateOS(targetOS) {
		return nil, fmt.Errorf("workflow: 当前平台 %s/%s 暂不支持应用内自动更新", targetOS, targetArch)
	}
	manifestURL := strings.TrimSpace(opts.ManifestURL)
	if manifestURL == "" {
		manifestURL = DefaultManifestURL
	}
	instOpts := InstallOptions{
		ManifestURL:              manifestURL,
		MirrorMode:               opts.MirrorMode,
		MirrorPrefix:             opts.MirrorPrefix,
		ReleasePublicKeys:        opts.ReleasePublicKeys,
		RequireManifestSignature: true,
	}

	Emit(emit, StepPreflight, TotalSteps, "获取并校验签名发布清单", targetOS+"/"+targetArch, LevelInfo, 10)
	m, manifestMirror, err := fetchManifestWithMirror(ctx, deps, manifestURL, instOpts, emit)
	if err != nil {
		return nil, err
	}

	entry, ok := pickToolEntry(m, targetOS, targetArch)
	if !ok {
		return nil, fmt.Errorf("workflow: 发布清单中未包含适用于 %s/%s 的工具箱安装包", targetOS, targetArch)
	}
	assetURL := strings.TrimSpace(entry.URL)
	if !isValidHTTPSAssetURL(assetURL) {
		return nil, fmt.Errorf("workflow: 发布清单中工具箱安装包下载地址无效")
	}
	wantSHA := strings.ToLower(strings.TrimSpace(entry.SHA256))
	if !isValidSHA256Hex(wantSHA) {
		return nil, fmt.Errorf("workflow: 发布清单中工具箱安装包缺少有效的 64 位 SHA-256 校验值")
	}
	assetName := resolveToolAssetName(entry)
	if assetName == "" {
		assetName = fmt.Sprintf("ZTEPlus-Tool-%s-%s", targetOS, targetArch)
	}

	// Defense in depth: verify SHA-256 inside the downloader wrapper so even a
	// custom transport cannot return corrupted bytes and triggers mirror fallback.
	verifiedDeps := deps
	if deps.DownloadArtifact != nil {
		origDL := deps.DownloadArtifact
		verifiedDeps.DownloadArtifact = func(dlCtx context.Context, rawURL, expectedSHA string) ([]byte, error) {
			data, dlErr := origDL(dlCtx, rawURL, expectedSHA)
			if dlErr != nil {
				return nil, dlErr
			}
			if expected := strings.ToLower(strings.TrimSpace(expectedSHA)); expected != "" {
				sum := sha256.Sum256(data)
				got := hex.EncodeToString(sum[:])
				if got != expected {
					return nil, fmt.Errorf("workflow: 下载产物 SHA-256 校验失败（got %s, want %s）", got, expected)
				}
			}
			return data, nil
		}
	}

	Emit(emit, StepUpload, TotalSteps, "正在下载并校验工具箱更新包", assetName, LevelInfo, 20)
	data, usedMirror, err := downloadArtifactWithMirror(ctx, verifiedDeps, assetURL, wantSHA, instOpts, manifestMirror, emit)
	if err != nil {
		return nil, fmt.Errorf("workflow: 下载工具箱更新包失败: %w", err)
	}

	Emit(emit, StepDone, TotalSteps, "工具箱更新包下载并校验完成", assetName, LevelDone, 100)
	return &DownloadedToolUpdate{
		Version:    strings.TrimSpace(m.Version),
		AssetName:  assetName,
		SHA256:     wantSHA,
		UsedMirror: usedMirror,
		Data:       data,
	}, nil
}

type semverParts struct {
	nums   []int
	pre    []string
	hasPre bool
}

func parseSemver(raw string) (semverParts, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return semverParts{}, false
	}
	if strings.HasPrefix(s, "v") || strings.HasPrefix(s, "V") {
		s = s[1:]
	}
	if plus := strings.IndexByte(s, '+'); plus >= 0 {
		s = s[:plus]
	}
	if s == "" {
		return semverParts{}, false
	}
	core := s
	var pre []string
	hasPre := false
	if dash := strings.IndexByte(s, '-'); dash >= 0 {
		core = s[:dash]
		preStr := s[dash+1:]
		if preStr == "" {
			return semverParts{}, false
		}
		pre = strings.Split(preStr, ".")
		for _, id := range pre {
			if id == "" {
				return semverParts{}, false
			}
		}
		hasPre = true
	}
	parts := strings.Split(core, ".")
	if len(parts) == 0 {
		return semverParts{}, false
	}
	nums := make([]int, len(parts))
	for i, p := range parts {
		if p == "" || !isAllDigits(p) {
			return semverParts{}, false
		}
		n, err := strconv.Atoi(p)
		if err != nil {
			return semverParts{}, false
		}
		nums[i] = n
	}
	for len(nums) < 3 {
		nums = append(nums, 0)
	}
	return semverParts{nums: nums, pre: pre, hasPre: hasPre}, true
}

func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// CompareSemver compares two semantic version strings (supporting optional "v"
// prefix, build metadata ignored per SemVer 2.0.0, and prerelease < final).
// Returns -1 if a < b, 0 if a == b, and 1 if a > b.
func CompareSemver(a, b string) int {
	pa, aOK := parseSemver(a)
	pb, bOK := parseSemver(b)
	if !aOK || !bOK {
		if aOK && !bOK {
			return 1
		}
		if !aOK && bOK {
			return -1
		}
		return strings.Compare(strings.TrimSpace(a), strings.TrimSpace(b))
	}

	maxLen := len(pa.nums)
	if len(pb.nums) > maxLen {
		maxLen = len(pb.nums)
	}
	for i := 0; i < maxLen; i++ {
		ai, bi := 0, 0
		if i < len(pa.nums) {
			ai = pa.nums[i]
		}
		if i < len(pb.nums) {
			bi = pb.nums[i]
		}
		if ai < bi {
			return -1
		}
		if ai > bi {
			return 1
		}
	}

	switch {
	case !pa.hasPre && !pb.hasPre:
		return 0
	case !pa.hasPre && pb.hasPre:
		return 1
	case pa.hasPre && !pb.hasPre:
		return -1
	}

	minPre := len(pa.pre)
	if len(pb.pre) < minPre {
		minPre = len(pb.pre)
	}
	for i := 0; i < minPre; i++ {
		ai, bi := pa.pre[i], pb.pre[i]
		if ai == bi {
			continue
		}
		aDig, bDig := isAllDigits(ai), isAllDigits(bi)
		switch {
		case aDig && bDig:
			an, aErr := strconv.Atoi(ai)
			bn, bErr := strconv.Atoi(bi)
			if aErr == nil && bErr == nil {
				if an < bn {
					return -1
				}
				if an > bn {
					return 1
				}
				continue
			}
			return strings.Compare(ai, bi)
		case aDig && !bDig:
			// SemVer 2.0.0 §11.4.3: numeric identifiers always have lower precedence.
			return -1
		case !aDig && bDig:
			return 1
		default:
			if ai < bi {
				return -1
			}
			return 1
		}
	}
	if len(pa.pre) < len(pb.pre) {
		return -1
	}
	if len(pa.pre) > len(pb.pre) {
		return 1
	}
	return 0
}
