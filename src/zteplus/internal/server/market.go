package server

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"math"
	"net"
	"net/http"
	"net/url"
	"os"
	"reflect"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"

	"zteplus/internal/auth"
	"zteplus/internal/config"
	"zteplus/internal/model"
	"zteplus/internal/rpkg"
	"zteplus/internal/rpkghost"
)

type marketQuery struct {
	Query       string `json:"query"`
	Sort        string `json:"sort,omitempty"`
	Repo        string `json:"repo"`
	Package     int64  `json:"package"`
	Key         int64  `json:"key"`
	Install     bool   `json:"install"`
	Refresh     bool   `json:"refresh,omitempty"`
	OpID        string `json:"op_id,omitempty"`
	IncludeRepo bool   `json:"include_repo,omitempty"`
	Storage     string `json:"storage,omitempty"`
}

type marketRepo struct {
	Name        string   `json:"full_name"`
	Summary     string   `json:"description"`
	Stars       int      `json:"stargazers_count"`
	Forks       int      `json:"forks_count,omitempty"`
	UpdatedAt   string   `json:"updated_at,omitempty"`
	PushedAt    string   `json:"pushed_at,omitempty"`
	Topics      []string `json:"topics,omitempty"`
	TopicsKnown bool     `json:"topics_known,omitempty"`
	HTMLURL     string   `json:"html_url,omitempty"`
	Archived    bool     `json:"archived"`
}

type marketAsset struct {
	ID          int64  `json:"id"`
	Name        string `json:"name"`
	Size        int64  `json:"size"`
	State       string `json:"state"`
	Downloads   int    `json:"download_count,omitempty"`
	Variant     string `json:"variant,omitempty"` // "full" | "slim" | "shared" | ""
	ArchMatch   bool   `json:"arch_match"`        // matches current host arch or "any"/unspecified
	FitsStorage bool   `json:"fits_storage"`      // fits within effective internal flash budget
	FitsUSB     bool   `json:"fits_usb"`
	sha256Hex   string `json:"-"`
	downloadURL string `json:"-"`
}

type rawMarketAsset struct {
	ID                 int64  `json:"id"`
	Name               string `json:"name"`
	Size               int64  `json:"size"`
	State              string `json:"state"`
	Downloads          int    `json:"download_count,omitempty"`
	Digest             string `json:"digest,omitempty"`
	BrowserDownloadURL string `json:"browser_download_url,omitempty"`
}

type rawMarketRelease struct {
	Tag         string           `json:"tag_name"`
	Name        string           `json:"name,omitempty"`
	PublishedAt string           `json:"published_at,omitempty"`
	HTMLURL     string           `json:"html_url,omitempty"`
	Body        string           `json:"body,omitempty"`
	Assets      []rawMarketAsset `json:"assets"`
}

type marketRelease struct {
	Tag                      string            `json:"tag_name"`
	Name                     string            `json:"name,omitempty"`
	PublishedAt              string            `json:"published_at,omitempty"`
	HTMLURL                  string            `json:"html_url,omitempty"`
	Body                     string            `json:"body,omitempty"`
	TotalDownloads           int               `json:"total_downloads"`
	RepoTopics               []string          `json:"repo_topics,omitempty"`
	RepoTopicsKnown          bool              `json:"repo_topics_known,omitempty"`
	RepoStars                int               `json:"repo_stars,omitempty"`
	RepoHTMLURL              string            `json:"repo_html_url,omitempty"`
	RecommendedPackageID     int64             `json:"recommended_package_id,omitempty"`
	RecommendedReason        string            `json:"recommended_reason,omitempty"`
	HostArch                 string            `json:"host_arch,omitempty"`
	PluginFreeBytes          int64             `json:"plugin_free_bytes,omitempty"`
	PluginBudgetBytes        int64             `json:"plugin_budget_bytes,omitempty"`
	USBBound                 bool              `json:"usb_bound,omitempty"`
	USBFreeBytes             int64             `json:"usb_free_bytes,omitempty"`
	USBBudgetBytes           int64             `json:"usb_budget_bytes,omitempty"`
	InstalledRuntimes        []string          `json:"installed_runtimes,omitempty"`
	InstalledRuntimeVersions map[string]string `json:"installed_runtime_versions,omitempty"`
	BuiltinApplets           []string          `json:"builtin_applets,omitempty"`
	SharedRuntimeMatched     bool              `json:"shared_runtime_matched"`
	SharedRuntimeRepo        string            `json:"shared_runtime_repo,omitempty"`
	SharedPackageID          int64             `json:"shared_package_id,omitempty"`
	StandalonePackageID      int64             `json:"standalone_package_id,omitempty"`
	Assets                   []marketAsset     `json:"assets"`
}

type marketHostInfo struct {
	Arch              string            // "arm64" or "armv5" (default "arm64" for Full host)
	Repo              string            // optional target GitHub repo (owner/name) for matching shared runtimes/applets
	PluginFreeBytes   int64             // -1 when unknown
	PluginFloorBytes  int64             // minimum free space after installation
	ReclaimableBytes  int64             // existing pkg + pkg.prev bytes when upgrading same repo
	USBBound          bool              // true when a writable external USB volume is bound
	USBFreeBytes      int64             // -1 when unknown or unbound
	InstalledRuntimes map[string]string // installed kind=runtime plugin ID -> version
	BuiltinApplets    []string          // optional built-in multi-call applets provided by host
	HasSharedRuntime  bool              // true when a matching shared runtime or builtin applet is available
}

func marketHostArch() string {
	if runtime.GOOS == "linux" && runtime.GOARCH == "arm" {
		return "armv5"
	}
	return "arm64"
}

func unknownMarketHost() marketHostInfo {
	return marketHostInfo{
		Arch:             marketHostArch(),
		PluginFreeBytes:  -1,
		PluginFloorBytes: config.DefaultFlashFloorBytes,
		USBFreeBytes:     -1,
	}
}

func collectInstalledRuntimes(items []rpkghost.Item) map[string]string {
	var runtimes map[string]string
	for _, item := range items {
		if item.Manifest.Kind != rpkg.KindRuntime {
			continue
		}
		id := strings.TrimSpace(item.ID)
		if id == "" {
			id = strings.TrimSpace(item.Manifest.ID)
		}
		if id == "" {
			continue
		}
		if runtimes == nil {
			runtimes = make(map[string]string)
		}
		runtimes[id] = item.Manifest.Version
	}
	return runtimes
}

func marketRepoSlug(repo string) string {
	repo = strings.TrimSpace(repo)
	if repo == "" {
		return ""
	}
	if _, name, ok := strings.Cut(repo, "/"); ok {
		repo = name
	}
	slug := strings.ToLower(strings.TrimSpace(repo))
	return strings.TrimPrefix(slug, "zteplus-plugin-")
}

func hasMatchingSharedRuntime(host marketHostInfo) bool {
	if host.HasSharedRuntime {
		return true
	}
	if host.InstalledRuntimes["zteplus-box"] != "" {
		return true
	}
	slug := marketRepoSlug(host.Repo)
	if slug != "" {
		for id, ver := range host.InstalledRuntimes {
			if ver != "" && strings.EqualFold(id, slug) {
				return true
			}
		}
		alias := rpkghost.OfficialAppletNameForPlugin(slug)
		for _, applet := range host.BuiltinApplets {
			applet = strings.TrimSpace(applet)
			if strings.EqualFold(applet, slug) || strings.EqualFold(applet, alias) {
				return true
			}
		}
		return false
	}
	return len(host.BuiltinApplets) > 0
}

func marketHostInfoWithItems(be any, reclaimable int64, items []rpkghost.Item, haveItems bool) marketHostInfo {
	return marketHostInfoWithRepo(be, reclaimable, items, haveItems, "")
}

func marketHostInfoWithRepo(be any, reclaimable int64, items []rpkghost.Item, haveItems bool, repo string) marketHostInfo {
	info := unknownMarketHost()
	info.Repo = strings.TrimSpace(repo)
	info.ReclaimableBytes = max(0, reclaimable)
	if sb, ok := be.(interface{ Status() model.Status }); ok {
		st := sb.Status().Storage
		if st.PluginFreeBytes > 0 || st.PluginTotalBytes > 0 {
			info.PluginFreeBytes = max(0, st.PluginFreeBytes)
			if st.PluginFloorBytes > 0 {
				info.PluginFloorBytes = st.PluginFloorBytes
			}
		}
	}
	if bb, ok := be.(interface{ BuiltinApplets() []string }); ok {
		if applets := bb.BuiltinApplets(); len(applets) > 0 {
			cp := append([]string(nil), applets...)
			sort.Strings(cp)
			info.BuiltinApplets = cp
		}
	}
	if ub, ok := be.(interface{ ActiveUSBFreeSpace() (int64, bool) }); ok {
		if free, bound := ub.ActiveUSBFreeSpace(); bound && free >= 0 {
			info.USBBound = true
			info.USBFreeBytes = free
		}
	}
	if !haveItems {
		if rb, ok := be.(interface{ RPKGList() rpkghost.Inventory }); ok {
			items = rb.RPKGList().Items
		}
	}
	info.InstalledRuntimes = collectInstalledRuntimes(items)
	info.HasSharedRuntime = hasMatchingSharedRuntime(info)
	return info
}

func marketHostInfoFromBackend(be any, reclaimable int64) marketHostInfo {
	return marketHostInfoWithItems(be, reclaimable, nil, false)
}

func formatCompactMiB(b int64) string {
	if b < 0 {
		b = 0
	}
	mib := float64(b) / (1024 * 1024)
	if mib >= 10 {
		return fmt.Sprintf("%.0f MiB", mib)
	}
	return fmt.Sprintf("%.1f MiB", mib)
}

func classifyMarketAsset(name string) (archTag, variant string) {
	lower := strings.ToLower(strings.TrimSpace(name))
	if trimmed, ok := strings.CutSuffix(lower, ".rpkg"); ok {
		lower = trimmed
	}
	tokens := strings.FieldsFunc(lower, func(r rune) bool {
		return r == '-' || r == '_' || r == '.'
	})
	// Only a trailing run of architecture and variant tags describes the
	// variant. Keep looking for explicit architectures even across version tags.
	suffix, lite := true, false
	for i := len(tokens) - 1; i >= 0; i-- {
		var arch, kind string
		switch token := rpkg.NormalizeArch(tokens[i]); token {
		case rpkg.ArchARM64, rpkg.ArchARMv5, rpkg.ArchAny:
			arch = token
		case "armel":
			arch = rpkg.ArchARMv5
		case "armv6", "armv7", "armhf", "amd64", "x64", "386", "mips", "mipsle", "riscv64":
			arch = "other"
		case "64":
			if i > 0 && tokens[i-1] == "x86" {
				arch = "other"
				i--
			}
		case "soft":
			if i > 0 && tokens[i-1] == "armv5" {
				arch = rpkg.ArchARMv5
				i--
			}
		case "lite":
			if suffix && i > 0 {
				lite = true
			}
			continue
		case "slim", "mini", "compact", "small":
			kind = "slim"
		case "full", "complete", "plus":
			kind = "full"
		case "shared", "thin", "box":
			kind = "shared"
		}
		if arch != "" {
			if archTag == "" {
				archTag = arch
			}
			continue
		}
		if kind == "" {
			suffix = false
		} else if suffix && i > 0 && variant == "" {
			variant = kind
		}
	}
	// Legacy "-lite" alone targets Lite hosts. With an explicit architecture
	// it denotes a smaller build of that architecture.
	if lite {
		if archTag == "" {
			archTag = rpkg.ArchARMv5
		} else if variant == "" {
			variant = "slim"
		}
	}
	return archTag, variant
}

func pickSmallestMarketAsset(assets []marketAsset, idxs []int) int {
	best := idxs[0]
	for _, idx := range idxs[1:] {
		if assets[idx].Size < assets[best].Size ||
			(assets[idx].Size == assets[best].Size && assets[idx].ID < assets[best].ID) {
			best = idx
		}
	}
	return best
}

func marketUSBBudget(host marketHostInfo) int64 {
	if !host.USBBound || host.USBFreeBytes < 0 {
		return -1
	}
	return max(0, host.USBFreeBytes-rpkghost.USBFloorBytes-64*1024)
}

func selectMarketPackage(assets []marketAsset, host marketHostInfo) (annotated []marketAsset, rec marketAsset, reason string, budget int64, ambiguous bool) {
	return selectMarketPackageWithTarget(assets, host, false)
}

func selectMarketPackageWithTarget(assets []marketAsset, host marketHostInfo, forUSB bool) (annotated []marketAsset, rec marketAsset, reason string, budget int64, ambiguous bool) {
	arch := host.Arch
	if arch == "" {
		arch = marketHostArch()
	}
	if host.PluginFreeBytes >= 0 {
		// Match the installer's signed balance until after reclaiming old files.
		budget = max(0, host.PluginFreeBytes-host.PluginFloorBytes-64*1024+host.ReclaimableBytes)
	} else {
		budget = -1
	}
	usbBudget := marketUSBBudget(host)

	annotated = make([]marketAsset, len(assets))
	copy(annotated, assets)
	archTags := make([]string, len(annotated))
	variants := make([]string, len(annotated))

	var rpkgIdxs, tier1, tier2 []int
	for i := range annotated {
		if !strings.HasSuffix(strings.ToLower(annotated[i].Name), ".rpkg") {
			continue
		}
		aTag, vTag := classifyMarketAsset(annotated[i].Name)
		archTags[i] = aTag
		variants[i] = vTag
		annotated[i].Variant = vTag
		annotated[i].ArchMatch = false
		annotated[i].FitsStorage = annotated[i].Size <= rpkg.MaxPackage && (budget < 0 || annotated[i].Size <= budget)
		annotated[i].FitsUSB = usbBudget >= 0 && annotated[i].Size <= rpkghost.USBMaxPackage && annotated[i].Size <= usbBudget
		rpkgIdxs = append(rpkgIdxs, i)
		switch {
		case aTag == arch || aTag == "any":
			tier1 = append(tier1, i)
		case aTag == "":
			tier2 = append(tier2, i)
		}
	}

	compat := tier1
	if len(compat) == 0 {
		compat = tier2
	}
	if len(compat) == 0 {
		if len(rpkgIdxs) > 0 {
			reason = "当前版本暂无适配本机架构的插件包"
			ambiguous = true
		}
		return annotated, marketAsset{}, reason, budget, ambiguous
	}
	for _, idx := range compat {
		annotated[idx].ArchMatch = true
	}

	hasFullOrEmpty, hasSlim, hasShared := false, false, false
	for _, idx := range compat {
		switch variants[idx] {
		case "slim":
			hasSlim = true
		case "shared":
			hasShared = true
		default:
			hasFullOrEmpty = true
		}
	}
	multiVariant := hasFullOrEmpty && (hasSlim || hasShared)
	if multiVariant {
		for _, idx := range compat {
			if annotated[idx].Variant == "" {
				annotated[idx].Variant = "full"
			}
		}
	}

	var fitting []int
	for _, idx := range compat {
		fits := annotated[idx].FitsStorage
		if forUSB {
			fits = annotated[idx].FitsUSB
		}
		if fits {
			fitting = append(fitting, idx)
		}
	}
	if len(fitting) == 0 {
		best := pickSmallestMarketAsset(annotated, compat)
		if forUSB {
			reason = fmt.Sprintf("当前 USB 可用空间不足（需约 %s），请先清理空间", formatCompactMiB(annotated[best].Size))
		} else {
			reason = fmt.Sprintf("当前可用空间不足（需约 %s），请先清理闲置插件", formatCompactMiB(annotated[best].Size))
		}
		return annotated, marketAsset{}, reason, budget, true
	}

	var sharedFit, nonSlimFit, slimFit []int
	for _, idx := range fitting {
		switch annotated[idx].Variant {
		case "shared":
			sharedFit = append(sharedFit, idx)
		case "slim":
			slimFit = append(slimFit, idx)
		default:
			nonSlimFit = append(nonSlimFit, idx)
		}
	}
	hasSharedRuntime := hasMatchingSharedRuntime(host)
	var (
		group        []int
		pickedSlim   bool
		pickedShared bool
	)
	switch {
	case hasSharedRuntime && len(sharedFit) > 0:
		group = sharedFit
		pickedShared = true
	case len(nonSlimFit) > 0:
		group = nonSlimFit
	case len(slimFit) > 0:
		group = slimFit
		pickedSlim = true
	case len(sharedFit) > 0:
		group = sharedFit
		pickedShared = true
	}

	var exact []int
	for _, idx := range group {
		if archTags[idx] == arch {
			exact = append(exact, idx)
		}
	}
	winners := group
	if len(exact) > 0 {
		winners = exact
	}
	ambiguous = len(winners) > 1
	best := pickSmallestMarketAsset(annotated, winners)
	rec = annotated[best]

	switch {
	case pickedShared && hasSharedRuntime:
		reason = "已装官方公共组件，推荐轻量版（省闪存与内存）"
	case pickedShared:
		reason = "内置空间紧凑，推荐轻量版（需配合官方公共组件使用）"
	case multiVariant && !pickedSlim && budget >= 0:
		reason = "本机空间充裕，已自动匹配完整版"
	case pickedSlim && hasFullOrEmpty && budget >= 0:
		reason = fmt.Sprintf("当前可用空间 %s，已自动匹配精简版", formatCompactMiB(budget))
	case pickedSlim:
		reason = "已自动匹配适配本机的精简版"
	default:
		reason = "已自动匹配本机架构"
	}
	return annotated, rec, reason, budget, ambiguous
}

const (
	statusClientClosedRequest = 499
	marketCacheMaxEntries     = 12
	marketRepoMetaMaxEntries  = 24
	marketPubKeyMaxEntries    = 24
	marketPreCancelMaxEntries = 32
	marketPreCancelTTL        = 30 * time.Second
	marketRecentOpMaxEntries  = 16
	marketRecentOpTTL         = 5 * time.Minute
	marketMaxConcurrentReads  = 3
	marketMaxTopics           = 12
	marketSpeedWindow         = 3 * time.Second
	marketSpeedSampleCap      = 64
)

var (
	marketCacheTTL            = 60 * time.Second
	marketPubKeyCacheTTL      = 10 * time.Minute
	marketMetaTimeout         = 30 * time.Second
	marketHeaderTimeout       = 30 * time.Second
	marketIdleStallTimeout    = 45 * time.Second
	marketDownloadMaxTimeout  = 600 * time.Second
	marketInstallTimeout      = 120 * time.Second
	marketMaxResumeAttempts   = 3
	marketRetryBackoff        = 1 * time.Second
	marketOfficialCDNBase     = "https://dl.zteplus.org"
	marketOfficialCNBBase     = "https://cnb.cool/zteplus"
	marketOfficialGitLabBase  = "https://gitlab.com/api/v4/projects"
	marketAPIMirrorBase       = "https://dl.zteplus.org/market-api"
	marketMirrorPrefixes      = []string{"https://edgeone.gh-proxy.org/", "https://gh-proxy.org/", "https://gh-proxy.com/"}
	marketMirrorHeaderTimeout = 10 * time.Second
	marketMirrorIdleTimeout   = 20 * time.Second
)

var (
	repoRE                  = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9-]{0,38}/[a-zA-Z0-9_.-]{1,100}$`)
	marketOpIDRE            = regexp.MustCompile(`^[a-zA-Z0-9._-]{1,64}$`)
	marketErr               = errors.New("无法读取社区发布，请检查联网或从本地导入")
	marketChanged           = errors.New("发布附件不匹配，请重新选择版本")
	marketTimeout           = errors.New("下载插件超时，请检查联网后重试或从本地导入")
	marketInterrupted       = errors.New("下载插件中断，请重试或从本地导入")
	errMarketSuperseded     = errors.New("market request superseded")
	errMarketClientCanceled = errors.New("market request canceled")
	errMarketCanceled       = errors.New("已取消下载")
)

type marketDownloadState int

const (
	marketDlActive marketDownloadState = iota
	marketDlCanceled
	marketDlInstalling
	marketDlDone
)

type marketDownloadOp struct {
	opID      string
	sessionID string
	state     marketDownloadState
	cancel    context.CancelFunc
}

type marketPreCancelEntry struct {
	sessionID string
	expires   time.Time
}

type marketRecentOpEntry struct {
	sessionID string
	state     marketDownloadState
	expires   time.Time
}

func marketRequestSessionID(r *http.Request) string {
	if r == nil {
		return ""
	}
	sess, ok := r.Context().Value(sessionKey).(auth.Session)
	if !ok || sess.ID == "" {
		return ""
	}
	return "sess:" + sess.ID
}

type marketSessionRead struct {
	latest  uint64
	cancel  context.CancelFunc
	done    chan struct{}
	waiters int
}

type marketReadLimiter struct {
	mu  sync.Mutex
	sem chan struct{}
}

func (l *marketReadLimiter) semaphore() chan struct{} {
	l.mu.Lock()
	if l.sem == nil {
		l.sem = make(chan struct{}, marketMaxConcurrentReads)
	}
	sem := l.sem
	l.mu.Unlock()
	return sem
}

type marketReadSlot struct {
	mu       sync.Mutex
	sessions map[string]*marketSessionRead
}

func (sl *marketReadSlot) acquire(parentCtx context.Context, sessionKey string, limiter *marketReadLimiter) (context.Context, func(), error) {
	if parentCtx.Err() != nil {
		return nil, nil, errMarketClientCanceled
	}
	if sessionKey == "" {
		sessionKey = "anon"
	}
	var sem chan struct{}
	if limiter != nil {
		sem = limiter.semaphore()
	} else {
		sem = make(chan struct{}, marketMaxConcurrentReads)
	}
	sl.mu.Lock()
	if sl.sessions == nil {
		sl.sessions = make(map[string]*marketSessionRead)
	}
	st := sl.sessions[sessionKey]
	if st == nil {
		st = &marketSessionRead{}
		sl.sessions[sessionKey] = st
	}
	st.latest++
	mySeq := st.latest
	for {
		if st.latest != mySeq {
			if st.done == nil && st.waiters == 0 && sl.sessions[sessionKey] == st {
				delete(sl.sessions, sessionKey)
			}
			sl.mu.Unlock()
			return nil, nil, errMarketSuperseded
		}
		if parentCtx.Err() != nil {
			if st.done == nil && st.waiters == 0 && sl.sessions[sessionKey] == st {
				delete(sl.sessions, sessionKey)
			}
			sl.mu.Unlock()
			return nil, nil, errMarketClientCanceled
		}
		if st.done == nil {
			ctx, cancel := context.WithCancel(parentCtx)
			myDone := make(chan struct{})
			st.cancel = cancel
			st.done = myDone
			st.waiters++
			sl.mu.Unlock()

			cleanup := func(releaseSem bool) bool {
				if releaseSem {
					<-sem
				}
				sl.mu.Lock()
				superseded := st.latest != mySeq
				if st.done == myDone {
					st.done = nil
					st.cancel = nil
				}
				st.waiters--
				if st.done == nil && st.waiters == 0 && sl.sessions[sessionKey] == st {
					delete(sl.sessions, sessionKey)
				}
				close(myDone)
				sl.mu.Unlock()
				cancel()
				return superseded
			}

			select {
			case sem <- struct{}{}:
				if ctx.Err() != nil {
					if cleanup(true) {
						return nil, nil, errMarketSuperseded
					}
					return nil, nil, errMarketClientCanceled
				}
				var once sync.Once
				return ctx, func() {
					once.Do(func() {
						cleanup(true)
					})
				}, nil
			case <-ctx.Done():
				if cleanup(false) {
					return nil, nil, errMarketSuperseded
				}
				return nil, nil, errMarketClientCanceled
			}
		}
		prevDone := st.done
		prevCancel := st.cancel
		st.waiters++
		sl.mu.Unlock()
		if prevCancel != nil {
			prevCancel()
		}
		select {
		case <-prevDone:
		case <-parentCtx.Done():
			sl.mu.Lock()
			st.waiters--
			if st.done == nil && st.waiters == 0 && sl.sessions[sessionKey] == st {
				delete(sl.sessions, sessionKey)
			}
			sl.mu.Unlock()
			return nil, nil, errMarketClientCanceled
		}
		sl.mu.Lock()
		st.waiters--
	}
}

type marketSearchCacheEntry struct {
	rows    []marketRepo
	expires time.Time
}

type marketReleaseCacheEntry struct {
	release marketRelease
	expires time.Time
	seq     uint64
}

type marketRepoMeta struct {
	Topics      []string
	TopicsKnown bool
	Stars       int
	HTMLURL     string
}

type marketRepoMetaCacheEntry struct {
	meta    marketRepoMeta
	expires time.Time
}

type marketPubKeyEntry struct {
	key     ed25519.PublicKey
	expires time.Time
}

type marketCache struct {
	mu        sync.Mutex
	searches  map[string]marketSearchCacheEntry
	sOrder    []string
	releases  map[string]marketReleaseCacheEntry
	rOrder    []string
	repoMetas map[string]marketRepoMetaCacheEntry
	mOrder    []string
	pubkeys   map[string]marketPubKeyEntry
	pOrder    []string
}

func cloneMarketTopics(in []string) []string {
	if in == nil {
		return nil
	}
	out := make([]string, len(in))
	copy(out, in)
	return out
}

func cloneMarketRepoMeta(in marketRepoMeta) marketRepoMeta {
	in.Topics = cloneMarketTopics(in.Topics)
	return in
}

func cloneMarketRepos(in []marketRepo) []marketRepo {
	out := make([]marketRepo, len(in))
	for i, r := range in {
		r.Topics = cloneMarketTopics(r.Topics)
		out[i] = r
	}
	return out
}

func cloneMarketRelease(in marketRelease) marketRelease {
	if in.Assets != nil {
		in.Assets = append([]marketAsset(nil), in.Assets...)
	}
	if len(in.RepoTopics) > 0 {
		in.RepoTopics = append([]string(nil), in.RepoTopics...)
	}
	if len(in.InstalledRuntimes) > 0 {
		in.InstalledRuntimes = append([]string(nil), in.InstalledRuntimes...)
	}
	if len(in.InstalledRuntimeVersions) > 0 {
		in.InstalledRuntimeVersions = maps.Clone(in.InstalledRuntimeVersions)
	}
	if len(in.BuiltinApplets) > 0 {
		in.BuiltinApplets = append([]string(nil), in.BuiltinApplets...)
	}
	return in
}

func lruTouch(order []string, key string) []string {
	for i, k := range order {
		if k == key {
			copy(order[i:], order[i+1:])
			order[len(order)-1] = key
			return order
		}
	}
	return append(order, key)
}

func lruRemove(order []string, key string) []string {
	for i, k := range order {
		if k == key {
			copy(order[i:], order[i+1:])
			return order[:len(order)-1]
		}
	}
	return order
}

func (mc *marketCache) getSearch(key string) ([]marketRepo, bool) {
	if marketCacheTTL <= 0 {
		return nil, false
	}
	now := time.Now()
	mc.mu.Lock()
	defer mc.mu.Unlock()
	if mc.searches == nil {
		return nil, false
	}
	entry, ok := mc.searches[key]
	if !ok {
		return nil, false
	}
	if !now.Before(entry.expires) {
		delete(mc.searches, key)
		mc.sOrder = lruRemove(mc.sOrder, key)
		return nil, false
	}
	mc.sOrder = lruTouch(mc.sOrder, key)
	return filterMarketRepos(cloneMarketRepos(entry.rows)), true
}

func (mc *marketCache) putRepoMetaLocked(repo string, meta marketRepoMeta, now time.Time, ttl time.Duration) {
	key := strings.ToLower(repo)
	if key == "" {
		return
	}
	if mc.repoMetas == nil {
		mc.repoMetas = make(map[string]marketRepoMetaCacheEntry, marketRepoMetaMaxEntries)
	}
	if _, exists := mc.repoMetas[key]; !exists {
		for len(mc.repoMetas) >= marketRepoMetaMaxEntries && len(mc.mOrder) > 0 {
			oldest := mc.mOrder[0]
			mc.mOrder = mc.mOrder[1:]
			delete(mc.repoMetas, oldest)
		}
	}
	mc.repoMetas[key] = marketRepoMetaCacheEntry{
		meta:    cloneMarketRepoMeta(meta),
		expires: now.Add(ttl),
	}
	mc.mOrder = lruTouch(mc.mOrder, key)
}

func (mc *marketCache) getRepoMeta(repo string) (marketRepoMeta, bool) {
	if marketCacheTTL <= 0 {
		return marketRepoMeta{}, false
	}
	key := strings.ToLower(repo)
	now := time.Now()
	mc.mu.Lock()
	defer mc.mu.Unlock()
	if mc.repoMetas == nil {
		return marketRepoMeta{}, false
	}
	entry, ok := mc.repoMetas[key]
	if !ok {
		return marketRepoMeta{}, false
	}
	if !now.Before(entry.expires) {
		delete(mc.repoMetas, key)
		mc.mOrder = lruRemove(mc.mOrder, key)
		return marketRepoMeta{}, false
	}
	mc.mOrder = lruTouch(mc.mOrder, key)
	return cloneMarketRepoMeta(entry.meta), true
}

func (mc *marketCache) putRepoMeta(repo string, meta marketRepoMeta) {
	ttl := marketCacheTTL
	if ttl <= 0 {
		return
	}
	now := time.Now()
	mc.mu.Lock()
	defer mc.mu.Unlock()
	mc.putRepoMetaLocked(repo, meta, now, ttl)
}

func (mc *marketCache) putSearch(key string, rows []marketRepo) {
	ttl := marketCacheTTL
	if ttl <= 0 {
		return
	}
	now := time.Now()
	mc.mu.Lock()
	defer mc.mu.Unlock()
	if mc.searches == nil {
		mc.searches = make(map[string]marketSearchCacheEntry, marketCacheMaxEntries)
	}
	if _, exists := mc.searches[key]; !exists {
		for len(mc.searches) >= marketCacheMaxEntries && len(mc.sOrder) > 0 {
			oldest := mc.sOrder[0]
			mc.sOrder = mc.sOrder[1:]
			delete(mc.searches, oldest)
		}
	}
	mc.searches[key] = marketSearchCacheEntry{
		rows:    cloneMarketRepos(rows),
		expires: now.Add(ttl),
	}
	mc.sOrder = lruTouch(mc.sOrder, key)
	for _, r := range rows {
		if validRepo(r.Name) {
			mc.putRepoMetaLocked(r.Name, marketRepoMeta{
				Topics:      r.Topics,
				TopicsKnown: r.TopicsKnown || r.Topics != nil,
				Stars:       r.Stars,
				HTMLURL:     r.HTMLURL,
			}, now, ttl)
		}
	}
}

func (mc *marketCache) getRelease(repo string) (marketRelease, bool) {
	if marketCacheTTL <= 0 {
		return marketRelease{}, false
	}
	key := strings.ToLower(repo)
	now := time.Now()
	mc.mu.Lock()
	defer mc.mu.Unlock()
	if mc.releases == nil {
		return marketRelease{}, false
	}
	entry, ok := mc.releases[key]
	if !ok {
		return marketRelease{}, false
	}
	if !now.Before(entry.expires) {
		delete(mc.releases, key)
		mc.rOrder = lruRemove(mc.rOrder, key)
		return marketRelease{}, false
	}
	mc.rOrder = lruTouch(mc.rOrder, key)
	return cloneMarketRelease(entry.release), true
}

func (mc *marketCache) putRelease(repo string, rel marketRelease) {
	mc.putReleaseIfNewer(repo, rel, 0)
}

func (mc *marketCache) putReleaseIfNewer(repo string, rel marketRelease, seq uint64) {
	ttl := marketCacheTTL
	if ttl <= 0 {
		return
	}
	key := strings.ToLower(repo)
	now := time.Now()
	mc.mu.Lock()
	defer mc.mu.Unlock()
	if mc.releases == nil {
		mc.releases = make(map[string]marketReleaseCacheEntry, marketCacheMaxEntries)
	}
	if prev, exists := mc.releases[key]; exists {
		if seq > 0 && prev.seq > seq && now.Before(prev.expires) {
			return
		}
	} else {
		for len(mc.releases) >= marketCacheMaxEntries && len(mc.rOrder) > 0 {
			oldest := mc.rOrder[0]
			mc.rOrder = mc.rOrder[1:]
			delete(mc.releases, oldest)
		}
	}
	mc.releases[key] = marketReleaseCacheEntry{
		release: cloneMarketRelease(rel),
		expires: now.Add(ttl),
		seq:     seq,
	}
	mc.rOrder = lruTouch(mc.rOrder, key)
}

func marketPubKeyCacheKey(repo string, key marketAsset) string {
	return strings.ToLower(repo) + "#" + strconv.FormatInt(key.ID, 10) + "#" + key.sha256Hex
}

func cloneEd25519PublicKey(in ed25519.PublicKey) ed25519.PublicKey {
	if len(in) == 0 {
		return nil
	}
	out := make(ed25519.PublicKey, len(in))
	copy(out, in)
	return out
}

func (mc *marketCache) getPubKey(cacheKey string) (ed25519.PublicKey, bool) {
	if mc == nil || marketPubKeyCacheTTL <= 0 || cacheKey == "" {
		return nil, false
	}
	now := time.Now()
	mc.mu.Lock()
	defer mc.mu.Unlock()
	if mc.pubkeys == nil {
		return nil, false
	}
	entry, ok := mc.pubkeys[cacheKey]
	if !ok {
		return nil, false
	}
	if !now.Before(entry.expires) {
		delete(mc.pubkeys, cacheKey)
		mc.pOrder = lruRemove(mc.pOrder, cacheKey)
		return nil, false
	}
	mc.pOrder = lruTouch(mc.pOrder, cacheKey)
	return cloneEd25519PublicKey(entry.key), true
}

func (mc *marketCache) putPubKey(cacheKey string, key ed25519.PublicKey) {
	if mc == nil || marketPubKeyCacheTTL <= 0 || cacheKey == "" || len(key) == 0 {
		return
	}
	now := time.Now()
	mc.mu.Lock()
	defer mc.mu.Unlock()
	if mc.pubkeys == nil {
		mc.pubkeys = make(map[string]marketPubKeyEntry, marketPubKeyMaxEntries)
	}
	if _, exists := mc.pubkeys[cacheKey]; !exists {
		for len(mc.pubkeys) >= marketPubKeyMaxEntries && len(mc.pOrder) > 0 {
			oldest := mc.pOrder[0]
			mc.pOrder = mc.pOrder[1:]
			delete(mc.pubkeys, oldest)
		}
	}
	mc.pubkeys[cacheKey] = marketPubKeyEntry{
		key:     cloneEd25519PublicKey(key),
		expires: now.Add(marketPubKeyCacheTTL),
	}
	mc.pOrder = lruTouch(mc.pOrder, cacheKey)
}

type marketProgress struct {
	Active          bool   `json:"active"`
	OpID            string `json:"op_id,omitempty"`
	Repo            string `json:"repo,omitempty"`
	PackageID       int64  `json:"package_id,omitempty"`
	FileName        string `json:"file_name,omitempty"`
	Phase           string `json:"phase,omitempty"`
	Source          string `json:"source,omitempty"`
	DownloadedBytes int64  `json:"downloaded_bytes"`
	TotalBytes      int64  `json:"total_bytes"`
	SpeedBps        int64  `json:"speed_bps,omitempty"`
	Resumes         int    `json:"resumes,omitempty"`
	MaxResumes      int    `json:"max_resumes,omitempty"`
	StalledSec      int    `json:"stalled_sec,omitempty"`
	StartedAt       int64  `json:"started_at,omitempty"`
	Error           string `json:"error,omitempty"`
}

type marketObserver struct {
	phase         string
	cause         error
	onUpdate      func(func(*marketProgress))
	onByteAt      func(time.Time)
	beforeInstall func(pkgSize int64) error
	onComplete    func()
}

func (o *marketObserver) setPhase(phase string) {
	if o == nil {
		return
	}
	o.phase = phase
	if o.onUpdate != nil {
		o.onUpdate(func(p *marketProgress) { p.Phase = phase })
	}
}

func (o *marketObserver) recordCause(err error) {
	if o != nil && err != nil {
		o.cause = err
	}
}

func (o *marketObserver) update(fn func(*marketProgress)) {
	if o != nil && o.onUpdate != nil {
		o.onUpdate(fn)
	}
}

func (o *marketObserver) markByteAt(t time.Time) {
	if o != nil && o.onByteAt != nil {
		o.onByteAt(t)
	}
}

func formatTransferBytes(b int64) string {
	if b < 0 {
		b = 0
	}
	const (
		KiB = 1024
		MiB = 1024 * 1024
	)
	switch {
	case b >= MiB:
		return fmt.Sprintf("%.2f MiB", float64(b)/MiB)
	case b >= KiB:
		return fmt.Sprintf("%.1f KiB", float64(b)/KiB)
	default:
		return fmt.Sprintf("%d B", b)
	}
}

func formatMarketStallErr(got, total int64) error {
	return formatMarketStallErrFor(got, total, marketIdleStallTimeout)
}

func formatMarketStallErrFor(got, total int64, idleTimeout time.Duration) error {
	stallSec := int(math.Round(idleTimeout.Seconds()))
	if stallSec < 1 && idleTimeout > 0 {
		stallSec = 1
	}
	if total > 0 {
		return fmt.Errorf("%w（连续 %d 秒无新数据，已下载 %s / %s）", marketTimeout, stallSec, formatTransferBytes(got), formatTransferBytes(total))
	}
	return fmt.Errorf("%w（连续 %d 秒无新数据）", marketTimeout, stallSec)
}

func formatMarketCeilingErr(got, total int64) error {
	maxMin := int(marketDownloadMaxTimeout / time.Minute)
	if maxMin < 1 && marketDownloadMaxTimeout > 0 {
		maxMin = 1
	}
	if total > 0 {
		return fmt.Errorf("%w（已达到 %d 分钟总时限，已下载 %s / %s）", marketTimeout, maxMin, formatTransferBytes(got), formatTransferBytes(total))
	}
	return fmt.Errorf("%w（已达到 %d 分钟总时限）", marketTimeout, maxMin)
}

func formatMarketTimeoutErr(got, total int64) error {
	if total > 0 {
		return fmt.Errorf("%w（已下载 %s / %s）", marketTimeout, formatTransferBytes(got), formatTransferBytes(total))
	}
	return marketTimeout
}

func formatMarketInterruptedErr(got, total int64) error {
	if total > 0 {
		return fmt.Errorf("%w（已下载 %s / %s）", marketInterrupted, formatTransferBytes(got), formatTransferBytes(total))
	}
	return marketInterrupted
}

func isMarketTimeoutErr(ctx context.Context, err error) bool {
	if errors.Is(err, context.DeadlineExceeded) || (ctx != nil && errors.Is(ctx.Err(), context.DeadlineExceeded)) {
		return true
	}
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

func classifyMarketTransferErr(ctx context.Context, err error) error {
	if isMarketTimeoutErr(ctx, err) {
		return marketTimeout
	}
	return marketInterrupted
}

func safeMarketErrForLog(err error) string {
	if err == nil {
		return ""
	}
	op := ""
	cur := err
	for {
		var ue *url.Error
		if !errors.As(cur, &ue) {
			break
		}
		if ue.Op != "" {
			op = ue.Op
		}
		if ue.Err == nil || ue.Err == cur {
			if op != "" {
				return op
			}
			return "url error"
		}
		cur = ue.Err
	}
	if op != "" {
		return op + ": " + cur.Error()
	}
	return cur.Error()
}

type speedSample struct {
	at    time.Time
	bytes int64
}

type progressReader struct {
	r            io.Reader
	total        int64
	read         int64
	lastEmit     time.Time
	lastBytes    int64
	lastAppendAt time.Time
	samples      [marketSpeedSampleCap]speedSample
	head         int
	count        int
	now          func() time.Time
	onUpdate     func(downloaded, speedBps int64, gotBytes bool)
}

func (p *progressReader) clockNow() time.Time {
	if p.now != nil {
		return p.now()
	}
	return time.Now()
}

func (p *progressReader) reset(offset int64) {
	now := p.clockNow()
	p.read = offset
	p.lastEmit = now
	p.lastBytes = offset
	p.lastAppendAt = now
	p.head = 1
	p.count = 1
	p.samples[0] = speedSample{at: now, bytes: offset}
}

func (p *progressReader) recordSample(now time.Time) {
	if p.count == 0 {
		p.samples[0] = speedSample{at: now, bytes: p.read}
		p.head = 1
		p.count = 1
		p.lastAppendAt = now
		return
	}
	lastIdx := (p.head - 1 + marketSpeedSampleCap) % marketSpeedSampleCap
	if p.count >= 2 && now.Sub(p.lastAppendAt) < 100*time.Millisecond {
		p.samples[lastIdx] = speedSample{at: now, bytes: p.read}
		return
	}
	p.samples[p.head] = speedSample{at: now, bytes: p.read}
	p.head = (p.head + 1) % marketSpeedSampleCap
	if p.count < marketSpeedSampleCap {
		p.count++
	}
	p.lastAppendAt = now
}

func (p *progressReader) calcSpeed(now time.Time) int64 {
	if p.count < 2 {
		return 0
	}
	cutoff := now.Add(-marketSpeedWindow)
	newestIdx := (p.head - 1 + marketSpeedSampleCap) % marketSpeedSampleCap
	newest := p.samples[newestIdx]
	oldestPos := (p.head - p.count + marketSpeedSampleCap) % marketSpeedSampleCap
	anchor := p.samples[oldestPos]
	for i := 1; i < p.count-1; i++ {
		idx := (oldestPos + i) % marketSpeedSampleCap
		if p.samples[idx].at.After(cutoff) {
			break
		}
		anchor = p.samples[idx]
	}
	dt := newest.at.Sub(anchor.at)
	if dt < 100*time.Millisecond || newest.bytes <= anchor.bytes {
		return 0
	}
	return int64(float64(newest.bytes-anchor.bytes) / dt.Seconds())
}

func (p *progressReader) Read(buf []byte) (int, error) {
	n, err := p.r.Read(buf)
	now := p.clockNow()
	gotBytes := n > 0
	if gotBytes {
		p.read += int64(n)
		p.recordSample(now)
	}
	if p.onUpdate != nil && (err != nil || p.read-p.lastBytes >= 64<<10 || now.Sub(p.lastEmit) >= 120*time.Millisecond) {
		p.lastEmit = now
		p.lastBytes = p.read
		shown := p.read
		if p.total > 0 && shown > p.total {
			shown = p.total
		}
		p.onUpdate(shown, p.calcSpeed(now), gotBytes)
	}
	return n, err
}

func validRepo(name string) bool {
	return repoRE.MatchString(name) && !strings.HasSuffix(name, "/.") && !strings.HasSuffix(name, "/..")
}

func validMarketSort(sort string) bool {
	switch sort {
	case "", "stars", "updated", "best":
		return true
	}
	return false
}

func marketSearchSortKey(q marketQuery) string {
	if q.Sort != "" {
		return q.Sort
	}
	if strings.TrimSpace(q.Query) == "" {
		return "stars"
	}
	return "best"
}

func marketSearchCacheKey(q marketQuery) string {
	return marketSearchSortKey(q) + "\x00" + strings.ToLower(strings.TrimSpace(q.Query))
}

func isPriorityMarketTopic(topic string) bool {
	lower := strings.ToLower(topic)
	return strings.HasPrefix(lower, "zteplus-cat-") || lower == "zteplus-lite" || lower == "zteplus-usb"
}

func sanitizeTopics(topics []string) []string {
	valid := make([]string, 0, min(len(topics), marketMaxTopics))
	for _, raw := range topics {
		t := strings.TrimSpace(raw)
		if t == "" || len(t) > 32 {
			continue
		}
		valid = append(valid, t)
	}
	if len(valid) <= marketMaxTopics {
		return valid
	}
	keep := make([]bool, len(valid))
	kept := 0
	for i, t := range valid {
		if isPriorityMarketTopic(t) && kept < marketMaxTopics {
			keep[i] = true
			kept++
		}
	}
	for i := range valid {
		if kept == marketMaxTopics {
			break
		}
		if !keep[i] {
			keep[i] = true
			kept++
		}
	}
	out := make([]string, 0, kept)
	for i, t := range valid {
		if keep[i] {
			out = append(out, t)
		}
	}
	return out
}

func sanitizeGitHubURL(raw string) string {
	if raw == "" || len(raw) > 256 {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || !strings.EqualFold(u.Host, "github.com") ||
		u.User != nil || u.RawQuery != "" || u.Fragment != "" || len(u.Path) <= 1 || !strings.HasPrefix(u.Path, "/") {
		return ""
	}
	u.Host = "github.com"
	return u.String()
}

func sanitizeReleaseBody(raw string) string {
	s := strings.ReplaceAll(raw, "\r\n", "\n")
	s = strings.ReplaceAll(s, "\r", "\n")
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	if r := []rune(s); len(r) > 1200 {
		return string(r[:1199]) + "…"
	}
	return s
}

func parseGitHubAssetSHA256(raw string) string {
	s := strings.TrimSpace(raw)
	if len(s) != len("sha256:")+64 || !strings.EqualFold(s[:7], "sha256:") {
		return ""
	}
	hexPart := strings.ToLower(s[7:])
	for i := 0; i < len(hexPart); i++ {
		c := hexPart[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return ""
		}
	}
	return hexPart
}

func validMarketReleaseDownloadURL(repo, raw string) string {
	if !validRepo(repo) {
		return ""
	}
	s := strings.TrimSpace(raw)
	if s == "" || len(s) > 512 || strings.HasSuffix(s, "#") {
		return ""
	}
	u, err := url.Parse(s)
	if err != nil || u.Opaque != "" || u.Scheme != "https" || !strings.EqualFold(u.Host, "github.com") ||
		u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return ""
	}
	if u.RawPath != "" {
		lp := strings.ToLower(u.RawPath)
		if strings.Contains(lp, "%2f") || strings.Contains(lp, "%5c") {
			return ""
		}
	}
	trimmed, ok := strings.CutPrefix(u.Path, "/")
	if !ok {
		return ""
	}
	parts := strings.Split(trimmed, "/")
	if len(parts) != 6 {
		return ""
	}
	if !strings.EqualFold(parts[0]+"/"+parts[1], repo) || parts[2] != "releases" || parts[3] != "download" {
		return ""
	}
	for _, seg := range parts[4:] {
		if seg == "" || seg == "." || seg == ".." || strings.Contains(seg, "\\") {
			return ""
		}
	}
	u.Host = "github.com"
	return u.String()
}

func normalizeMarketMirrorPrefix(prefix string) (norm, host string) {
	p := strings.TrimSpace(prefix)
	if p == "" {
		return "", ""
	}
	if !strings.HasSuffix(p, "/") {
		p += "/"
	}
	u, err := url.Parse(p)
	if err != nil || u.Opaque != "" || u.Scheme != "https" || u.Host == "" ||
		u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return "", ""
	}
	return p, u.Host
}

func marketMirrorSourceLabel(prefix string) string {
	m := strings.TrimSpace(prefix)
	if m == "" {
		return "GitHub 直连"
	}
	host := m
	if u, err := url.Parse(m); err == nil && u.Host != "" {
		host = u.Host
	} else if !strings.Contains(m, "://") {
		if u, err := url.Parse("https://" + m); err == nil && u.Host != "" {
			host = u.Host
		}
	}
	return "镜像 " + host
}

func marketMirrorRedirect(mirrorHost string) func(*http.Request, []*http.Request) error {
	return func(next *http.Request, via []*http.Request) error {
		if len(via) > 5 || next.URL.Scheme != "https" || next.URL.User != nil {
			return marketErr
		}
		allowed := strings.EqualFold(next.URL.Host, mirrorHost)
		if !allowed {
			switch strings.ToLower(next.URL.Host) {
			case "github.com", "release-assets.githubusercontent.com", "objects.githubusercontent.com":
				allowed = true
			case "asset.cnb.cool":
				allowed = strings.EqualFold(mirrorHost, "cnb.cool")
			}
		}
		if !allowed {
			return marketErr
		}
		if len(via) > 0 && !strings.EqualFold(via[len(via)-1].URL.Host, next.URL.Host) {
			next.Header.Del("Referer")
			next.Header.Del("Authorization")
			next.Header.Del("Cookie")
		}
		return nil
	}
}

func marketRedirect(next *http.Request, via []*http.Request) error {
	if len(via) > 3 || next.URL.Scheme != "https" || next.URL.User != nil || len(via) == 0 || via[0].Header.Get("Accept") != "application/octet-stream" {
		return marketErr
	}
	switch next.URL.Host {
	case "release-assets.githubusercontent.com", "objects.githubusercontent.com":
		next.Header.Del("Referer")
		return nil
	}
	return marketErr
}

func marketGet(ctx context.Context, c *http.Client, path string, binary bool) (*http.Response, error) {
	return marketGetObserved(ctx, c, path, binary, nil)
}

func marketGetObserved(ctx context.Context, c *http.Client, path string, binary bool, obs *marketObserver) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://api.github.com"+path, nil)
	if err != nil {
		obs.recordCause(err)
		return nil, marketErr
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	if binary {
		req.Header.Set("Accept", "application/octet-stream")
	}
	req.Header.Set("User-Agent", "ZTEPlus-Plugins")
	resp, err := c.Do(req)
	if err != nil {
		obs.recordCause(err)
		if binary {
			return nil, classifyMarketTransferErr(ctx, err)
		}
		if isMarketTimeoutErr(ctx, err) {
			return nil, errors.New("连接 GitHub 超时，请检查联网或从本地导入")
		}
		return nil, marketErr
	}
	if resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		obs.recordCause(fmt.Errorf("http %d", resp.StatusCode))
		switch resp.StatusCode {
		case 429, 403:
			return nil, errors.New("GitHub 暂时限制访问，请稍后重试或从本地导入")
		case 404:
			return nil, errors.New("未找到公开仓库或正式发布版本")
		}
		return nil, marketErr
	}
	return resp, nil
}

func marketJSON(ctx context.Context, c *http.Client, path string, out any) error {
	return marketJSONObserved(ctx, c, path, out, nil)
}

func marketAPIMirrorURL(path string) (string, bool) {
	rawBase := strings.TrimSpace(marketAPIMirrorBase)
	if rawBase == "" {
		return "", false
	}
	u, err := url.Parse(rawBase)
	if err != nil || u.Opaque != "" || u.Scheme != "https" || u.Host == "" ||
		u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" ||
		strings.Contains(u.Path, "..") {
		return "", false
	}
	if strings.HasPrefix(path, "/search/repositories?") {
		if strings.ContainsAny(path, "\r\n\\#") {
			return "", false
		}
		return strings.TrimRight(rawBase, "/") + path, true
	}
	if strings.HasPrefix(path, "/repos/") {
		if strings.ContainsAny(path, "?#\r\n\\") {
			return "", false
		}
		rest := strings.TrimPrefix(path, "/repos/")
		parts := strings.Split(rest, "/")
		switch len(parts) {
		case 2:
			if !validRepo(parts[0] + "/" + parts[1]) {
				return "", false
			}
			return strings.TrimRight(rawBase, "/") + path, true
		case 4:
			if parts[2] != "releases" || parts[3] != "latest" || !validRepo(parts[0]+"/"+parts[1]) {
				return "", false
			}
			return strings.TrimRight(rawBase, "/") + path, true
		}
	}
	return "", false
}

func validMarketMirrorJSON(path string, data []byte) bool {
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(data, &obj); err != nil || obj == nil {
		return false
	}
	if rawErr, hasErr := obj["error"]; hasErr {
		trimmed := strings.TrimSpace(string(rawErr))
		if trimmed != "" && trimmed != "null" && trimmed != `""` && trimmed != "false" {
			return false
		}
	}
	switch {
	case strings.HasPrefix(path, "/search/repositories?"):
		rawItems, ok := obj["items"]
		return ok && strings.HasPrefix(strings.TrimSpace(string(rawItems)), "[")
	case strings.HasPrefix(path, "/repos/") && strings.HasSuffix(path, "/releases/latest"):
		var tag string
		return strings.HasPrefix(strings.TrimSpace(string(obj["assets"])), "[") && json.Unmarshal(obj["tag_name"], &tag) == nil && strings.TrimSpace(tag) != ""
	case strings.HasPrefix(path, "/repos/"):
		var fullName string
		return json.Unmarshal(obj["full_name"], &fullName) == nil && strings.TrimSpace(fullName) != ""
	default:
		return false
	}
}

func marketJSONViaMirror(ctx context.Context, c *http.Client, mirrorURL, path string, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, mirrorURL, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "ZTEPlus-Plugins")

	mc := *c
	mc.Timeout = 0
	mc.CheckRedirect = func(*http.Request, []*http.Request) error { return marketErr }
	resp, err := mc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("mirror http %d", resp.StatusCode)
	}
	const limit = 512 << 10
	data, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil || len(data) == 0 || len(data) > limit {
		return marketErr
	}
	if !validMarketMirrorJSON(path, data) {
		return marketErr
	}
	return decodeMarketJSON(data, out)
}

func decodeMarketJSON(data []byte, out any) error {
	// Unmarshal can populate fields before returning a type error. Do not
	// carry those fields into a response from a different source.
	if err := json.Unmarshal(data, out); err != nil {
		if v := reflect.ValueOf(out); v.Kind() == reflect.Pointer && !v.IsNil() {
			v.Elem().SetZero()
		}
		return marketErr
	}
	return nil
}

type marketPreferDirectBackend interface {
	PreferDirectGitHub() bool
}

type marketPreferDirectCtxKey struct{}

func withMarketPreferDirect(ctx context.Context, preferDirect bool) context.Context {
	if !preferDirect {
		return ctx
	}
	return context.WithValue(ctx, marketPreferDirectCtxKey{}, true)
}

func marketPreferDirect(ctx context.Context) bool {
	if ctx == nil {
		return false
	}
	v, _ := ctx.Value(marketPreferDirectCtxKey{}).(bool)
	return v
}

func (s *Server) marketCtx(ctx context.Context) context.Context {
	if s == nil || s.be == nil {
		return ctx
	}
	if p, ok := s.be.(marketPreferDirectBackend); ok && p.PreferDirectGitHub() {
		return withMarketPreferDirect(ctx, true)
	}
	return ctx
}

func marketJSONDirect(ctx context.Context, c *http.Client, path string, out any, obs *marketObserver) error {
	resp, err := marketGetObserved(ctx, c, path, false, obs)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	const limit = 512 << 10
	data, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		obs.recordCause(err)
		if isMarketTimeoutErr(ctx, err) {
			return errors.New("读取 GitHub 响应超时，请稍后重试或从本地导入")
		}
		return marketErr
	}
	if len(data) > limit {
		return marketErr
	}
	return decodeMarketJSON(data, out)
}

func marketJSONObserved(ctx context.Context, c *http.Client, path string, out any, obs *marketObserver) error {
	return marketJSONObservedWithBudget(ctx, c, path, out, obs, marketMirrorHeaderTimeout)
}

func marketJSONObservedWithBudget(ctx context.Context, c *http.Client, path string, out any, obs *marketObserver, mirrorBudget time.Duration) error {
	mirrorURL, hasMirror := marketAPIMirrorURL(path)
	if marketPreferDirect(ctx) {
		directCtx := ctx
		var directCancel context.CancelFunc
		if hasMirror {
			directBudget := min(marketHeaderTimeout, 8*time.Second)
			if mirrorBudget > 0 && mirrorBudget < directBudget {
				directBudget = max(mirrorBudget, 3*time.Second)
			}
			directCtx, directCancel = context.WithTimeout(ctx, directBudget)
		}
		err := marketJSONDirect(directCtx, c, path, out, obs)
		if directCancel != nil {
			directCancel()
		}
		if err == nil || !hasMirror || ctx.Err() != nil {
			return err
		}
		// Direct GitHub failed/timed out while parent context still has time:
		// transparently fall back to the API mirror.
		mirrorCtx, cancel := context.WithTimeout(ctx, mirrorBudget)
		merr := marketJSONViaMirror(mirrorCtx, c, mirrorURL, path, out)
		cancel()
		if merr == nil {
			return nil
		}
		return err
	}
	if hasMirror {
		mirrorCtx, cancel := context.WithTimeout(ctx, mirrorBudget)
		err := marketJSONViaMirror(mirrorCtx, c, mirrorURL, path, out)
		cancel()
		if err == nil {
			return nil
		}
		if ctx.Err() != nil {
			obs.recordCause(err)
			if isMarketTimeoutErr(ctx, err) {
				return errors.New("连接 GitHub 超时，请检查联网或从本地导入")
			}
			return marketErr
		}
		// Any non-200, timeout, redirect, network, or malformed-JSON mirror error
		// transparently falls back to direct api.github.com.
	}
	return marketJSONDirect(ctx, c, path, out, obs)
}

type marketConfigurableTransport interface {
	ConfigureMarketTransport(needsClone func(*http.Transport) bool, configure func(*http.Transport) *http.Transport) http.RoundTripper
}

func prepareMarketClient(base *http.Client, timeout time.Duration) *http.Client {
	c := *base
	c.CheckRedirect = marketRedirect
	c.Timeout = timeout
	needsClone := func(tr *http.Transport) bool {
		return tr.ResponseHeaderTimeout < marketHeaderTimeout
	}
	configure := func(tr *http.Transport) *http.Transport {
		cloned := tr.Clone()
		cloned.ResponseHeaderTimeout = marketHeaderTimeout
		return cloned
	}
	if c.Transport == nil {
		if dt, ok := http.DefaultTransport.(*http.Transport); ok && dt != nil {
			if needsClone(dt) {
				c.Transport = configure(dt)
			} else {
				c.Transport = dt
			}
		}
	} else if tr, ok := c.Transport.(*http.Transport); ok && tr != nil {
		if needsClone(tr) {
			c.Transport = configure(tr)
		}
	} else if ct, ok := c.Transport.(marketConfigurableTransport); ok {
		c.Transport = ct.ConfigureMarketTransport(needsClone, configure)
	}
	return &c
}

func prepareMarketMetaClient(base *http.Client) *http.Client {
	return prepareMarketClient(base, marketMetaTimeout)
}

func prepareMarketDownloadClient(base *http.Client) *http.Client {
	c := *base
	c.CheckRedirect = marketRedirect
	c.Timeout = 0
	needsClone := func(tr *http.Transport) bool {
		return tr.ResponseHeaderTimeout < marketHeaderTimeout ||
			tr.DisableKeepAlives ||
			tr.MaxIdleConnsPerHost < 4 ||
			tr.IdleConnTimeout < 30*time.Second
	}
	configure := func(tr *http.Transport) *http.Transport {
		cloned := tr.Clone()
		if cloned.ResponseHeaderTimeout < marketHeaderTimeout {
			cloned.ResponseHeaderTimeout = marketHeaderTimeout
		}
		cloned.DisableKeepAlives = false
		if cloned.MaxIdleConnsPerHost < 4 {
			cloned.MaxIdleConnsPerHost = 4
		}
		if cloned.IdleConnTimeout < 30*time.Second {
			cloned.IdleConnTimeout = 30 * time.Second
		}
		return cloned
	}
	if c.Transport == nil {
		if dt, ok := http.DefaultTransport.(*http.Transport); ok && dt != nil {
			if needsClone(dt) {
				c.Transport = configure(dt)
			} else {
				c.Transport = dt
			}
		}
	} else if tr, ok := c.Transport.(*http.Transport); ok && tr != nil {
		if needsClone(tr) {
			c.Transport = configure(tr)
		}
	} else if ct, ok := c.Transport.(marketConfigurableTransport); ok {
		c.Transport = ct.ConfigureMarketTransport(needsClone, configure)
	}
	return &c
}

func trimHTTPOWS(s string) string {
	return strings.Trim(s, " \t")
}

func parseStrictNonNegInt64(s string) (int64, bool) {
	if len(s) == 0 {
		return 0, false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, false
		}
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		return 0, false
	}
	return n, true
}

func strongETagHeader(h http.Header) string {
	vals := h.Values("ETag")
	if len(vals) != 1 {
		return ""
	}
	s := trimHTTPOWS(vals[0])
	if len(s) < 2 || strings.HasPrefix(s, "W/") || strings.HasPrefix(s, "w/") {
		return ""
	}
	if s[0] != '"' || s[len(s)-1] != '"' {
		return ""
	}
	for i := 1; i < len(s)-1; i++ {
		b := s[i]
		if !(b == 0x21 || (b >= 0x23 && b <= 0x7e) || b >= 0x80) {
			return ""
		}
	}
	return s
}

func parseContentRangeHeader(h http.Header, wantStart, wantTotal int64) bool {
	vals := h.Values("Content-Range")
	if len(vals) != 1 {
		return false
	}
	s := trimHTTPOWS(vals[0])
	rest, ok := strings.CutPrefix(s, "bytes ")
	if !ok {
		return false
	}
	rangePart, totalPart, ok := strings.Cut(rest, "/")
	if !ok || totalPart == "*" {
		return false
	}
	startStr, endStr, ok := strings.Cut(rangePart, "-")
	if !ok {
		return false
	}
	start, ok1 := parseStrictNonNegInt64(startStr)
	end, ok2 := parseStrictNonNegInt64(endStr)
	total, ok3 := parseStrictNonNegInt64(totalPart)
	if !ok1 || !ok2 || !ok3 {
		return false
	}
	return start == wantStart && total == wantTotal && end == wantTotal-1 && end >= start
}

type idleWatchReader struct {
	rc        io.ReadCloser
	timeout   time.Duration
	cancel    context.CancelFunc
	mu        sync.Mutex
	timer     *time.Timer
	stopHook  func() bool
	stopped   bool
	stalled   atomic.Bool
	closeOnce sync.Once
}

func (w *idleWatchReader) closeBody() {
	w.closeOnce.Do(func() {
		_ = w.rc.Close()
	})
}

func newIdleWatchReader(ctx context.Context, rc io.ReadCloser, timeout time.Duration, cancel context.CancelFunc) *idleWatchReader {
	w := &idleWatchReader{
		rc:      rc,
		timeout: timeout,
		cancel:  cancel,
	}
	if ctx != nil {
		w.stopHook = context.AfterFunc(ctx, w.closeBody)
	}
	if timeout > 0 {
		w.timer = time.AfterFunc(timeout, w.onTimeout)
	}
	return w
}

func (w *idleWatchReader) onTimeout() {
	w.mu.Lock()
	if w.stopped {
		w.mu.Unlock()
		return
	}
	w.stalled.Store(true)
	w.mu.Unlock()
	w.cancel()
	w.closeBody()
}

func (w *idleWatchReader) Read(p []byte) (int, error) {
	n, err := w.rc.Read(p)
	if n > 0 {
		w.mu.Lock()
		if !w.stopped && !w.stalled.Load() && w.timer != nil {
			w.timer.Reset(w.timeout)
		}
		w.mu.Unlock()
	}
	return n, err
}

func (w *idleWatchReader) Stop() {
	w.mu.Lock()
	w.stopped = true
	if w.timer != nil {
		w.timer.Stop()
	}
	stopHook := w.stopHook
	w.stopHook = nil
	w.mu.Unlock()
	if stopHook != nil {
		stopHook()
	}
	w.closeBody()
}

func marketHTTPStatusErr(status int) error {
	switch status {
	case http.StatusTooManyRequests, http.StatusForbidden:
		return errors.New("GitHub 暂时限制访问，请稍后重试或从本地导入")
	case http.StatusNotFound:
		return errors.New("未找到公开仓库或正式发布版本")
	case http.StatusRequestedRangeNotSatisfiable:
		return marketChanged
	default:
		return marketErr
	}
}

func resetTempFile(f *os.File) error {
	if err := f.Truncate(0); err != nil {
		return err
	}
	_, err := f.Seek(0, io.SeekStart)
	return err
}

func fileSHA256Hex(f *os.File) (string, error) {
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return "", err
	}
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

type marketDownloadCandidate struct {
	url           string
	label         string
	mirrorHost    string
	headerTimeout time.Duration
	idleTimeout   time.Duration
}

func parseOfficialMarketAsset(downloadURL string) (repoName, tag, asset string, ok bool) {
	u, err := url.Parse(strings.TrimSpace(downloadURL))
	if err != nil || u.Opaque != "" || u.Scheme != "https" || !strings.EqualFold(u.Host, "github.com") ||
		u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return "", "", "", false
	}
	rawParts := strings.Split(strings.TrimPrefix(u.EscapedPath(), "/"), "/")
	decParts := strings.Split(strings.TrimPrefix(u.Path, "/"), "/")
	if len(rawParts) != 6 || len(decParts) != 6 {
		return "", "", "", false
	}
	if !strings.EqualFold(decParts[0], "MiohalationM") || decParts[2] != "releases" || decParts[3] != "download" {
		return "", "", "", false
	}
	repo := decParts[1]
	if !strings.HasPrefix(repo, "zteplus-plugin-") || len(repo) <= len("zteplus-plugin-") {
		return "", "", "", false
	}
	for _, idx := range []int{1, 4, 5} {
		if rawParts[idx] == "" || decParts[idx] == "" || decParts[idx] == "." || decParts[idx] == ".." ||
			strings.ContainsAny(decParts[idx], `/\`) {
			return "", "", "", false
		}
	}
	return rawParts[1], rawParts[4], rawParts[5], true
}

func officialMarketAssetCDN(downloadURL string) (cdnURL, cdnHost, label string, ok bool) {
	base, host := normalizeMarketMirrorPrefix(marketOfficialCDNBase)
	if base == "" || host == "" {
		return "", "", "", false
	}
	repo, tag, asset, ok := parseOfficialMarketAsset(downloadURL)
	if !ok {
		return "", "", "", false
	}
	return base + "plugins/" + repo + "/" + tag + "/" + asset, host, "官方加速 " + host, true
}

func officialMarketAssetMirrors(downloadURL string, headerTimeout, idleTimeout time.Duration) []marketDownloadCandidate {
	var out []marketDownloadCandidate
	if cdnURL, cdnHost, cdnLabel, ok := officialMarketAssetCDN(downloadURL); ok {
		out = append(out, marketDownloadCandidate{
			url:           cdnURL,
			label:         cdnLabel,
			mirrorHost:    cdnHost,
			headerTimeout: headerTimeout,
			idleTimeout:   idleTimeout,
		})
	}
	repo, tag, asset, ok := parseOfficialMarketAsset(downloadURL)
	if !ok {
		return out
	}
	if cnbBase, cnbHost := normalizeMarketMirrorPrefix(marketOfficialCNBBase); cnbBase != "" && cnbHost != "" {
		out = append(out, marketDownloadCandidate{
			url:           cnbBase + repo + "/-/releases/download/" + tag + "/" + asset,
			label:         "官方国内镜像 " + cnbHost,
			mirrorHost:    cnbHost,
			headerTimeout: headerTimeout,
			idleTimeout:   idleTimeout,
		})
	}
	if glBase, glHost := normalizeMarketMirrorPrefix(marketOfficialGitLabBase); glBase != "" && glHost != "" {
		out = append(out, marketDownloadCandidate{
			url:           glBase + "zteplus%2F" + repo + "/packages/generic/releases/" + tag + "/" + asset,
			label:         "官方镜像 " + glHost,
			mirrorHost:    glHost,
			headerTimeout: headerTimeout,
			idleTimeout:   idleTimeout,
		})
	}
	return out
}

func downloadMarketAssetWithMirrors(ctx context.Context, c *http.Client, repo string, pkg marketAsset, tmp *os.File, strictContentLength bool, obs *marketObserver) (int64, error) {
	var mirrorCandidates []marketDownloadCandidate
	// Public mirrors are only eligible when GitHub provided a native SHA-256
	// digest so every mirror candidate is cryptographically verified inside the
	// fallback loop before exiting (never risking an unverified same-size mirror
	// payload bypassing fallback to direct GitHub).
	if pkg.downloadURL != "" && pkg.sha256Hex != "" {
		mirrorCandidates = append(mirrorCandidates, officialMarketAssetMirrors(pkg.downloadURL, marketMirrorHeaderTimeout, marketMirrorIdleTimeout)...)
		seen := make(map[string]bool, len(marketMirrorPrefixes))
		for _, rawPrefix := range marketMirrorPrefixes {
			prefix, host := normalizeMarketMirrorPrefix(rawPrefix)
			if prefix == "" || seen[prefix] {
				continue
			}
			seen[prefix] = true
			mirrorCandidates = append(mirrorCandidates, marketDownloadCandidate{
				url:           prefix + pkg.downloadURL,
				label:         marketMirrorSourceLabel(prefix),
				mirrorHost:    host,
				headerTimeout: marketMirrorHeaderTimeout,
				idleTimeout:   marketMirrorIdleTimeout,
			})
		}
	}
	directCand := marketDownloadCandidate{
		url:           "https://api.github.com/repos/" + repo + "/releases/assets/" + strconv.FormatInt(pkg.ID, 10),
		label:         marketMirrorSourceLabel(""),
		headerTimeout: marketHeaderTimeout,
		idleTimeout:   marketIdleStallTimeout,
	}
	var candidates []marketDownloadCandidate
	if marketPreferDirect(ctx) && len(mirrorCandidates) > 0 {
		directCand.headerTimeout = marketMirrorHeaderTimeout
		directCand.idleTimeout = marketMirrorIdleTimeout
		candidates = append(candidates, directCand)
		candidates = append(candidates, mirrorCandidates...)
		last := &candidates[len(candidates)-1]
		last.headerTimeout = marketHeaderTimeout
		last.idleTimeout = marketIdleStallTimeout
	} else {
		candidates = append(candidates, mirrorCandidates...)
		candidates = append(candidates, directCand)
	}

	var lastErr error
	for i, cand := range candidates {
		if ctx.Err() != nil {
			if errors.Is(ctx.Err(), context.DeadlineExceeded) {
				return 0, formatMarketCeilingErr(0, pkg.Size)
			}
			return 0, errMarketCanceled
		}
		if i > 0 {
			if err := resetTempFile(tmp); err != nil {
				obs.recordCause(err)
				return 0, errors.New("无法重置临时下载文件")
			}
		}
		obs.markByteAt(time.Time{})
		obs.update(func(p *marketProgress) {
			p.Source = cand.label
			p.DownloadedBytes = 0
			p.SpeedBps = 0
			p.StalledSec = 0
			p.Resumes = 0
		})
		candClient := *c
		candClient.Timeout = 0
		if cand.mirrorHost != "" {
			candClient.CheckRedirect = marketMirrorRedirect(cand.mirrorHost)
		} else {
			candClient.CheckRedirect = marketRedirect
		}
		n, err := downloadMarketAssetWithTimeouts(ctx, &candClient, cand.url, tmp, pkg.Size, strictContentLength, cand.headerTimeout, cand.idleTimeout, obs)
		if err != nil {
			if ctx.Err() != nil || i == len(candidates)-1 {
				return n, err
			}
			lastErr = err
			continue
		}
		if pkg.sha256Hex != "" {
			gotSHA, err := fileSHA256Hex(tmp)
			if err != nil {
				obs.recordCause(err)
				return 0, errors.New("无法校验临时下载文件")
			}
			if gotSHA != pkg.sha256Hex {
				obs.recordCause(fmt.Errorf("pkg_sha256_mismatch source=%s got=%s want=%s", cand.label, gotSHA, pkg.sha256Hex))
				if cand.mirrorHost != "" && i < len(candidates)-1 {
					_ = resetTempFile(tmp)
					lastErr = marketChanged
					continue
				}
				return 0, marketChanged
			}
		}
		return n, nil
	}
	if lastErr != nil {
		return 0, lastErr
	}
	return 0, marketErr
}

func fetchMarketPubKey(ctx context.Context, c *http.Client, repo string, key marketAsset, cache *marketCache, obs *marketObserver) (ed25519.PublicKey, error) {
	cacheKey := marketPubKeyCacheKey(repo, key)
	if pk, ok := cache.getPubKey(cacheKey); ok {
		return pk, nil
	}
	var mirrorCandidates []marketDownloadCandidate
	if key.sha256Hex != "" && key.downloadURL != "" {
		mirrorCandidates = append(mirrorCandidates, officialMarketAssetMirrors(key.downloadURL, marketMirrorHeaderTimeout, 0)...)
		seen := make(map[string]bool, len(marketMirrorPrefixes))
		for _, rawPrefix := range marketMirrorPrefixes {
			prefix, host := normalizeMarketMirrorPrefix(rawPrefix)
			if prefix == "" || seen[prefix] {
				continue
			}
			seen[prefix] = true
			mirrorCandidates = append(mirrorCandidates, marketDownloadCandidate{
				url:           prefix + key.downloadURL,
				label:         marketMirrorSourceLabel(prefix),
				mirrorHost:    host,
				headerTimeout: marketMirrorHeaderTimeout,
			})
		}
	}
	directCand := marketDownloadCandidate{
		url:           "https://api.github.com/repos/" + repo + "/releases/assets/" + strconv.FormatInt(key.ID, 10),
		label:         marketMirrorSourceLabel(""),
		headerTimeout: marketMetaTimeout,
	}
	var candidates []marketDownloadCandidate
	if marketPreferDirect(ctx) && len(mirrorCandidates) > 0 {
		directCand.headerTimeout = marketMirrorHeaderTimeout
		candidates = append(candidates, directCand)
		candidates = append(candidates, mirrorCandidates...)
		candidates[len(candidates)-1].headerTimeout = marketMetaTimeout
	} else {
		candidates = append(candidates, mirrorCandidates...)
		candidates = append(candidates, directCand)
	}

	for i, cand := range candidates {
		hasFallback := i < len(candidates)-1
		if ctx.Err() != nil {
			if errors.Is(ctx.Err(), context.DeadlineExceeded) {
				return nil, marketTimeout
			}
			return nil, errMarketCanceled
		}
		candClient := *c
		candClient.Timeout = 0
		if cand.mirrorHost != "" {
			candClient.CheckRedirect = marketMirrorRedirect(cand.mirrorHost)
		} else {
			candClient.CheckRedirect = marketRedirect
		}
		attemptTimeout := cand.headerTimeout
		if attemptTimeout <= 0 {
			attemptTimeout = marketMetaTimeout
		}
		pubCtx, pubCancel := context.WithTimeout(ctx, attemptTimeout)
		req, err := http.NewRequestWithContext(pubCtx, http.MethodGet, cand.url, nil)
		if err != nil {
			pubCancel()
			obs.recordCause(err)
			if hasFallback {
				continue
			}
			return nil, marketErr
		}
		if cand.mirrorHost == "" {
			req.Header.Set("Accept", "application/octet-stream")
		}
		req.Header.Set("Accept-Encoding", "identity")
		req.Header.Set("User-Agent", "ZTEPlus-Plugins")
		resp, err := candClient.Do(req)
		if err != nil {
			pubCancel()
			obs.recordCause(err)
			if ctx.Err() != nil {
				if errors.Is(ctx.Err(), context.DeadlineExceeded) {
					return nil, marketTimeout
				}
				return nil, errMarketCanceled
			}
			if hasFallback {
				continue
			}
			return nil, classifyMarketTransferErr(pubCtx, err)
		}
		if resp.StatusCode != http.StatusOK {
			status := resp.StatusCode
			_ = resp.Body.Close()
			pubCancel()
			obs.recordCause(fmt.Errorf("http %d", status))
			if hasFallback {
				continue
			}
			return nil, marketHTTPStatusErr(status)
		}
		data, err := io.ReadAll(io.LimitReader(resp.Body, 257))
		_ = resp.Body.Close()
		pubCancel()
		if err != nil {
			obs.recordCause(err)
			if ctx.Err() != nil {
				if errors.Is(ctx.Err(), context.DeadlineExceeded) {
					return nil, marketTimeout
				}
				return nil, errMarketCanceled
			}
			if hasFallback {
				continue
			}
			return nil, classifyMarketTransferErr(pubCtx, err)
		}
		if int64(len(data)) < key.Size {
			obs.recordCause(fmt.Errorf("pubkey_short_read got=%d want=%d", len(data), key.Size))
			if hasFallback {
				continue
			}
			return nil, marketInterrupted
		}
		if int64(len(data)) != key.Size {
			obs.recordCause(fmt.Errorf("pubkey_size_mismatch got=%d want=%d", len(data), key.Size))
			if cand.mirrorHost != "" && hasFallback {
				continue
			}
			return nil, marketChanged
		}
		if key.sha256Hex != "" {
			sum := sha256.Sum256(data)
			gotSHA := hex.EncodeToString(sum[:])
			if gotSHA != key.sha256Hex {
				obs.recordCause(fmt.Errorf("pubkey_sha256_mismatch source=%s got=%s want=%s", cand.label, gotSHA, key.sha256Hex))
				if cand.mirrorHost != "" && hasFallback {
					continue
				}
				return nil, marketChanged
			}
		}
		k, err := rpkg.ParsePublicKey(string(data))
		if err != nil {
			obs.recordCause(err)
			if cand.mirrorHost != "" && hasFallback {
				continue
			}
			return nil, marketChanged
		}
		cache.putPubKey(cacheKey, k)
		return k, nil
	}
	return nil, marketErr
}

func downloadMarketAsset(ctx context.Context, c *http.Client, path string, tmp *os.File, expectedSize int64, strictContentLength bool, obs *marketObserver) (int64, error) {
	return downloadMarketAssetWithTimeouts(ctx, c, path, tmp, expectedSize, strictContentLength, marketHeaderTimeout, marketIdleStallTimeout, obs)
}

func downloadMarketAssetWithTimeouts(ctx context.Context, c *http.Client, target string, tmp *os.File, expectedSize int64, strictContentLength bool, headerTimeout, idleTimeout time.Duration, obs *marketObserver) (int64, error) {
	reqURL := target
	isAPI := true
	if strings.HasPrefix(target, "https://") {
		u, err := url.Parse(target)
		if err != nil || u.Host == "" {
			obs.recordCause(err)
			return 0, marketErr
		}
		isAPI = strings.EqualFold(u.Host, "api.github.com")
	} else {
		reqURL = "https://api.github.com" + target
	}
	var (
		offset             int64
		etag               string
		retriesUsed        int
		zeroProgressStreak int
	)
	pr := &progressReader{
		total: expectedSize,
		onUpdate: func(downloaded, speedBps int64, gotBytes bool) {
			if gotBytes {
				obs.markByteAt(time.Now())
			}
			obs.update(func(p *marketProgress) {
				p.DownloadedBytes = downloaded
				p.SpeedBps = speedBps
				if gotBytes {
					p.StalledSec = 0
				}
			})
		},
	}
	pr.reset(0)
	buf := make([]byte, 32<<10)

	waitBackoff := func() error {
		if marketRetryBackoff <= 0 {
			return ctx.Err()
		}
		timer := time.NewTimer(marketRetryBackoff)
		defer timer.Stop()
		select {
		case <-timer.C:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}

	canResume := func(stalled bool, bytesThisAttempt int64) bool {
		if ctx.Err() != nil {
			return false
		}
		if offset == 0 && stalled {
			return false
		}
		if offset <= 0 || offset >= expectedSize || etag == "" {
			return false
		}
		if retriesUsed >= marketMaxResumeAttempts {
			return false
		}
		if bytesThisAttempt == 0 {
			zeroProgressStreak++
		} else {
			zeroProgressStreak = 0
		}
		return zeroProgressStreak < 2
	}

	for {
		resuming := offset > 0 && etag != ""
		if resuming {
			if err := waitBackoff(); err != nil {
				if errors.Is(err, context.DeadlineExceeded) {
					obs.recordCause(err)
					return offset, formatMarketCeilingErr(offset, expectedSize)
				}
				return offset, errMarketCanceled
			}
			retriesUsed++
			obs.setPhase("resuming")
			obs.update(func(p *marketProgress) {
				p.Resumes = retriesUsed
				p.MaxResumes = marketMaxResumeAttempts
				p.SpeedBps = 0
				p.StalledSec = 0
			})
		}

		attemptCtx, attemptCancel := context.WithCancel(ctx)
		req, err := http.NewRequestWithContext(attemptCtx, http.MethodGet, reqURL, nil)
		if err != nil {
			attemptCancel()
			obs.recordCause(err)
			return offset, marketErr
		}
		if isAPI {
			req.Header.Set("Accept", "application/octet-stream")
		}
		req.Header.Set("Accept-Encoding", "identity")
		req.Header.Set("User-Agent", "ZTEPlus-Plugins")
		if resuming {
			req.Header.Set("Range", "bytes="+strconv.FormatInt(offset, 10)+"-")
			req.Header.Set("If-Range", etag)
		}

		var headerTimedOut atomic.Bool
		var headerTimer *time.Timer
		if headerTimeout > 0 {
			headerTimer = time.AfterFunc(headerTimeout, func() {
				headerTimedOut.Store(true)
				attemptCancel()
			})
		}
		resp, err := c.Do(req)
		if headerTimer != nil {
			headerTimer.Stop()
		}
		if err != nil {
			attemptCancel()
			obs.recordCause(err)
			if ctx.Err() != nil {
				if errors.Is(ctx.Err(), context.DeadlineExceeded) {
					return offset, formatMarketCeilingErr(offset, expectedSize)
				}
				return offset, errMarketCanceled
			}
			if resuming && canResume(headerTimedOut.Load(), 0) {
				continue
			}
			if headerTimedOut.Load() || isMarketTimeoutErr(attemptCtx, err) {
				return offset, formatMarketTimeoutErr(offset, expectedSize)
			}
			return offset, formatMarketInterruptedErr(offset, expectedSize)
		}

		if resuming {
			switch resp.StatusCode {
			case http.StatusPartialContent:
				if !parseContentRangeHeader(resp.Header, offset, expectedSize) {
					_ = resp.Body.Close()
					attemptCancel()
					obs.recordCause(fmt.Errorf("invalid content-range: count=%d val=%q offset=%d total=%d", len(resp.Header.Values("Content-Range")), resp.Header.Get("Content-Range"), offset, expectedSize))
					return offset, marketChanged
				}
				if resp.ContentLength >= 0 && resp.ContentLength != expectedSize-offset {
					_ = resp.Body.Close()
					attemptCancel()
					obs.recordCause(fmt.Errorf("partial content_length_mismatch got=%d want=%d", resp.ContentLength, expectedSize-offset))
					return offset, marketChanged
				}
				respETag := strongETagHeader(resp.Header)
				if respETag == "" || respETag != etag {
					_ = resp.Body.Close()
					attemptCancel()
					obs.recordCause(fmt.Errorf("partial etag mismatch"))
					return offset, marketChanged
				}
			case http.StatusOK:
				if (strictContentLength && resp.ContentLength >= 0 && resp.ContentLength != expectedSize) ||
					(!strictContentLength && resp.ContentLength > 0 && resp.ContentLength != expectedSize) {
					_ = resp.Body.Close()
					attemptCancel()
					obs.recordCause(fmt.Errorf("content_length_mismatch got=%d want=%d", resp.ContentLength, expectedSize))
					return offset, marketChanged
				}
				if err := tmp.Truncate(0); err != nil {
					_ = resp.Body.Close()
					attemptCancel()
					obs.recordCause(err)
					return offset, errors.New("无法重置临时下载文件")
				}
				if _, err := tmp.Seek(0, io.SeekStart); err != nil {
					_ = resp.Body.Close()
					attemptCancel()
					obs.recordCause(err)
					return offset, errors.New("无法重置临时下载文件")
				}
				offset = 0
				etag = strongETagHeader(resp.Header)
				pr.reset(0)
				obs.update(func(p *marketProgress) {
					p.DownloadedBytes = 0
					p.SpeedBps = 0
					p.StalledSec = 0
				})
			default:
				status := resp.StatusCode
				_ = resp.Body.Close()
				attemptCancel()
				obs.recordCause(fmt.Errorf("http %d", status))
				return offset, marketHTTPStatusErr(status)
			}
		} else {
			if resp.StatusCode != http.StatusOK {
				status := resp.StatusCode
				_ = resp.Body.Close()
				attemptCancel()
				obs.recordCause(fmt.Errorf("http %d", status))
				return offset, marketHTTPStatusErr(status)
			}
			if (strictContentLength && resp.ContentLength >= 0 && resp.ContentLength != expectedSize) ||
				(!strictContentLength && resp.ContentLength > 0 && resp.ContentLength != expectedSize) {
				_ = resp.Body.Close()
				attemptCancel()
				obs.recordCause(fmt.Errorf("content_length_mismatch got=%d want=%d", resp.ContentLength, expectedSize))
				return offset, marketChanged
			}
			etag = strongETagHeader(resp.Header)
		}

		obs.setPhase("downloading")
		obs.markByteAt(time.Now())

		watched := newIdleWatchReader(attemptCtx, resp.Body, idleTimeout, attemptCancel)
		remaining := expectedSize - offset
		pr.r = io.LimitReader(watched, remaining+1)
		if resuming && offset > 0 {
			pr.reset(offset)
		}

		var written int64
		var readErr, writeErr error
		limit := remaining + 1
		for written < limit {
			want := len(buf)
			if rem := limit - written; rem < int64(want) {
				want = int(rem)
			}
			nr, er := pr.Read(buf[:want])
			if nr > 0 {
				nw, ew := tmp.Write(buf[:nr])
				if nw > 0 {
					written += int64(nw)
				}
				if ew != nil {
					writeErr = ew
					break
				}
				if nr != nw {
					writeErr = io.ErrShortWrite
					break
				}
			}
			if er != nil {
				if er != io.EOF {
					readErr = er
				}
				break
			}
		}
		stalled := watched.stalled.Load()
		watched.Stop()
		attemptCancel()
		offset += written

		if writeErr != nil {
			obs.recordCause(writeErr)
			return offset, errors.New("写入临时下载文件失败")
		}
		if offset > expectedSize {
			obs.recordCause(fmt.Errorf("pkg_oversize got=%d want=%d", offset, expectedSize))
			return offset, marketChanged
		}
		if ctx.Err() != nil {
			if errors.Is(ctx.Err(), context.DeadlineExceeded) {
				obs.recordCause(ctx.Err())
				return offset, formatMarketCeilingErr(offset, expectedSize)
			}
			return offset, errMarketCanceled
		}
		if offset == expectedSize && readErr == nil {
			return offset, nil
		}
		if readErr != nil {
			obs.recordCause(readErr)
		} else {
			obs.recordCause(fmt.Errorf("pkg_short_read got=%d want=%d", offset, expectedSize))
		}
		if canResume(stalled, written) {
			continue
		}
		if stalled {
			return offset, formatMarketStallErrFor(offset, expectedSize, idleTimeout)
		}
		if readErr != nil && isMarketTimeoutErr(attemptCtx, readErr) {
			return offset, formatMarketTimeoutErr(offset, expectedSize)
		}
		return offset, formatMarketInterruptedErr(offset, expectedSize)
	}
}

func (s *Server) setMarketLastByteAt(t time.Time) {
	s.marketProgMu.Lock()
	s.marketLastByteAt = t
	s.marketProgMu.Unlock()
}

func (s *Server) pruneMarketDlMapsLocked(now time.Time) {
	for k, v := range s.marketPreCanceled {
		if !now.Before(v.expires) {
			delete(s.marketPreCanceled, k)
		}
	}
	for k, v := range s.marketDlRecent {
		if !now.Before(v.expires) {
			delete(s.marketDlRecent, k)
		}
	}
}

func (s *Server) recordMarketPreCancelLocked(opID, sessionID string, now time.Time) {
	if s.marketPreCanceled == nil {
		s.marketPreCanceled = make(map[string]marketPreCancelEntry, marketPreCancelMaxEntries)
	}
	if _, exists := s.marketPreCanceled[opID]; !exists && len(s.marketPreCanceled) >= marketPreCancelMaxEntries {
		var oldestKey string
		var oldestExp time.Time
		first := true
		for k, v := range s.marketPreCanceled {
			if first || v.expires.Before(oldestExp) || (v.expires.Equal(oldestExp) && k < oldestKey) {
				oldestKey = k
				oldestExp = v.expires
				first = false
			}
		}
		if !first {
			delete(s.marketPreCanceled, oldestKey)
		}
	}
	s.marketPreCanceled[opID] = marketPreCancelEntry{
		sessionID: sessionID,
		expires:   now.Add(marketPreCancelTTL),
	}
}

func (s *Server) recordMarketRecentOpLocked(opID, sessionID string, state marketDownloadState, now time.Time) {
	if s.marketDlRecent == nil {
		s.marketDlRecent = make(map[string]marketRecentOpEntry, marketRecentOpMaxEntries)
	}
	if _, exists := s.marketDlRecent[opID]; !exists && len(s.marketDlRecent) >= marketRecentOpMaxEntries {
		var oldestKey string
		var oldestExp time.Time
		first := true
		for k, v := range s.marketDlRecent {
			if first || v.expires.Before(oldestExp) || (v.expires.Equal(oldestExp) && k < oldestKey) {
				oldestKey = k
				oldestExp = v.expires
				first = false
			}
		}
		if !first {
			delete(s.marketDlRecent, oldestKey)
		}
	}
	s.marketDlRecent[opID] = marketRecentOpEntry{
		sessionID: sessionID,
		state:     state,
		expires:   now.Add(marketRecentOpTTL),
	}
}

func (s *Server) finalizeMarketDownloadOp(op *marketDownloadOp, finalState marketDownloadState) {
	if op == nil {
		return
	}
	now := time.Now()
	s.marketDlMu.Lock()
	if s.marketDlOp != op {
		s.marketDlMu.Unlock()
		return
	}
	s.pruneMarketDlMapsLocked(now)
	if op.state != marketDlCanceled && op.state != marketDlDone {
		op.state = finalState
	}
	s.recordMarketRecentOpLocked(op.opID, op.sessionID, op.state, now)
	s.marketDlOp = nil
	s.marketDlMu.Unlock()
}

func (s *Server) finalizeMarketDownloadResult(op *marketDownloadOp, err error, reqCanceled bool, obsPhase string) bool {
	now := time.Now()
	s.marketDlMu.Lock()
	s.pruneMarketDlMapsLocked(now)
	canceled := false
	if err == nil {
		if op.state != marketDlCanceled && op.state != marketDlDone {
			op.state = marketDlDone
		}
	} else {
		isTimeout := errors.Is(err, marketTimeout)
		canceled = op.state != marketDlInstalling && !isTimeout &&
			(op.state == marketDlCanceled || errors.Is(err, errMarketCanceled) ||
				(reqCanceled && obsPhase != "installing"))
		if canceled {
			op.state = marketDlCanceled
		} else if op.state != marketDlCanceled && op.state != marketDlDone {
			op.state = marketDlDone
		}
	}
	s.recordMarketRecentOpLocked(op.opID, op.sessionID, op.state, now)
	if s.marketDlOp == op {
		s.marketDlOp = nil
	}
	s.marketDlMu.Unlock()
	return canceled
}

func (s *Server) handleMarketCancel(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	var req struct {
		OpID string `json:"op_id"`
	}
	if r.Body == nil {
		writeError(w, http.StatusBadRequest, "invalid_market", "缺少有效的操作标识")
		return
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 512))
	if err != nil || len(strings.TrimSpace(string(raw))) == 0 || json.Unmarshal(raw, &req) != nil || !marketOpIDRE.MatchString(req.OpID) {
		writeError(w, http.StatusBadRequest, "invalid_market", "缺少有效的操作标识")
		return
	}
	callerSess := marketRequestSessionID(r)
	now := time.Now()
	s.marketDlMu.Lock()
	s.pruneMarketDlMapsLocked(now)
	if op := s.marketDlOp; op != nil && op.opID == req.OpID {
		if op.sessionID != "" && callerSess != op.sessionID {
			s.marketDlMu.Unlock()
			writeError(w, http.StatusForbidden, "forbidden", "无权取消其他会话的下载任务")
			return
		}
		switch op.state {
		case marketDlActive:
			op.state = marketDlCanceled
			cancelFn := op.cancel
			s.marketDlMu.Unlock()
			if cancelFn != nil {
				cancelFn()
			}
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "canceled": true, "status": "canceled", "op_id": op.opID})
		case marketDlCanceled:
			s.marketDlMu.Unlock()
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "canceled": true, "status": "canceled", "op_id": op.opID})
		case marketDlInstalling:
			s.marketDlMu.Unlock()
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "canceled": false, "status": "installing", "op_id": op.opID})
		default:
			s.marketDlMu.Unlock()
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "canceled": false, "status": "done", "op_id": op.opID})
		}
		return
	}
	if rec, ok := s.marketDlRecent[req.OpID]; ok {
		if rec.sessionID != "" && callerSess != rec.sessionID {
			s.marketDlMu.Unlock()
			writeError(w, http.StatusForbidden, "forbidden", "无权取消其他会话的下载任务")
			return
		}
		if rec.state == marketDlCanceled {
			s.marketDlMu.Unlock()
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "canceled": true, "status": "canceled", "op_id": req.OpID})
		} else {
			s.marketDlMu.Unlock()
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "canceled": false, "status": "done", "op_id": req.OpID})
		}
		return
	}
	if s.marketDlOp != nil {
		s.marketDlMu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "canceled": false, "status": "mismatch", "op_id": req.OpID})
		return
	}
	if pc, ok := s.marketPreCanceled[req.OpID]; ok && pc.sessionID != "" && pc.sessionID != callerSess {
		s.marketDlMu.Unlock()
		writeError(w, http.StatusForbidden, "forbidden", "无权取消其他会话的下载任务")
		return
	}
	s.recordMarketPreCancelLocked(req.OpID, callerSess, now)
	s.marketDlMu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "canceled": true, "status": "canceled", "op_id": req.OpID})
}

func (s *Server) handleMarketProgress(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	callerSess := marketRequestSessionID(r)
	s.marketProgMu.RLock()
	if s.marketProgSession != "" && callerSess != s.marketProgSession {
		s.marketProgMu.RUnlock()
		writeJSON(w, http.StatusOK, marketProgress{})
		return
	}
	snap := s.marketProg
	lastByte := s.marketLastByteAt
	s.marketProgMu.RUnlock()
	if snap.Active && snap.Phase == "downloading" && !lastByte.IsZero() {
		if idle := time.Since(lastByte); idle >= 3*time.Second {
			snap.StalledSec = int(idle / time.Second)
			snap.SpeedBps = 0
		}
	}
	writeJSON(w, http.StatusOK, snap)
}

func (s *Server) setMarketProgress(fn func(*marketProgress)) {
	s.marketProgMu.Lock()
	fn(&s.marketProg)
	s.marketProgMu.Unlock()
}

func (s *Server) setMarketProgressForSession(sessionID string, fn func(*marketProgress)) {
	s.marketProgMu.Lock()
	s.marketProgSession = sessionID
	fn(&s.marketProg)
	s.marketProgMu.Unlock()
}

func (s *Server) logMarketFailure(q marketQuery, obs *marketObserver, err error) {
	if s.log == nil || err == nil {
		return
	}
	if obs != nil && obs.cause != nil {
		s.log.Printf("market: repo=%s pkg=%d phase=%s err=%s cause=%s", q.Repo, q.Package, obs.phase, err.Error(), safeMarketErrForLog(obs.cause))
	} else {
		phase := ""
		if obs != nil {
			phase = obs.phase
		}
		s.log.Printf("market: repo=%s pkg=%d phase=%s err=%s", q.Repo, q.Package, phase, err.Error())
	}
}

func (s *Server) marketHostForRelease(repo string, rb rpkgBackend) marketHostInfo {
	var (
		reclaimable int64
		items       []rpkghost.Item
	)
	if rb != nil {
		items = rb.RPKGList().Items
		for _, item := range items {
			if strings.EqualFold(item.MarketRepo, repo) {
				if item.StorageLocation != rpkghost.StorageUSB {
					reclaimable = max(0, item.DiskBytes)
				}
				break
			}
		}
	}
	return marketHostInfoWithRepo(s.be, reclaimable, items, rb != nil, repo)
}

func (s *Server) transitionMarketBeforeInstall(op *marketDownloadOp, dlCtx, reqCtx context.Context, obs *marketObserver, pkgSize int64) error {
	s.marketDlMu.Lock()
	if op.state != marketDlActive {
		s.marketDlMu.Unlock()
		return errMarketCanceled
	}
	if errors.Is(dlCtx.Err(), context.DeadlineExceeded) {
		op.state = marketDlDone
		s.marketDlMu.Unlock()
		obs.recordCause(dlCtx.Err())
		return formatMarketCeilingErr(pkgSize, pkgSize)
	}
	if dlCtx.Err() != nil || reqCtx.Err() != nil {
		op.state = marketDlCanceled
		s.marketDlMu.Unlock()
		return errMarketCanceled
	}
	op.state = marketDlInstalling
	s.marketDlMu.Unlock()
	return nil
}

func (s *Server) handleMarket(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	backend, ok := s.be.(interface{ MarketClient() *http.Client })
	if !ok {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "此环境仅支持本地导入")
		return
	}
	var q marketQuery
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 2048))
	if err != nil || json.Unmarshal(raw, &q) != nil || !validMarketKeyword(q.Query) ||
		!validMarketSort(q.Sort) ||
		(q.OpID != "" && !marketOpIDRE.MatchString(q.OpID)) ||
		q.Repo != "" && (!validRepo(q.Repo) || q.Query != "") || q.Package < 0 || q.Key < 0 ||
		(q.Package > 0 && q.Repo == "") || (q.Key > 0 && q.Package == 0) {
		writeError(w, http.StatusBadRequest, "invalid_market", "请输入关键词或 GitHub 仓库地址")
		return
	}
	q.Storage = strings.ToLower(strings.TrimSpace(q.Storage))
	if q.Storage != "" && q.Storage != rpkghost.StorageInternal && q.Storage != rpkghost.StorageUSB {
		writeError(w, http.StatusBadRequest, "invalid_storage", "无效的存储目标（仅支持 internal 或 usb）")
		return
	}
	if q.Repo != "" && marketRepoDelisted(q.Repo) {
		writeError(w, http.StatusGone, marketDelistedCode, errMarketDelisted.Error())
		return
	}

	var rb rpkgBackend
	if b, ok := s.be.(rpkgBackend); ok {
		rb = b
	}
	sessionID := marketRequestSessionID(r)

	// Read-only catalog search (never blocks on rpkgGate, supersedes stale in-flight search per session).
	if q.Repo == "" {
		cacheKey := marketSearchCacheKey(q)
		if !q.Refresh {
			if rows, ok := s.marketCache.getSearch(cacheKey); ok {
				writeJSON(w, http.StatusOK, rows)
				return
			}
		}
		slotCtx, releaseSlot, err := s.marketSearchSlot.acquire(r.Context(), sessionID, &s.marketReadLimit)
		if err != nil {
			writeError(w, statusClientClosedRequest, "request_canceled", "请求已取消")
			return
		}
		defer releaseSlot()

		c := prepareMarketMetaClient(backend.MarketClient())
		ctx, cancel := context.WithTimeout(s.marketCtx(slotCtx), marketMetaTimeout)
		defer cancel()

		obs := &marketObserver{phase: "search"}
		rows, err := fetchMarketRepos(ctx, c, q, obs)
		if err != nil {
			if r.Context().Err() != nil || slotCtx.Err() != nil {
				writeError(w, statusClientClosedRequest, "request_canceled", "请求已取消")
				return
			}
			s.logMarketFailure(q, obs, err)
			writeError(w, http.StatusBadGateway, "market_failed", err.Error())
			return
		}
		s.marketCache.putSearch(cacheKey, rows)
		writeJSON(w, http.StatusOK, rows)
		return
	}

	// Read-only release metadata lookup (never blocks on rpkgGate, caches raw release, re-annotates live host storage).
	if q.Package == 0 {
		host := s.marketHostForRelease(q.Repo, rb)
		var (
			rawRel  marketRelease
			haveRel bool
		)
		if !q.Refresh {
			rawRel, haveRel = s.marketCache.getRelease(q.Repo)
		}
		var (
			repoMeta     marketRepoMeta
			haveRepoMeta bool
		)
		if q.IncludeRepo && !q.Refresh {
			repoMeta, haveRepoMeta = s.marketCache.getRepoMeta(q.Repo)
		}
		needRepoFetch := q.IncludeRepo && !haveRepoMeta
		if !haveRel || needRepoFetch {
			slotCtx, releaseSlot, err := s.marketReleaseSlot.acquire(r.Context(), sessionID, &s.marketReadLimit)
			if err != nil {
				writeError(w, statusClientClosedRequest, "request_canceled", "请求已取消")
				return
			}
			defer releaseSlot()

			c := prepareMarketMetaClient(backend.MarketClient())
			ctx, cancel := context.WithTimeout(s.marketCtx(slotCtx), marketMetaTimeout)
			defer cancel()

			if !haveRel {
				obs := &marketObserver{phase: "metadata"}
				fetched, err := fetchMarketRelease(ctx, c, q.Repo, obs)
				if err != nil {
					if r.Context().Err() != nil || slotCtx.Err() != nil {
						writeError(w, statusClientClosedRequest, "request_canceled", "请求已取消")
						return
					}
					s.logMarketFailure(q, obs, err)
					writeError(w, http.StatusBadGateway, "market_failed", err.Error())
					return
				}
				rawRel = fetched
				s.marketCache.putRelease(q.Repo, rawRel)
			}
			if needRepoFetch {
				if fetchedMeta, ok := fetchMarketRepoMeta(ctx, c, q.Repo); ok {
					repoMeta = fetchedMeta
					haveRepoMeta = true
					s.marketCache.putRepoMeta(q.Repo, repoMeta)
				} else if r.Context().Err() != nil || slotCtx.Err() != nil {
					writeError(w, statusClientClosedRequest, "request_canceled", "请求已取消")
					return
				}
			}
		}
		respRel := annotateMarketRelease(rawRel, host)
		if haveRepoMeta {
			if len(repoMeta.Topics) > 0 {
				respRel.RepoTopics = append([]string(nil), repoMeta.Topics...)
			}
			respRel.RepoTopicsKnown = repoMeta.TopicsKnown
			respRel.RepoStars = repoMeta.Stars
			respRel.RepoHTMLURL = repoMeta.HTMLURL
		}
		writeJSON(w, http.StatusOK, respRel)
		return
	}

	// Package download / inspect / install (serialized ONLY by rpkgGate + TryPackageWork).
	if r.Context().Err() != nil {
		writeError(w, statusClientClosedRequest, "canceled", errMarketCanceled.Error())
		return
	}
	if !s.rpkgGate.TryLock() {
		writeError(w, http.StatusConflict, "busy", "已有插件正在处理，请稍后重试")
		return
	}
	defer s.rpkgGate.Unlock()

	if gate, ok := s.be.(interface{ TryPackageWork() (func(), bool) }); ok {
		release, acquired := gate.TryPackageWork()
		if !acquired {
			writeError(w, http.StatusConflict, "busy", rpkghost.ErrBusy.Error())
			return
		}
		defer release()
	}

	c := prepareMarketDownloadClient(backend.MarketClient())
	ctx, cancel := context.WithTimeout(s.marketCtx(r.Context()), marketDownloadMaxTimeout)
	defer cancel()

	nowTime := time.Now()
	s.marketDlMu.Lock()
	s.pruneMarketDlMapsLocked(nowTime)
	s.marketDlSeq++
	opID := q.OpID
	if opID == "" {
		opID = fmt.Sprintf("op-%d", s.marketDlSeq)
	}
	if pc, ok := s.marketPreCanceled[opID]; ok && (pc.sessionID == "" || pc.sessionID == sessionID) {
		delete(s.marketPreCanceled, opID)
		s.recordMarketRecentOpLocked(opID, sessionID, marketDlCanceled, nowTime)
		s.marketDlMu.Unlock()
		s.setMarketLastByteAt(time.Time{})
		s.setMarketProgressForSession(sessionID, func(p *marketProgress) {
			*p = marketProgress{
				Active:    false,
				OpID:      opID,
				Repo:      q.Repo,
				PackageID: q.Package,
				Phase:     "canceled",
				Error:     errMarketCanceled.Error(),
			}
		})
		writeError(w, statusClientClosedRequest, "canceled", errMarketCanceled.Error())
		return
	}
	op := &marketDownloadOp{
		opID:      opID,
		sessionID: sessionID,
		state:     marketDlActive,
		cancel:    cancel,
	}
	s.marketDlOp = op
	s.marketDlMu.Unlock()
	defer s.finalizeMarketDownloadOp(op, marketDlDone)

	now := nowTime.Unix()
	s.setMarketLastByteAt(time.Time{})
	s.setMarketProgressForSession(sessionID, func(p *marketProgress) {
		*p = marketProgress{
			Active:     true,
			OpID:       opID,
			Repo:       q.Repo,
			PackageID:  q.Package,
			Phase:      "metadata",
			MaxResumes: marketMaxResumeAttempts,
			StartedAt:  now,
		}
	})
	var obs *marketObserver
	obs = &marketObserver{
		phase:    "metadata",
		onUpdate: s.setMarketProgress,
		onByteAt: s.setMarketLastByteAt,
		beforeInstall: func(pkgSize int64) error {
			return s.transitionMarketBeforeInstall(op, ctx, r.Context(), obs, pkgSize)
		},
		onComplete: func() {
			s.setMarketLastByteAt(time.Time{})
			s.finalizeMarketDownloadOp(op, marketDlDone)
			s.setMarketProgress(func(p *marketProgress) {
				p.Active = false
				p.Phase = "done"
				p.SpeedBps = 0
				p.StalledSec = 0
				if p.TotalBytes > 0 {
					p.DownloadedBytes = p.TotalBytes
				}
				p.Error = ""
			})
		},
	}

	var cachedRel *marketRelease
	if !q.Refresh {
		if cached, ok := s.marketCache.getRelease(q.Repo); ok {
			if _, _, matched := matchMarketAssets(cached, q.Package, q.Key); matched {
				cp := cached
				cachedRel = &cp
			}
		}
	}
	err = serveMarketWithBackend(ctx, w, c, q, s.be, rb, unknownMarketHost(), obs, &s.marketCache, cachedRel)
	s.setMarketLastByteAt(time.Time{})
	canceled := s.finalizeMarketDownloadResult(op, err, r.Context().Err() != nil, obs.phase)
	if err != nil {
		if canceled {
			s.setMarketProgress(func(p *marketProgress) {
				p.Active = false
				p.Phase = "canceled"
				p.SpeedBps = 0
				p.StalledSec = 0
				p.Error = errMarketCanceled.Error()
			})
			writeError(w, statusClientClosedRequest, "canceled", errMarketCanceled.Error())
			return
		}
		s.setMarketProgress(func(p *marketProgress) {
			p.Active = false
			p.Phase = "error"
			p.SpeedBps = 0
			p.StalledSec = 0
			p.Error = err.Error()
		})
		s.logMarketFailure(q, obs, err)
		if writeMissingDependencyError(w, err) {
			return
		}
		writeError(w, http.StatusBadGateway, "market_failed", err.Error())
		return
	}
	s.setMarketProgress(func(p *marketProgress) {
		p.Active = false
		p.Phase = "done"
		p.SpeedBps = 0
		p.StalledSec = 0
		if p.TotalBytes > 0 {
			p.DownloadedBytes = p.TotalBytes
		}
		p.Error = ""
	})
}

func serveMarket(ctx context.Context, w http.ResponseWriter, c *http.Client, q marketQuery, rb rpkgBackend) error {
	return serveMarketWithObserver(ctx, w, c, q, rb, unknownMarketHost(), nil)
}

func serveMarketWithHost(ctx context.Context, w http.ResponseWriter, c *http.Client, q marketQuery, rb rpkgBackend, host marketHostInfo) error {
	return serveMarketWithObserver(ctx, w, c, q, rb, host, nil)
}

type marketRepoRaw struct {
	Name      string    `json:"full_name"`
	Summary   string    `json:"description"`
	Stars     int       `json:"stargazers_count"`
	Forks     int       `json:"forks_count,omitempty"`
	UpdatedAt string    `json:"updated_at,omitempty"`
	PushedAt  string    `json:"pushed_at,omitempty"`
	Topics    *[]string `json:"topics"`
	HTMLURL   string    `json:"html_url,omitempty"`
	Archived  bool      `json:"archived"`
}

func fetchMarketRepos(ctx context.Context, c *http.Client, q marketQuery, obs *marketObserver) ([]marketRepo, error) {
	if !validMarketSort(q.Sort) {
		return nil, marketErr
	}
	var data struct {
		Items []marketRepoRaw `json:"items"`
	}
	sortKey := marketSearchSortKey(q)
	path := "/search/repositories?per_page=24&q=" + url.QueryEscape(strings.TrimSpace("topic:zteplus-plugin archived:false "+q.Query))
	switch sortKey {
	case "stars", "updated":
		path += "&sort=" + sortKey + "&order=desc"
	}
	if err := marketJSONObserved(ctx, c, path, &data, obs); err != nil {
		return nil, err
	}
	rows := []marketRepo{}
	for _, raw := range data.Items {
		if !raw.Archived && validRepo(raw.Name) && !marketRepoDelisted(raw.Name) && len(raw.Summary) <= 2048 {
			item := marketRepo{
				Name:      raw.Name,
				Summary:   raw.Summary,
				Stars:     max(0, raw.Stars),
				Forks:     max(0, raw.Forks),
				UpdatedAt: raw.UpdatedAt,
				PushedAt:  raw.PushedAt,
				HTMLURL:   sanitizeGitHubURL(raw.HTMLURL),
				Archived:  raw.Archived,
			}
			if len(item.PushedAt) > 64 {
				item.PushedAt = ""
			}
			if len(item.UpdatedAt) > 64 {
				item.UpdatedAt = ""
			}
			if item.UpdatedAt == "" && item.PushedAt != "" {
				item.UpdatedAt = item.PushedAt
			}
			if raw.Topics != nil {
				item.Topics = sanitizeTopics(*raw.Topics)
				item.TopicsKnown = true
			}
			rows = append(rows, item)
		}
		if len(rows) == 24 {
			break
		}
	}
	return rows, nil
}

func fetchMarketRepoMeta(ctx context.Context, c *http.Client, repo string) (marketRepoMeta, bool) {
	var data marketRepoRaw
	if err := marketJSONObserved(ctx, c, "/repos/"+repo, &data, nil); err != nil {
		return marketRepoMeta{}, false
	}
	meta := marketRepoMeta{
		TopicsKnown: data.Topics != nil,
		Stars:       max(0, data.Stars),
		HTMLURL:     sanitizeGitHubURL(data.HTMLURL),
	}
	if data.Topics != nil {
		meta.Topics = sanitizeTopics(*data.Topics)
	}
	return meta, true
}

func fetchMarketRelease(ctx context.Context, c *http.Client, repo string, obs *marketObserver) (marketRelease, error) {
	return fetchMarketReleaseWithBudget(ctx, c, repo, obs, marketMirrorHeaderTimeout)
}

func fetchMarketReleaseWithBudget(ctx context.Context, c *http.Client, repo string, obs *marketObserver, mirrorBudget time.Duration) (marketRelease, error) {
	obs.setPhase("metadata")
	base := "/repos/" + repo + "/releases/"
	var raw rawMarketRelease
	if err := marketJSONObservedWithBudget(ctx, c, base+"latest", &raw, obs, mirrorBudget); err != nil {
		return marketRelease{}, err
	}
	if raw.Tag == "" || len(raw.Tag) > 128 {
		return marketRelease{}, marketChanged
	}
	release := marketRelease{
		Tag:         raw.Tag,
		Name:        strings.TrimSpace(raw.Name),
		PublishedAt: raw.PublishedAt,
		HTMLURL:     sanitizeGitHubURL(raw.HTMLURL),
		Body:        sanitizeReleaseBody(raw.Body),
	}
	if r := []rune(release.Name); len(r) > 128 {
		release.Name = string(r[:128])
	}
	if len(release.PublishedAt) > 64 {
		release.PublishedAt = ""
	}
	assets := []marketAsset{}
	totalDownloads := 0
	for _, ra := range raw.Assets {
		if ra.State != "uploaded" || ra.ID < 1 || ra.Size <= 0 || len(ra.Name) > 200 {
			continue
		}
		a := marketAsset{
			ID:          ra.ID,
			Name:        ra.Name,
			Size:        ra.Size,
			State:       ra.State,
			Downloads:   max(0, ra.Downloads),
			sha256Hex:   parseGitHubAssetSHA256(ra.Digest),
			downloadURL: validMarketReleaseDownloadURL(repo, ra.BrowserDownloadURL),
		}
		name := strings.ToLower(a.Name)
		switch {
		case strings.HasSuffix(name, ".rpkg") && a.Size <= rpkghost.USBMaxPackage:
			totalDownloads += a.Downloads
		case strings.HasSuffix(name, ".pub") && a.Size <= 256:
		default:
			continue
		}
		assets = append(assets, a)
	}
	release.Assets = assets
	release.TotalDownloads = totalDownloads
	return release, nil
}

func pickVariantPackageID(assets []marketAsset, hostArch, want string) int64 {
	var exactFit, anyFit, exactAll, anyAll []int
	for i := range assets {
		a := assets[i]
		if !a.ArchMatch {
			continue
		}
		switch want {
		case "shared":
			if a.Variant != "shared" {
				continue
			}
		case "standalone":
			if a.Variant == "shared" {
				continue
			}
		}
		aTag, _ := classifyMarketAsset(a.Name)
		if aTag == hostArch {
			exactAll = append(exactAll, i)
			if a.FitsStorage {
				exactFit = append(exactFit, i)
			}
		} else {
			anyAll = append(anyAll, i)
			if a.FitsStorage {
				anyFit = append(anyFit, i)
			}
		}
	}
	if want == "standalone" {
		for _, group := range [][]int{exactFit, anyFit} {
			if len(group) == 0 {
				continue
			}
			var fulls, slims []int
			for _, idx := range group {
				if assets[idx].Variant == "slim" {
					slims = append(slims, idx)
				} else {
					fulls = append(fulls, idx)
				}
			}
			if len(fulls) > 0 {
				return assets[pickSmallestMarketAsset(assets, fulls)].ID
			}
			return assets[pickSmallestMarketAsset(assets, slims)].ID
		}
		for _, group := range [][]int{exactAll, anyAll} {
			if len(group) > 0 {
				return assets[pickSmallestMarketAsset(assets, group)].ID
			}
		}
		return 0
	}
	for _, group := range [][]int{exactFit, anyFit, exactAll, anyAll} {
		if len(group) > 0 {
			return assets[pickSmallestMarketAsset(assets, group)].ID
		}
	}
	return 0
}

func annotateMarketRelease(raw marketRelease, host marketHostInfo) marketRelease {
	rel := cloneMarketRelease(raw)
	if host.Arch == "" {
		host.Arch = marketHostArch()
	}
	annotated, rec, reason, budget, _ := selectMarketPackage(rel.Assets, host)
	rel.Assets = annotated
	rel.RecommendedPackageID = rec.ID
	rel.RecommendedReason = reason
	rel.HostArch = host.Arch
	if host.PluginFreeBytes >= 0 {
		rel.PluginFreeBytes = host.PluginFreeBytes
	}
	if budget >= 0 {
		rel.PluginBudgetBytes = budget
	}
	if host.USBBound && host.USBFreeBytes >= 0 {
		rel.USBBound = true
		rel.USBFreeBytes = host.USBFreeBytes
		rel.USBBudgetBytes = max(0, marketUSBBudget(host))
	} else {
		rel.USBBound = false
		rel.USBFreeBytes = 0
		rel.USBBudgetBytes = 0
	}
	if len(host.InstalledRuntimes) > 0 {
		ids := make([]string, 0, len(host.InstalledRuntimes))
		for id := range host.InstalledRuntimes {
			ids = append(ids, id)
		}
		sort.Strings(ids)
		rel.InstalledRuntimes = ids
		rel.InstalledRuntimeVersions = maps.Clone(host.InstalledRuntimes)
	} else {
		rel.InstalledRuntimes = nil
		rel.InstalledRuntimeVersions = nil
	}
	if len(host.BuiltinApplets) > 0 {
		applets := append([]string(nil), host.BuiltinApplets...)
		sort.Strings(applets)
		rel.BuiltinApplets = applets
	} else {
		rel.BuiltinApplets = nil
	}
	rel.SharedPackageID = pickVariantPackageID(rel.Assets, host.Arch, "shared")
	rel.StandalonePackageID = pickVariantPackageID(rel.Assets, host.Arch, "standalone")
	repoLower := strings.ToLower(strings.TrimSpace(host.Repo))
	if rel.SharedPackageID > 0 &&
		strings.HasPrefix(repoLower, "miohalationm/zteplus-plugin-") &&
		repoLower != "miohalationm/zteplus-plugin-box" {
		rel.SharedRuntimeRepo = "MiohalationM/zteplus-plugin-box"
	} else {
		rel.SharedRuntimeRepo = ""
	}
	rel.SharedRuntimeMatched = hasMatchingSharedRuntime(host)
	return rel
}

func matchMarketAssets(release marketRelease, pkgID, keyID int64) (pkg, key marketAsset, ok bool) {
	for _, a := range release.Assets {
		name := strings.ToLower(a.Name)
		if strings.HasSuffix(name, ".rpkg") && pkgID == a.ID {
			pkg = a
		} else if strings.HasSuffix(name, ".pub") && keyID == a.ID {
			key = a
		}
	}
	if pkg.ID == 0 || (keyID > 0 && (key.ID == 0 || key.ID == pkg.ID)) {
		return marketAsset{}, marketAsset{}, false
	}
	return pkg, key, true
}

func serveMarketWithObserver(ctx context.Context, w http.ResponseWriter, c *http.Client, q marketQuery, rb rpkgBackend, host marketHostInfo, obs *marketObserver) error {
	return serveMarketInternal(ctx, w, c, q, rb, host, obs, nil, nil)
}

func serveMarketInternal(ctx context.Context, w http.ResponseWriter, c *http.Client, q marketQuery, rb rpkgBackend, host marketHostInfo, obs *marketObserver, cache *marketCache, cachedRel *marketRelease) error {
	return serveMarketWithBackend(ctx, w, c, q, rb, rb, host, obs, cache, cachedRel)
}

func serveMarketWithBackend(ctx context.Context, w http.ResponseWriter, c *http.Client, q marketQuery, hostBe any, rb rpkgBackend, host marketHostInfo, obs *marketObserver, cache *marketCache, cachedRel *marketRelease) error {
	storage := strings.ToLower(strings.TrimSpace(q.Storage))
	if storage != "" && storage != rpkghost.StorageInternal && storage != rpkghost.StorageUSB {
		return errors.New("无效的存储目标（仅支持 internal 或 usb）")
	}
	if q.Repo == "" {
		rows, err := fetchMarketRepos(ctx, c, q, obs)
		if err != nil {
			return err
		}
		writeJSON(w, http.StatusOK, rows)
		return nil
	}
	if marketRepoDelisted(q.Repo) {
		return errMarketDelisted
	}

	var release marketRelease
	if cachedRel != nil {
		release = *cachedRel
	} else {
		metaCtx, metaCancel := context.WithTimeout(ctx, marketMetaTimeout)
		fetched, err := fetchMarketRelease(metaCtx, c, q.Repo, obs)
		metaCancel()
		if err != nil {
			return err
		}
		release = fetched
		if cache != nil {
			cache.putRelease(q.Repo, release)
		}
	}
	if q.Package == 0 {
		writeJSON(w, http.StatusOK, annotateMarketRelease(release, host))
		return nil
	}

	pkg, key, matched := matchMarketAssets(release, q.Package, q.Key)
	if !matched {
		obs.recordCause(fmt.Errorf("asset_mismatch pkg=%d matched_pkg=%d key=%d matched_key=%d", q.Package, pkg.ID, q.Key, key.ID))
		return marketChanged
	}
	obs.update(func(p *marketProgress) {
		p.FileName = pkg.Name
		p.TotalBytes = pkg.Size
	})

	effectiveStorage := storage
	if effectiveStorage == "" && q.Install && rb != nil {
		for _, item := range rb.RPKGList().Items {
			if strings.EqualFold(item.MarketRepo, q.Repo) && item.StorageLocation == rpkghost.StorageUSB {
				effectiveStorage = rpkghost.StorageUSB
				break
			}
		}
	}
	useUSB := effectiveStorage == rpkghost.StorageUSB
	var (
		stageRoot  *os.Root
		tmp        *os.File
		tmpRelName string
		tmpPath    string
	)
	defer func() {
		if tmp != nil {
			_ = tmp.Close()
		}
		if stageRoot != nil {
			if tmpRelName != "" {
				_ = stageRoot.Remove(tmpRelName)
			}
			_ = stageRoot.Close()
		} else if tmpPath != "" {
			_ = os.Remove(tmpPath)
		}
	}()
	if useUSB {
		if pkg.Size > rpkghost.USBMaxPackage {
			return fmt.Errorf("插件包超过 USB 扩展存储上限（%d MiB）", rpkghost.USBMaxPackage>>20)
		}
		root, dir, err := openUSBStageHandle(hostBe)
		if err != nil {
			obs.recordCause(err)
			return err
		}
		stageRoot = root
		free, err := tmpFreeSpace(dir)
		if err != nil || free < pkg.Size+rpkghost.USBFloorBytes {
			obs.recordCause(err)
			return errors.New("USB 扩展存储可用空间不足或不可用，无法下载该插件包")
		}
		f, relName, err := createTempInStageRoot(stageRoot, "zteplus-market-")
		if err != nil {
			obs.recordCause(err)
			return errors.New("无法创建临时下载文件")
		}
		tmp = f
		tmpRelName = relName
		tmpPath = f.Name()
	} else {
		if pkg.Size > rpkg.MaxPackage {
			return fmt.Errorf("插件包超过内置闪存上限（%d MiB），请选择外接 USB 扩展存储安装", rpkg.MaxPackage>>20)
		}
		free, err := tmpFreeSpace(os.TempDir())
		if err == nil && free < pkg.Size+config.DefaultFlashFloorBytes {
			if rb, ok := hostBe.(rpkgCacheReclaimBackend); ok && rb.RPKGReclaimStoppedCache() > 0 {
				free, err = tmpFreeSpace(os.TempDir())
			}
		}
		if err != nil || free < pkg.Size+config.DefaultFlashFloorBytes {
			obs.recordCause(err)
			return errors.New("路由器临时空间不足或不可用，无法下载该插件包")
		}
		f, err := os.CreateTemp("", "zteplus-market-*.rpkg")
		if err != nil {
			obs.recordCause(err)
			return errors.New("无法创建临时下载文件")
		}
		tmp = f
		tmpPath = f.Name()
	}

	dlClient := prepareMarketDownloadClient(c)
	defer dlClient.CloseIdleConnections()

	var (
		pubKey ed25519.PublicKey
		pubErr error
		pubObs marketObserver
		pubCh  chan struct{}
		pubWG  sync.WaitGroup
	)
	dlGroupCtx, dlGroupCancel := context.WithCancel(ctx)
	if key.ID > 0 {
		pubCh = make(chan struct{})
		pubWG.Add(1)
		go func() {
			defer pubWG.Done()
			defer close(pubCh)
			pk, err := fetchMarketPubKey(dlGroupCtx, dlClient, q.Repo, key, cache, &pubObs)
			if err != nil {
				pubErr = err
				dlGroupCancel()
				return
			}
			pubKey = pk
		}()
	}

	n, dlErr := downloadMarketAssetWithMirrors(dlGroupCtx, dlClient, q.Repo, pkg, tmp, true, obs)
	if dlErr != nil {
		dlGroupCancel()
	}
	if pubCh != nil {
		select {
		case <-pubCh:
		default:
			if dlErr == nil {
				obs.setPhase("pubkey")
			}
			<-pubCh
		}
	}
	pubWG.Wait()
	dlGroupCancel()
	if dlErr != nil {
		if pubErr != nil && dlGroupCtx.Err() != nil && ctx.Err() == nil && errors.Is(dlErr, errMarketCanceled) {
			obs.setPhase("pubkey")
			obs.recordCause(pubObs.cause)
			return pubErr
		}
		return dlErr
	}
	if pubErr != nil {
		obs.setPhase("pubkey")
		obs.recordCause(pubObs.cause)
		return pubErr
	}

	if obs != nil && obs.beforeInstall != nil {
		if err := obs.beforeInstall(pkg.Size); err != nil {
			return err
		}
	}
	obs.setPhase("installing")
	obs.update(func(p *marketProgress) {
		p.DownloadedBytes = pkg.Size
		p.SpeedBps = 0
		p.StalledSec = 0
	})
	installCtx, installCancel := context.WithTimeout(context.WithoutCancel(ctx), marketInstallTimeout)
	defer installCancel()
	if q.Install {
		var (
			item rpkghost.Item
			err  error
		)
		switch effectiveStorage {
		case rpkghost.StorageUSB:
			if optBe, ok := hostBe.(rpkgInstallOptsBackend); ok {
				item, err = optBe.RPKGInstallWithOptions(installCtx, tmp, n, pubKey, q.Repo, pkg.ID, rpkghost.InstallOptions{Storage: rpkghost.StorageUSB, CheckDeps: true})
			} else if storage == "" && rb != nil {
				item, err = rb.RPKGInstall(installCtx, tmp, n, pubKey, q.Repo, pkg.ID)
			} else {
				return rpkghost.ErrUSBUnavailable
			}
		case rpkghost.StorageInternal:
			if optBe, ok := hostBe.(rpkgInstallOptsBackend); ok {
				item, err = optBe.RPKGInstallWithOptions(installCtx, tmp, n, pubKey, q.Repo, pkg.ID, rpkghost.InstallOptions{Storage: rpkghost.StorageInternal, CheckDeps: true})
			} else {
				if rb == nil {
					return errors.New("插件宿主尚未就绪")
				}
				item, err = rb.RPKGInstall(installCtx, tmp, n, pubKey, q.Repo, pkg.ID)
			}
		default:
			if rb == nil {
				return errors.New("插件宿主尚未就绪")
			}
			item, err = rb.RPKGInstall(installCtx, tmp, n, pubKey, q.Repo, pkg.ID)
		}
		if err != nil {
			obs.recordCause(err)
			return err
		}
		if obs != nil && obs.onComplete != nil {
			obs.onComplete()
		}
		writeJSON(w, http.StatusOK, item)
		return nil
	}
	var (
		rep *rpkg.Report
		err error
	)
	if useUSB {
		rep, err = rpkg.InspectWithLimits(installCtx, tmp, n, pubKey, rpkghost.USBMaxPackage, rpkghost.USBMaxExpanded)
	} else {
		rep, err = rpkg.Inspect(installCtx, tmp, n, pubKey)
	}
	if err != nil {
		obs.recordCause(err)
		return err
	}
	if obs != nil && obs.onComplete != nil {
		obs.onComplete()
	}
	writeJSON(w, http.StatusOK, rep)
	return nil
}

// validMarketKeyword accepts up to 64 Unicode letters, numbers, or the
// four literal separators previously allowed by the market query grammar.
func validMarketKeyword(s string) bool {
	n := 0
	for _, r := range s {
		n++
		if n > 64 {
			return false
		}
		switch r {
		case ' ', '.', '_', '-':
		default:
			if !unicode.IsLetter(r) && !unicode.IsNumber(r) {
				return false
			}
		}
	}
	return true
}
