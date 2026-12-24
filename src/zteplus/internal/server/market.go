package server

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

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
	Variant     string `json:"variant,omitempty"` // "full" | "slim" | ""
	ArchMatch   bool   `json:"arch_match"`        // matches current host arch or "any"/unspecified
	FitsStorage bool   `json:"fits_storage"`      // fits within effective install/upgrade budget
}

type marketRelease struct {
	Tag                  string        `json:"tag_name"`
	Name                 string        `json:"name,omitempty"`
	PublishedAt          string        `json:"published_at,omitempty"`
	HTMLURL              string        `json:"html_url,omitempty"`
	Body                 string        `json:"body,omitempty"`
	TotalDownloads       int           `json:"total_downloads"`
	RepoTopics           []string      `json:"repo_topics,omitempty"`
	RepoTopicsKnown      bool          `json:"repo_topics_known,omitempty"`
	RepoStars            int           `json:"repo_stars,omitempty"`
	RepoHTMLURL          string        `json:"repo_html_url,omitempty"`
	RecommendedPackageID int64         `json:"recommended_package_id,omitempty"`
	RecommendedReason    string        `json:"recommended_reason,omitempty"`
	HostArch             string        `json:"host_arch,omitempty"`
	PluginFreeBytes      int64         `json:"plugin_free_bytes,omitempty"`
	PluginBudgetBytes    int64         `json:"plugin_budget_bytes,omitempty"`
	Assets               []marketAsset `json:"assets"`
}

type marketHostInfo struct {
	Arch             string // "arm64" or "armv5" (default "arm64" for Full host)
	PluginFreeBytes  int64  // -1 when unknown
	PluginFloorBytes int64  // minimum free space after installation
	ReclaimableBytes int64  // existing pkg + pkg.prev bytes when upgrading same repo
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
	}
}

func marketHostInfoFromBackend(be any, reclaimable int64) marketHostInfo {
	info := unknownMarketHost()
	info.ReclaimableBytes = max(0, reclaimable)
	sb, ok := be.(interface{ Status() model.Status })
	if !ok {
		return info
	}
	st := sb.Status().Storage
	if st.PluginFreeBytes > 0 || st.PluginTotalBytes > 0 {
		info.PluginFreeBytes = max(0, st.PluginFreeBytes)
		if st.PluginFloorBytes > 0 {
			info.PluginFloorBytes = st.PluginFloorBytes
		}
	}
	return info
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

func selectMarketPackage(assets []marketAsset, host marketHostInfo) (annotated []marketAsset, rec marketAsset, reason string, budget int64, ambiguous bool) {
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
		annotated[i].FitsStorage = budget < 0 || annotated[i].Size <= budget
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

	hasSlim, hasNonSlim := false, false
	for _, idx := range compat {
		if variants[idx] == "slim" {
			hasSlim = true
		} else {
			hasNonSlim = true
		}
	}
	dualVariant := hasSlim && hasNonSlim
	if dualVariant {
		for _, idx := range compat {
			if annotated[idx].Variant == "" {
				annotated[idx].Variant = "full"
			}
		}
	}

	var fitting []int
	for _, idx := range compat {
		if annotated[idx].FitsStorage {
			fitting = append(fitting, idx)
		}
	}
	if len(fitting) == 0 {
		best := pickSmallestMarketAsset(annotated, compat)
		reason = fmt.Sprintf("当前可用空间不足（需约 %s），请先清理闲置插件", formatCompactMiB(annotated[best].Size))
		return annotated, marketAsset{}, reason, budget, true
	}

	var nonSlimFit, slimFit []int
	for _, idx := range fitting {
		if annotated[idx].Variant == "slim" {
			slimFit = append(slimFit, idx)
		} else {
			nonSlimFit = append(nonSlimFit, idx)
		}
	}
	group := nonSlimFit
	pickedSlim := false
	if len(group) == 0 {
		group = slimFit
		pickedSlim = true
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
	case dualVariant && !pickedSlim && budget >= 0:
		reason = "本机空间充裕，已自动匹配完整版"
	case pickedSlim && hasNonSlim && budget >= 0:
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
	marketCacheTTL           = 60 * time.Second
	marketMetaTimeout        = 30 * time.Second
	marketHeaderTimeout      = 30 * time.Second
	marketIdleStallTimeout   = 45 * time.Second
	marketDownloadMaxTimeout = 600 * time.Second
	marketInstallTimeout     = 120 * time.Second
	marketMaxResumeAttempts  = 3
	marketRetryBackoff       = 1 * time.Second
)

var (
	repoRE                  = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9-]{0,38}/[a-zA-Z0-9_.-]{1,100}$`)
	keywordRE               = regexp.MustCompile(`^[\pL\pN ._-]{0,64}$`)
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

type marketCache struct {
	mu        sync.Mutex
	searches  map[string]marketSearchCacheEntry
	sOrder    []string
	releases  map[string]marketReleaseCacheEntry
	rOrder    []string
	repoMetas map[string]marketRepoMetaCacheEntry
	mOrder    []string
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
	return cloneMarketRepos(entry.rows), true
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
	if _, exists := mc.releases[key]; !exists {
		for len(mc.releases) >= marketCacheMaxEntries && len(mc.rOrder) > 0 {
			oldest := mc.rOrder[0]
			mc.rOrder = mc.rOrder[1:]
			delete(mc.releases, oldest)
		}
	}
	mc.releases[key] = marketReleaseCacheEntry{
		release: cloneMarketRelease(rel),
		expires: now.Add(ttl),
	}
	mc.rOrder = lruTouch(mc.rOrder, key)
}

type marketProgress struct {
	Active          bool   `json:"active"`
	OpID            string `json:"op_id,omitempty"`
	Repo            string `json:"repo,omitempty"`
	PackageID       int64  `json:"package_id,omitempty"`
	FileName        string `json:"file_name,omitempty"`
	Phase           string `json:"phase,omitempty"`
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
	stallSec := int(math.Round(marketIdleStallTimeout.Seconds()))
	if stallSec < 1 && marketIdleStallTimeout > 0 {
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

func marketJSONObserved(ctx context.Context, c *http.Client, path string, out any, obs *marketObserver) error {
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
	if len(data) > limit || json.Unmarshal(data, out) != nil {
		return marketErr
	}
	return nil
}

func prepareMarketClient(base *http.Client, timeout time.Duration) *http.Client {
	c := *base
	c.CheckRedirect = marketRedirect
	c.Timeout = timeout
	if c.Transport == nil {
		if dt, ok := http.DefaultTransport.(*http.Transport); ok && dt != nil {
			if dt.ResponseHeaderTimeout < marketHeaderTimeout {
				cloned := dt.Clone()
				cloned.ResponseHeaderTimeout = marketHeaderTimeout
				c.Transport = cloned
			} else {
				c.Transport = dt
			}
		}
	} else if tr, ok := c.Transport.(*http.Transport); ok && tr != nil {
		if tr.ResponseHeaderTimeout < marketHeaderTimeout {
			cloned := tr.Clone()
			cloned.ResponseHeaderTimeout = marketHeaderTimeout
			c.Transport = cloned
		}
	}
	return &c
}

func prepareMarketMetaClient(base *http.Client) *http.Client {
	return prepareMarketClient(base, marketMetaTimeout)
}

func prepareMarketDownloadClient(base *http.Client) *http.Client {
	return prepareMarketClient(base, 0)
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

func downloadMarketAsset(ctx context.Context, c *http.Client, path string, tmp *os.File, expectedSize int64, strictContentLength bool, obs *marketObserver) (int64, error) {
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
		req, err := http.NewRequestWithContext(attemptCtx, http.MethodGet, "https://api.github.com"+path, nil)
		if err != nil {
			attemptCancel()
			obs.recordCause(err)
			return offset, marketErr
		}
		req.Header.Set("Accept", "application/octet-stream")
		req.Header.Set("Accept-Encoding", "identity")
		req.Header.Set("User-Agent", "ZTEPlus-Plugins")
		if resuming {
			req.Header.Set("Range", "bytes="+strconv.FormatInt(offset, 10)+"-")
			req.Header.Set("If-Range", etag)
		}

		var headerTimedOut atomic.Bool
		var headerTimer *time.Timer
		if marketHeaderTimeout > 0 {
			headerTimer = time.AfterFunc(marketHeaderTimeout, func() {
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

		watched := newIdleWatchReader(attemptCtx, resp.Body, marketIdleStallTimeout, attemptCancel)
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
			return offset, formatMarketStallErr(offset, expectedSize)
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
	var reclaimable int64
	if rb != nil {
		for _, item := range rb.RPKGList().Items {
			if strings.EqualFold(item.MarketRepo, repo) {
				reclaimable = max(0, item.DiskBytes)
				break
			}
		}
	}
	return marketHostInfoFromBackend(s.be, reclaimable)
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
	if err != nil || json.Unmarshal(raw, &q) != nil || !keywordRE.MatchString(q.Query) ||
		!validMarketSort(q.Sort) ||
		(q.OpID != "" && !marketOpIDRE.MatchString(q.OpID)) ||
		q.Repo != "" && (!validRepo(q.Repo) || q.Query != "") || q.Package < 0 || q.Key < 0 ||
		(q.Package > 0 && q.Repo == "") || (q.Key > 0 && q.Package == 0) {
		writeError(w, http.StatusBadRequest, "invalid_market", "请输入关键词或 GitHub 仓库地址")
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
		ctx, cancel := context.WithTimeout(slotCtx, marketMetaTimeout)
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
			ctx, cancel := context.WithTimeout(slotCtx, marketMetaTimeout)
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
	ctx, cancel := context.WithTimeout(r.Context(), marketDownloadMaxTimeout)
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

	err = serveMarketWithObserver(ctx, w, c, q, rb, unknownMarketHost(), obs)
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
		if !raw.Archived && validRepo(raw.Name) && len(raw.Summary) <= 2048 {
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
	obs.setPhase("metadata")
	base := "/repos/" + repo + "/releases/"
	var release marketRelease
	if err := marketJSONObserved(ctx, c, base+"latest", &release, obs); err != nil {
		return marketRelease{}, err
	}
	if release.Tag == "" || len(release.Tag) > 128 {
		return marketRelease{}, marketChanged
	}
	if r := []rune(strings.TrimSpace(release.Name)); len(r) > 128 {
		release.Name = string(r[:128])
	} else {
		release.Name = string(r)
	}
	if len(release.PublishedAt) > 64 {
		release.PublishedAt = ""
	}
	release.HTMLURL = sanitizeGitHubURL(release.HTMLURL)
	release.Body = sanitizeReleaseBody(release.Body)
	assets := []marketAsset{}
	totalDownloads := 0
	for _, a := range release.Assets {
		if a.State != "uploaded" || a.ID < 1 || a.Size <= 0 || len(a.Name) > 200 {
			continue
		}
		if a.Downloads < 0 {
			a.Downloads = 0
		}
		name := strings.ToLower(a.Name)
		switch {
		case strings.HasSuffix(name, ".rpkg") && a.Size <= rpkg.MaxPackage:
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
	return rel
}

func serveMarketWithObserver(ctx context.Context, w http.ResponseWriter, c *http.Client, q marketQuery, rb rpkgBackend, host marketHostInfo, obs *marketObserver) error {
	if q.Repo == "" {
		rows, err := fetchMarketRepos(ctx, c, q, obs)
		if err != nil {
			return err
		}
		writeJSON(w, http.StatusOK, rows)
		return nil
	}

	metaCtx, metaCancel := context.WithTimeout(ctx, marketMetaTimeout)
	release, err := fetchMarketRelease(metaCtx, c, q.Repo, obs)
	metaCancel()
	if err != nil {
		return err
	}
	if q.Package == 0 {
		writeJSON(w, http.StatusOK, annotateMarketRelease(release, host))
		return nil
	}

	var key, pkg marketAsset
	for _, a := range release.Assets {
		name := strings.ToLower(a.Name)
		if strings.HasSuffix(name, ".rpkg") && q.Package == a.ID {
			pkg = a
		} else if strings.HasSuffix(name, ".pub") && q.Key == a.ID {
			key = a
		}
	}
	if pkg.ID == 0 || (q.Key > 0 && (key.ID == 0 || key.ID == pkg.ID)) {
		obs.recordCause(fmt.Errorf("asset_mismatch pkg=%d matched_pkg=%d key=%d matched_key=%d", q.Package, pkg.ID, q.Key, key.ID))
		return marketChanged
	}
	obs.update(func(p *marketProgress) {
		p.FileName = pkg.Name
		p.TotalBytes = pkg.Size
	})

	base := "/repos/" + q.Repo + "/releases/"
	var pubKey ed25519.PublicKey
	if key.ID > 0 {
		obs.setPhase("pubkey")
		pubCtx, pubCancel := context.WithTimeout(ctx, marketMetaTimeout)
		pubResp, err := marketGetObserved(pubCtx, c, base+"assets/"+strconv.FormatInt(key.ID, 10), true, obs)
		if err != nil {
			pubCancel()
			return err
		}
		data, err := io.ReadAll(io.LimitReader(pubResp.Body, 257))
		_ = pubResp.Body.Close()
		pubCancel()
		if err != nil {
			obs.recordCause(err)
			return classifyMarketTransferErr(pubCtx, err)
		}
		if int64(len(data)) < key.Size {
			obs.recordCause(fmt.Errorf("pubkey_short_read got=%d want=%d", len(data), key.Size))
			return marketInterrupted
		}
		if int64(len(data)) != key.Size {
			obs.recordCause(fmt.Errorf("pubkey_size_mismatch got=%d want=%d", len(data), key.Size))
			return marketChanged
		}
		k, err := rpkg.ParsePublicKey(string(data))
		if err != nil {
			obs.recordCause(err)
			return marketChanged
		}
		pubKey = k
	}

	free, err := tmpFreeSpace(os.TempDir())
	if err != nil || free < pkg.Size+config.DefaultFlashFloorBytes {
		obs.recordCause(err)
		return errors.New("路由器临时空间不足或不可用，无法下载该插件包")
	}

	tmp, err := os.CreateTemp("", "zteplus-market-*.rpkg")
	if err != nil {
		obs.recordCause(err)
		return errors.New("无法创建临时下载文件")
	}
	tmpName := tmp.Name()
	defer func() {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
	}()

	dlClient := prepareMarketDownloadClient(c)
	n, err := downloadMarketAsset(ctx, dlClient, base+"assets/"+strconv.FormatInt(pkg.ID, 10), tmp, pkg.Size, true, obs)
	if err != nil {
		return err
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
		if rb == nil {
			return errors.New("插件宿主尚未就绪")
		}
		item, err := rb.RPKGInstall(installCtx, tmp, n, pubKey, q.Repo, pkg.ID)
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
	rep, err := rpkg.Inspect(installCtx, tmp, n, pubKey)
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
