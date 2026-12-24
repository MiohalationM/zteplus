package server

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"

	"zteplus/internal/config"
	"zteplus/internal/model"
	"zteplus/internal/rpkg"
	"zteplus/internal/rpkghost"
)

type marketQuery struct {
	Query   string `json:"query"`
	Sort    string `json:"sort,omitempty"`
	Repo    string `json:"repo"`
	Package int64  `json:"package"`
	Key     int64  `json:"key"`
	Install bool   `json:"install"`
}

type marketRepo struct {
	Name      string   `json:"full_name"`
	Summary   string   `json:"description"`
	Stars     int      `json:"stargazers_count"`
	Forks     int      `json:"forks_count,omitempty"`
	UpdatedAt string   `json:"updated_at,omitempty"`
	PushedAt  string   `json:"pushed_at,omitempty"`
	Topics    []string `json:"topics,omitempty"`
	HTMLURL   string   `json:"html_url,omitempty"`
	Archived  bool     `json:"archived"`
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
	Body                 string        `json:"body,omitempty"`
	TotalDownloads       int           `json:"total_downloads,omitempty"`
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

var (
	repoRE            = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9-]{0,38}/[a-zA-Z0-9_.-]{1,100}$`)
	keywordRE         = regexp.MustCompile(`^[\pL\pN ._-]{0,64}$`)
	marketErr         = errors.New("无法读取社区发布，请检查联网或从本地导入")
	marketChanged     = errors.New("发布附件不匹配，请重新选择版本")
	marketTimeout     = errors.New("下载插件超时，请检查联网后重试或从本地导入")
	marketInterrupted = errors.New("下载插件中断，请重试或从本地导入")
)

type marketProgress struct {
	Active          bool   `json:"active"`
	Repo            string `json:"repo,omitempty"`
	PackageID       int64  `json:"package_id,omitempty"`
	FileName        string `json:"file_name,omitempty"`
	Phase           string `json:"phase,omitempty"`
	DownloadedBytes int64  `json:"downloaded_bytes"`
	TotalBytes      int64  `json:"total_bytes"`
	SpeedBps        int64  `json:"speed_bps,omitempty"`
	StartedAt       int64  `json:"started_at,omitempty"`
	Error           string `json:"error,omitempty"`
}

type marketObserver struct {
	phase    string
	cause    error
	onUpdate func(func(*marketProgress))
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

type progressReader struct {
	r         io.Reader
	total     int64
	read      int64
	started   time.Time
	lastEmit  time.Time
	lastBytes int64
	onUpdate  func(downloaded, speedBps int64)
}

func (p *progressReader) Read(buf []byte) (int, error) {
	n, err := p.r.Read(buf)
	if n > 0 {
		p.read += int64(n)
	}
	if p.onUpdate != nil && (err != nil || p.read-p.lastBytes >= 64<<10 || time.Since(p.lastEmit) >= 120*time.Millisecond) {
		now := time.Now()
		p.lastEmit = now
		p.lastBytes = p.read
		shown := p.read
		if p.total > 0 && shown > p.total {
			shown = p.total
		}
		var speed int64
		if elapsed := now.Sub(p.started); elapsed >= 100*time.Millisecond {
			speed = int64(float64(p.read) / elapsed.Seconds())
		}
		p.onUpdate(shown, speed)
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

func sanitizeTopics(topics []string) []string {
	var out []string
	for _, raw := range topics {
		t := strings.TrimSpace(raw)
		if t == "" || len(t) > 32 {
			continue
		}
		out = append(out, t)
		if len(out) == 6 {
			break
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

func (s *Server) handleMarketProgress(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	s.marketProgMu.RLock()
	snap := s.marketProg
	s.marketProgMu.RUnlock()
	writeJSON(w, http.StatusOK, snap)
}

func (s *Server) setMarketProgress(fn func(*marketProgress)) {
	s.marketProgMu.Lock()
	fn(&s.marketProg)
	s.marketProgMu.Unlock()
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
		q.Repo != "" && (!validRepo(q.Repo) || q.Query != "") || q.Package < 0 || q.Key < 0 ||
		(q.Package > 0 && q.Repo == "") || (q.Key > 0 && q.Package == 0) {
		writeError(w, http.StatusBadRequest, "invalid_market", "请输入关键词或 GitHub 仓库地址")
		return
	}
	if !s.marketGate.TryLock() {
		writeError(w, http.StatusConflict, "market_busy", "已有社区市场请求正在进行")
		return
	}
	defer s.marketGate.Unlock()

	if q.Package > 0 {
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
	}

	c := *backend.MarketClient()
	c.CheckRedirect = marketRedirect
	reqTimeout := 45 * time.Second
	ctxTimeout := 60 * time.Second
	if q.Package > 0 {
		reqTimeout = 120 * time.Second
		ctxTimeout = 135 * time.Second
	}
	c.Timeout = reqTimeout
	ctx, cancel := context.WithTimeout(r.Context(), ctxTimeout)
	defer cancel()

	var rb rpkgBackend
	if b, ok := s.be.(rpkgBackend); ok {
		rb = b
	}
	host := unknownMarketHost()
	if q.Repo != "" && q.Package == 0 {
		var reclaimable int64
		if rb != nil {
			for _, item := range rb.RPKGList().Items {
				if strings.EqualFold(item.MarketRepo, q.Repo) {
					reclaimable = max(0, item.DiskBytes)
					break
				}
			}
		}
		host = marketHostInfoFromBackend(s.be, reclaimable)
	}
	obs := &marketObserver{phase: "search"}
	if q.Repo != "" {
		obs.phase = "metadata"
	}
	if q.Package > 0 {
		now := time.Now().Unix()
		s.setMarketProgress(func(p *marketProgress) {
			*p = marketProgress{
				Active:    true,
				Repo:      q.Repo,
				PackageID: q.Package,
				Phase:     "metadata",
				StartedAt: now,
			}
		})
		obs.onUpdate = s.setMarketProgress
	}
	err = serveMarketWithObserver(ctx, w, &c, q, rb, host, obs)
	if q.Package > 0 {
		s.setMarketProgress(func(p *marketProgress) {
			p.Active = false
			if err != nil {
				p.Phase = "error"
				p.Error = err.Error()
			} else {
				p.Phase = "done"
				if p.TotalBytes > 0 {
					p.DownloadedBytes = p.TotalBytes
				}
				p.Error = ""
			}
		})
	}
	if err != nil {
		if s.log != nil {
			if obs.cause != nil {
				s.log.Printf("market: repo=%s pkg=%d phase=%s err=%s cause=%s", q.Repo, q.Package, obs.phase, err.Error(), safeMarketErrForLog(obs.cause))
			} else {
				s.log.Printf("market: repo=%s pkg=%d phase=%s err=%s", q.Repo, q.Package, obs.phase, err.Error())
			}
		}
		writeError(w, http.StatusBadGateway, "market_failed", err.Error())
	}
}

func serveMarket(ctx context.Context, w http.ResponseWriter, c *http.Client, q marketQuery, rb rpkgBackend) error {
	return serveMarketWithObserver(ctx, w, c, q, rb, unknownMarketHost(), nil)
}

func serveMarketWithHost(ctx context.Context, w http.ResponseWriter, c *http.Client, q marketQuery, rb rpkgBackend, host marketHostInfo) error {
	return serveMarketWithObserver(ctx, w, c, q, rb, host, nil)
}

func serveMarketWithObserver(ctx context.Context, w http.ResponseWriter, c *http.Client, q marketQuery, rb rpkgBackend, host marketHostInfo, obs *marketObserver) error {
	if q.Repo == "" {
		if !validMarketSort(q.Sort) {
			return marketErr
		}
		var data struct {
			Items []marketRepo `json:"items"`
		}
		sortKey := q.Sort
		if sortKey == "" {
			if strings.TrimSpace(q.Query) == "" {
				sortKey = "stars"
			} else {
				sortKey = "best"
			}
		}
		path := "/search/repositories?per_page=24&q=" + url.QueryEscape(strings.TrimSpace("topic:zteplus-plugin archived:false "+q.Query))
		switch sortKey {
		case "stars", "updated":
			path += "&sort=" + sortKey + "&order=desc"
		}
		if err := marketJSONObserved(ctx, c, path, &data, obs); err != nil {
			return err
		}
		rows := []marketRepo{}
		for _, item := range data.Items {
			if !item.Archived && validRepo(item.Name) && len(item.Summary) <= 2048 {
				if item.Stars < 0 {
					item.Stars = 0
				}
				if item.Forks < 0 {
					item.Forks = 0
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
				item.Topics = sanitizeTopics(item.Topics)
				item.HTMLURL = sanitizeGitHubURL(item.HTMLURL)
				rows = append(rows, item)
			}
			if len(rows) == 24 {
				break
			}
		}
		writeJSON(w, http.StatusOK, rows)
		return nil
	}

	obs.setPhase("metadata")
	base := "/repos/" + q.Repo + "/releases/"
	var release marketRelease
	if err := marketJSONObserved(ctx, c, base+"latest", &release, obs); err != nil {
		return err
	}
	if release.Tag == "" || len(release.Tag) > 128 {
		return marketChanged
	}
	if r := []rune(strings.TrimSpace(release.Name)); len(r) > 128 {
		release.Name = string(r[:128])
	} else {
		release.Name = string(r)
	}
	if len(release.PublishedAt) > 64 {
		release.PublishedAt = ""
	}
	release.Body = sanitizeReleaseBody(release.Body)
	var key, pkg marketAsset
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
			if q.Package == a.ID {
				pkg = a
			}
		case strings.HasSuffix(name, ".pub") && a.Size <= 256:
			if q.Key == a.ID {
				key = a
			}
		default:
			continue
		}
		assets = append(assets, a)
	}
	if q.Package == 0 {
		if host.Arch == "" {
			host.Arch = marketHostArch()
		}
		annotated, rec, reason, budget, _ := selectMarketPackage(assets, host)
		release.Assets = annotated
		release.TotalDownloads = totalDownloads
		release.RecommendedPackageID = rec.ID
		release.RecommendedReason = reason
		release.HostArch = host.Arch
		if host.PluginFreeBytes >= 0 {
			release.PluginFreeBytes = host.PluginFreeBytes
		}
		if budget >= 0 {
			release.PluginBudgetBytes = budget
		}
		writeJSON(w, http.StatusOK, release)
		return nil
	}
	if pkg.ID == 0 || (q.Key > 0 && (key.ID == 0 || key.ID == pkg.ID)) {
		obs.recordCause(fmt.Errorf("asset_mismatch pkg=%d matched_pkg=%d key=%d matched_key=%d", q.Package, pkg.ID, q.Key, key.ID))
		return marketChanged
	}
	obs.update(func(p *marketProgress) {
		p.FileName = pkg.Name
		p.TotalBytes = pkg.Size
	})

	get := func(a marketAsset) (*http.Response, error) {
		return marketGetObserved(ctx, c, base+"assets/"+strconv.FormatInt(a.ID, 10), true, obs)
	}
	var pubKey ed25519.PublicKey
	if key.ID > 0 {
		obs.setPhase("pubkey")
		pubResp, err := get(key)
		if err != nil {
			return err
		}
		data, err := io.ReadAll(io.LimitReader(pubResp.Body, 257))
		_ = pubResp.Body.Close()
		if err != nil {
			obs.recordCause(err)
			return classifyMarketTransferErr(ctx, err)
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
	obs.setPhase("downloading")
	body, err := get(pkg)
	if err != nil {
		return err
	}
	defer body.Body.Close()
	if body.ContentLength >= 0 && body.ContentLength != pkg.Size {
		obs.recordCause(fmt.Errorf("content_length_mismatch got=%d want=%d", body.ContentLength, pkg.Size))
		return marketChanged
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
	pr := &progressReader{
		r:       io.LimitReader(body.Body, pkg.Size+1),
		total:   pkg.Size,
		started: time.Now(),
		onUpdate: func(downloaded, speedBps int64) {
			obs.update(func(p *marketProgress) {
				p.DownloadedBytes = downloaded
				p.SpeedBps = speedBps
			})
		},
	}
	n, err := io.Copy(tmp, pr)
	if err != nil {
		obs.recordCause(err)
		return classifyMarketTransferErr(ctx, err)
	}
	if n < pkg.Size {
		obs.recordCause(fmt.Errorf("pkg_short_read got=%d want=%d", n, pkg.Size))
		return marketInterrupted
	}
	if n != pkg.Size {
		obs.recordCause(fmt.Errorf("pkg_oversize got=%d want=%d", n, pkg.Size))
		return marketChanged
	}

	obs.setPhase("installing")
	obs.update(func(p *marketProgress) {
		p.DownloadedBytes = pkg.Size
	})
	if q.Install {
		if rb == nil {
			return errors.New("插件宿主尚未就绪")
		}
		item, err := rb.RPKGInstall(ctx, tmp, n, pubKey, q.Repo, pkg.ID)
		if err != nil {
			obs.recordCause(err)
			return err
		}
		writeJSON(w, http.StatusOK, item)
		return nil
	}
	rep, err := rpkg.Inspect(ctx, tmp, n, pubKey)
	if err != nil {
		obs.recordCause(err)
		return err
	}
	writeJSON(w, http.StatusOK, rep)
	return nil
}
