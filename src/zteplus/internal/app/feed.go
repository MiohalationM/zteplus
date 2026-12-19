package app

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"zteplus/internal/config"
	"zteplus/internal/core"
	"zteplus/internal/dnsguard"
	"zteplus/internal/model"
	"zteplus/internal/server"
	"zteplus/internal/util"
)

const (
	feedLimit                = 2 << 20
	emptyProvider            = "proxies: []\n"
	maxConcurrentAdDownloads = 3
)

type feed struct {
	// Writers hold App.feedMu and statusMu for status and schedule changes.
	// Readers can fetch the last committed status during a slow download.
	statusMu     sync.RWMutex
	status       server.FeedStatus
	failureStage string
	url          string
	next         time.Time
	pending      *snapshot
	expires      time.Time
}

type snapshot struct {
	Normalized  bool   `json:",omitempty"`
	SortedRev   bool   `json:",omitempty"`
	File        string `json:",omitempty"`
	Bytes       int64  `json:",omitempty"`
	Packed      []byte `json:",omitempty"`
	URL         string
	Text        string
	Status      server.FeedStatus
	rules       *dnsguard.Import
	runtimeFile string
	replaced    bool
}

func (a *App) feedPath(kind string) string {
	return filepath.Join(filepath.Dir(a.store.Path()), kind+"-feed.json")
}

func (a *App) sourceFeed(i int) *feed {
	if i == 0 {
		return &a.feeds[0]
	}
	return &a.extraFeeds[i-1]
}

func (a *App) feedByKind(kind string) *feed {
	if i := slices.Index(server.AdKinds, kind); i > 0 {
		return &a.extraAds[i-1]
	} else if i == 0 {
		return &a.feeds[1]
	}
	if i := core.SourceIndex(kind); i >= 0 {
		return a.sourceFeed(i)
	}
	return nil
}

func (a *App) checkCount(kind string, count int) error {
	if kind == "fallback" && count > 1 {
		return errors.New("应急备用节点请只导入一个节点")
	}
	for i, src := range core.Sources {
		if src.Kind != kind && !a.sourceFeed(i).status.Disabled {
			count += a.sourceFeed(i).status.Count
		}
	}
	if count > 512 {
		return errors.New("所有来源合计最多 512 个节点，请先精简订阅")
	}
	return nil
}

var feedKinds = func() []string {
	out := make([]string, 0, len(core.Sources)+len(server.AdKinds))
	for _, src := range core.Sources {
		out = append(out, src.Kind)
	}
	out = append(out, server.AdKinds...)
	return out
}()

// Only a usable, dated snapshot can defer the first refresh. Legacy URL-only
// settings and timestamps ahead of the router clock must be retried on boot.
func (s *snapshot) nextRefresh(now time.Time) time.Time {
	if s.URL == "" || (s.Text == "" && !adSnapshotHasPayload(*s)) || s.Status.Count < 1 || s.Status.Error != "" || s.Status.Hours < 1 || s.Status.Hours > 168 {
		return time.Time{}
	}
	updated, err := time.Parse(time.RFC3339, s.Status.Updated)
	if err != nil || updated.After(now) {
		return time.Time{}
	}
	return updated.Add(time.Duration(s.Status.Hours) * time.Hour)
}

func (a *App) restoreFeeds(cfg config.Config) {
	total := 0
	a.restoreAds()
	for _, kind := range feedKinds {
		if core.SourceIndex(kind) < 0 {
			continue
		}
		f := a.feedByKind(kind)
		var saved snapshot
		data, err := os.ReadFile(a.feedPath(kind))
		if errors.Is(err, os.ErrNotExist) {
			if kind == "proxy" && cfg.Core.SubscriptionURL != "" {
				saved.URL = cfg.Core.SubscriptionURL
				saved.Status.Hours = cfg.Core.SubscriptionIntervalHours
				if saved.Status.Hours < 1 {
					saved.Status.Hours = 12
				}
			}
		} else if err != nil || json.Unmarshal(data, &saved) != nil || len(saved.Text) > feedLimit {
			saved = snapshot{}
			saved.Status.Error = "无法读取已保存的订阅，请重新导入"
		}
		next := saved.nextRefresh(time.Now())
		if i := core.SourceIndex(kind); i >= 0 && cfg.Core.Driver == "meow-rs" {
			rulesDir := filepath.Join(cfg.RuntimeDir, "rules")
			_ = os.MkdirAll(rulesDir, 0o755)
			if cfg.Proxy.Mode == model.ModeBypass {
				// While Proxy is OFF, keep persisted metadata (Quota/Updated/Count)
				// intact without scheduling immediate retries or raising stale core errors.
				next = time.Time{}
				if strings.Contains(saved.Status.Error, "请先启动核心") {
					saved.Status.Error = ""
				}
				if !saved.Status.Disabled && (saved.Status.Count < 0 || saved.Status.Count > 512-total || (kind == "fallback" && saved.Status.Count > 1)) {
					saved.Status.Error = "已保存的节点超过数量限制，请重新导入"
					saved.Text = ""
				}
				providerText := saved.Text
				if saved.Status.Disabled || providerText == "" {
					providerText = emptyProvider
				}
				if err := util.AtomicWriteFile(filepath.Join(rulesDir, core.Sources[i].File), []byte(providerText), 0600); err != nil {
					saved.Status.Error = "无法恢复节点文件"
					saved.Status.Count = 0
				}
			} else {
				if saved.Status.Disabled {
					next = time.Time{}
				} else if saved.Status.Count < 0 || saved.Status.Count > 512-total || (kind == "fallback" && saved.Status.Count > 1) {
					saved.Status.Error = "已保存的节点超过数量限制，请重新导入"
					saved.Text = ""
				}
				if saved.Status.Disabled {
					saved.Text = emptyProvider
				} else if saved.Text == "" {
					saved.Text = emptyProvider
					saved.Status.Count = 0
					saved.Status.Updated = ""
				}
				if err := util.AtomicWriteFile(filepath.Join(rulesDir, core.Sources[i].File), []byte(saved.Text), 0600); err != nil {
					saved.Status.Error = "无法恢复节点文件"
					saved.Status.Count = 0
				}
			}
			if !saved.Status.Disabled {
				total += saved.Status.Count
			}
		}
		f.statusMu.Lock()
		f.url, f.status, f.next = saved.URL, saved.Status, next
		f.failureStage = ""
		if saved.Status.Error != "" {
			f.next = time.Time{}
			f.failureStage = "restore"
		}
		f.statusMu.Unlock()
	}
}

// feedReservedPrefixes are the non-routable / reserved blocks a feed or update
// URL must never resolve into.  They are parsed once at package init so a dial
// never re-parses a dozen strings.
var feedReservedPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("2001::/32"),
	netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("2002::/16"),
}

// feedGlobalUnicastPrefix bounds IPv6 to the global unicast range.
var feedGlobalUnicastPrefix = netip.MustParsePrefix("2000::/3")

func publicFeedIP(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.Zone() != "" {
		return false
	}
	for _, block := range feedReservedPrefixes {
		if block.Contains(ip) {
			return false
		}
	}
	return ip.Is4() || feedGlobalUnicastPrefix.Contains(ip)
}

// Dial only the checked address. TLS still verifies the original DNS name.
func dialFeed(ctx context.Context, network, addr string) (net.Conn, error) {
	return dialFeedWithLookup(ctx, network, addr, net.DefaultResolver.LookupNetIP)
}

func dialFeedWithLookup(ctx context.Context, network, addr string, lookup func(context.Context, string, string) ([]netip.Addr, error)) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	ips, err := lookup(ctx, "ip", host)
	if err != nil {
		return nil, err
	}
	d := net.Dialer{Timeout: 5 * time.Second}
	var publicCount int
	var lastErr error
	for _, ip := range ips {
		if !publicFeedIP(ip) {
			continue
		}
		publicCount++
		conn, err := d.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
		if err == nil {
			return conn, nil
		}
		lastErr = err
	}
	if publicCount == 0 {
		return nil, feedPolicyError{"拒绝访问内网、回环或保留地址"}
	}
	if lastErr != nil {
		return nil, lastErr
	}
	return nil, errors.New("订阅地址不可达")
}

// Accept only numeric quota data. Provider-specific header text can contain
// private account details and must never be echoed to the dashboard.
func feedQuota(header string) *server.FeedQuota {
	var upload, download uint64
	var q server.FeedQuota
	for item := range strings.SplitSeq(header, ";") {
		key, value, ok := strings.Cut(item, "=")
		if !ok {
			continue
		}
		n, err := strconv.ParseUint(strings.TrimSpace(value), 10, 53)
		if err != nil {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(key)) {
		case "upload":
			upload = n
		case "download":
			download = n
		case "total":
			q.Total = n
		case "expire":
			if n <= 253402300799 {
				q.Expires = int64(n)
			}
		}
	}
	q.Used = upload + download
	if q == (server.FeedQuota{}) {
		return nil
	}
	return &q
}

const maxFeedRedirects = 3

// errFeedPolicy marks SSRF/URL/redirect policy rejections so local proxy
// fallback never retries a blocked target.
var errFeedPolicy = errors.New("feed policy rejected")

type feedPolicyError struct{ msg string }

func (e feedPolicyError) Error() string { return e.msg }
func (e feedPolicyError) Unwrap() error { return errFeedPolicy }

func validFeedURL(raw string) bool {
	u, err := url.Parse(raw)
	return err == nil && len(raw) <= 4096 && u.Scheme == "https" && u.Hostname() != "" && u.User == nil && u.Fragment == "" && (u.Port() == "" || u.Port() == "443")
}

func isNumericOrHexLabel(label string) bool {
	if label == "" {
		return false
	}
	if strings.HasPrefix(label, "0x") && len(label) > 2 {
		for _, c := range label[2:] {
			if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
				return false
			}
		}
		return true
	}
	for _, c := range label {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

func isLocalFeedHost(host string) bool {
	h := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if h == "" {
		return true
	}
	return h == "localhost" || strings.HasSuffix(h, ".localhost") ||
		h == "local" || strings.HasSuffix(h, ".local") ||
		h == "lan" || strings.HasSuffix(h, ".lan") ||
		h == "localdomain" || strings.HasSuffix(h, ".localdomain") ||
		h == "home.arpa" || strings.HasSuffix(h, ".home.arpa") ||
		h == "internal" || strings.HasSuffix(h, ".internal")
}

// validatePublicFeedURL enforces the SSRF boundary for public HTTPS downloads:
// HTTPS on port 443, no userinfo/fragment, no local/internal hostnames, no
// single-label names, no non-canonical numeric/hex IP literals, and no
// private/loopback/link-local/reserved IP literals.
func validatePublicFeedURL(raw string) error {
	if !validFeedURL(raw) {
		return feedPolicyError{"请输入公网 HTTPS 订阅直链（443 端口）"}
	}
	u, err := url.Parse(raw)
	if err != nil {
		return feedPolicyError{"订阅地址格式错误"}
	}
	host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	if isLocalFeedHost(host) {
		return feedPolicyError{"拒绝访问内网、回环或保留地址"}
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		if !publicFeedIP(ip) {
			return feedPolicyError{"拒绝访问内网、回环或保留地址"}
		}
		return nil
	}
	if !strings.Contains(host, ".") {
		return feedPolicyError{"拒绝访问内网、回环或保留地址"}
	}
	last := host[strings.LastIndexByte(host, '.')+1:]
	if isNumericOrHexLabel(last) {
		return feedPolicyError{"拒绝访问内网、回环或保留地址"}
	}
	return nil
}

// validateProxyFallbackURL enforces the SSRF security invariant before sending
// any initial URL or redirect target through the local proxy:
//  1. Must pass strict public HTTPS:443 URL validation (rejecting non-HTTPS,
//     non-443 ports, local hostnames, single-label hosts, non-canonical numeric
//     IP literals, and private/loopback/link-local/reserved IP literals).
//  2. For domain names, query local DNS (2s timeout): if ANY resolved A/AAAA is
//     not a publicFeedIP, refuse proxy fallback immediately. Because meow-rs
//     routes privateCIDRs DIRECT, refusing any domain resolving to non-public
//     IPs prevents LAN/loopback SSRF and mixed-record rebinding while still
//     allowing overseas domains whose DNS is poisoned to bogus public IPs or
//     dropped by the ISP/GFW.
func validateProxyFallbackURL(ctx context.Context, raw string, urlValidator func(string) error, lookup func(context.Context, string, string) ([]netip.Addr, error)) error {
	if urlValidator == nil {
		urlValidator = validatePublicFeedURL
	}
	if err := urlValidator(raw); err != nil {
		if errors.Is(err, errFeedPolicy) {
			return err
		}
		return feedPolicyError{err.Error()}
	}
	u, err := url.Parse(raw)
	if err != nil {
		return feedPolicyError{"订阅地址格式错误"}
	}
	host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	if _, err := netip.ParseAddr(host); err == nil {
		return nil
	}
	if lookup == nil {
		lookup = net.DefaultResolver.LookupNetIP
	}
	lctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	ips, err := lookup(lctx, "ip", host)
	cancel()
	if err == nil {
		for _, ip := range ips {
			if !publicFeedIP(ip) {
				return feedPolicyError{"拒绝访问内网、回环或保留地址"}
			}
		}
	}
	return nil
}

func feedCheckRedirect(validate func(context.Context, string) error) func(req *http.Request, via []*http.Request) error {
	return func(req *http.Request, via []*http.Request) error {
		if len(via) > maxFeedRedirects {
			return feedPolicyError{"订阅重定向次数过多"}
		}
		if err := validate(req.Context(), req.URL.String()); err != nil {
			if errors.Is(err, errFeedPolicy) {
				return err
			}
			return feedPolicyError{err.Error()}
		}
		for _, prev := range via {
			if !strings.EqualFold(req.URL.Host, prev.URL.Host) {
				req.Header.Del("Authorization")
				req.Header.Del("Cookie")
				break
			}
		}
		return nil
	}
}

// localProxyURL returns the local HTTP proxy URL of the active proxy core only
// when mode != bypass, the core is alive, and PROXY is selected on a real
// outbound node (never empty, DIRECT, or REJECT).
// On BE5100, meow-rs with allow-lan=true and bind-address=192.168.5.1 listens
// on BindAddress:MixedPort instead of 127.0.0.1:MixedPort, so probe loopback
// first (instant ECONNREFUSED if unbound) and fall back to BindAddress.
func (a *App) localProxyURL(ctx context.Context) string {
	if a == nil || a.store == nil || a.drv == nil {
		return ""
	}
	return localProxyURLFrom(ctx, a.store.Get(), a.drv.Alive(), a.drv.Selector)
}

func localProxyURLFrom(ctx context.Context, cfg config.Config, alive bool, selector func(context.Context) (core.Selector, error)) string {
	if cfg.Proxy.Mode == model.ModeBypass || !alive || selector == nil {
		return ""
	}
	port := cfg.Proxy.MixedPort
	if port <= 0 || port > 65535 {
		return ""
	}
	selCtx, cancel := context.WithTimeout(ctx, 800*time.Millisecond)
	sel, err := selector(selCtx)
	cancel()
	if err != nil {
		return ""
	}
	now := strings.TrimSpace(sel.Now)
	if now == "" || strings.EqualFold(now, "DIRECT") || strings.EqualFold(now, "REJECT") {
		return ""
	}
	return resolveLocalMixedProxy(cfg)
}

func resolveLocalMixedProxy(cfg config.Config) string {
	port := strconv.Itoa(cfg.Proxy.MixedPort)
	candidates := []string{"127.0.0.1"}
	if cfg.Proxy.AllowLAN {
		if h := strings.TrimSpace(cfg.Proxy.BindAddress); h != "" && h != "*" && h != "0.0.0.0" && h != "127.0.0.1" {
			if ip, err := netip.ParseAddr(h); err == nil && (ip.IsPrivate() || ip.IsLoopback()) {
				candidates = append(candidates, h)
			}
		}
	}
	for _, h := range candidates {
		addr := net.JoinHostPort(h, port)
		if c, err := net.DialTimeout("tcp", addr, 150*time.Millisecond); err == nil {
			_ = c.Close()
			return "http://" + addr
		}
	}
	return "http://" + net.JoinHostPort(candidates[0], port)
}

func loadFeedTLSConfig(caPath string) (*tls.Config, error) {
	if caPath == "" {
		return nil, nil
	}
	pool, err := util.LoadCertPool(caPath)
	if err == nil {
		return &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}, nil
	}
	if errors.Is(err, util.ErrInvalidPEMBundle) {
		// The bundle exists but is unusable: refuse rather than silently
		// downgrading to the system pool, which BE5100 does not have.
		return nil, errors.New("订阅证书库无效")
	}
	return nil, nil
}

type feedTransportOpts struct {
	caPath        string
	directDial    func(ctx context.Context, network, addr string) (net.Conn, error)
	lookupIP      func(ctx context.Context, network, host string) ([]netip.Addr, error)
	validateURL   func(string) error
	proxyURL      func(context.Context) string
	directTLS     *tls.Config
	proxyTLS      *tls.Config
	directTimeout time.Duration
	proxyTimeout  time.Duration
}

var errFeedTooLarge = errors.New("订阅超过大小限制")

// limitedFeedReader bounds streaming feed reads to limit bytes while recording
// transport read errors separately from parser errors.
type limitedFeedReader struct {
	r        io.Reader
	limit    int64
	read     int64
	exceeded bool
	readErr  error
}

func (l *limitedFeedReader) Read(p []byte) (int, error) {
	if l.exceeded {
		return 0, errFeedTooLarge
	}
	remain := l.limit + 1 - l.read
	if int64(len(p)) > remain {
		p = p[:remain]
	}
	n, err := l.r.Read(p)
	l.read += int64(n)
	if l.read > l.limit {
		l.exceeded = true
		return 0, errFeedTooLarge
	}
	if err != nil && !errors.Is(err, io.EOF) {
		l.readErr = err
	}
	return n, err
}

// fetchFeedWithOpts executes an SSRF-guarded HTTPS GET (with optional local
// proxy fallback) and passes the open response directly to consume so callers
// can stream large adblock bodies without buffering the full payload in RAM.
// Deliberately never sets Accept-Encoding so Go's http.Transport enables HTTP
// gzip transfer compression transparently over WAN.
func fetchFeedWithOpts(
	ctx context.Context,
	raw string,
	opts feedTransportOpts,
	consume func(resp *http.Response) (retryable bool, err error),
) error {
	validateURL := opts.validateURL
	if validateURL == nil {
		validateURL = validatePublicFeedURL
	}
	if err := validateURL(raw); err != nil {
		return err
	}
	tlsCfg := opts.directTLS
	if tlsCfg == nil {
		var err error
		tlsCfg, err = loadFeedTLSConfig(opts.caPath)
		if err != nil {
			return err
		}
	}
	dial := opts.directDial
	if dial == nil {
		dial = dialFeed
	}
	directTimeout := opts.directTimeout
	if directTimeout <= 0 {
		directTimeout = 18 * time.Second
	}
	proxyTimeout := opts.proxyTimeout
	if proxyTimeout <= 0 {
		proxyTimeout = 18 * time.Second
	}

	doAttempt := func(client *http.Client) (bool, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, raw, nil)
		if err != nil {
			return false, errors.New("订阅地址格式错误")
		}
		req.Header.Set("User-Agent", "Clash.Meta/zteplus")
		resp, err := client.Do(req)
		if err != nil {
			var policyErr feedPolicyError
			if errors.As(err, &policyErr) {
				return false, policyErr
			}
			if errors.Is(err, errFeedPolicy) {
				return false, err
			}
			return ctx.Err() == nil, errors.New("下载失败，请检查路由器联网、DNS、时间及 HTTPS 证书，或导入本地文件")
		}
		defer resp.Body.Close()
		retryable, err := consume(resp)
		if err != nil {
			return retryable && ctx.Err() == nil, err
		}
		return false, nil
	}

	directTr := &http.Transport{
		DialContext:           dial,
		DisableKeepAlives:     true,
		TLSClientConfig:       tlsCfg,
		TLSHandshakeTimeout:   8 * time.Second,
		ResponseHeaderTimeout: 12 * time.Second,
	}
	defer directTr.CloseIdleConnections()
	directClient := &http.Client{
		Transport: directTr,
		Timeout:   directTimeout,
		CheckRedirect: feedCheckRedirect(func(_ context.Context, next string) error {
			return validateURL(next)
		}),
	}
	retryable, err := doAttempt(directClient)
	if err == nil || !retryable || opts.proxyURL == nil {
		return err
	}

	puStr := opts.proxyURL(ctx)
	if puStr == "" {
		return err
	}
	pu, perr := url.Parse(puStr)
	if perr != nil || pu.Scheme != "http" || pu.Host == "" {
		return err
	}
	if verr := validateProxyFallbackURL(ctx, raw, validateURL, opts.lookupIP); verr != nil {
		return verr
	}
	proxyTLS := opts.proxyTLS
	if proxyTLS == nil {
		proxyTLS = tlsCfg
	}
	proxyTr := &http.Transport{
		Proxy:                 http.ProxyURL(pu),
		DialContext:           (&net.Dialer{Timeout: 5 * time.Second}).DialContext,
		DisableKeepAlives:     true,
		TLSClientConfig:       proxyTLS,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 15 * time.Second,
	}
	defer proxyTr.CloseIdleConnections()
	proxyClient := &http.Client{
		Transport: proxyTr,
		Timeout:   proxyTimeout,
		CheckRedirect: feedCheckRedirect(func(rctx context.Context, next string) error {
			return validateProxyFallbackURL(rctx, next, validateURL, opts.lookupIP)
		}),
	}
	_, perr2 := doAttempt(proxyClient)
	return perr2
}

func downloadFeedWithOpts(ctx context.Context, raw string, limit int64, status *server.FeedStatus, opts feedTransportOpts) (string, error) {
	var text string
	err := fetchFeedWithOpts(ctx, raw, opts, func(resp *http.Response) (bool, error) {
		body, retryable, err := readFeedDetailed(resp, limit)
		if err != nil {
			return retryable, err
		}
		text = body
		status.Quota = feedQuota(resp.Header.Get("Subscription-Userinfo"))
		return false, nil
	})
	if err != nil {
		return "", err
	}
	return text, nil
}

func (a *App) fetchFeedWithTimeout(
	ctx context.Context,
	raw string,
	timeout time.Duration,
	consume func(resp *http.Response) (retryable bool, err error),
) error {
	if timeout <= 0 {
		timeout = 18 * time.Second
	}
	if a.opts.UpdateHTTPClient != nil {
		if err := a.validateRemoteURL(raw); err != nil {
			return err
		}
		cp := *a.opts.UpdateHTTPClient
		cp.CheckRedirect = feedCheckRedirect(func(_ context.Context, next string) error {
			return a.validateRemoteURL(next)
		})
		if cp.Timeout == 0 {
			cp.Timeout = timeout
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, raw, nil)
		if err != nil {
			return errors.New("订阅地址格式错误")
		}
		req.Header.Set("User-Agent", "Clash.Meta/zteplus")
		resp, err := cp.Do(req)
		if err != nil {
			var policyErr feedPolicyError
			if errors.As(err, &policyErr) {
				return policyErr
			}
			if errors.Is(err, errFeedPolicy) {
				return err
			}
			return errors.New("下载失败，请检查路由器联网、DNS、时间及 HTTPS 证书，或导入本地文件")
		}
		defer resp.Body.Close()
		_, err = consume(resp)
		return err
	}
	return fetchFeedWithOpts(ctx, raw, feedTransportOpts{
		caPath:        filepath.Join(filepath.Dir(a.store.Path()), "ca-certificates.crt"),
		proxyURL:      a.localProxyURL,
		directTimeout: timeout,
		proxyTimeout:  timeout,
	}, consume)
}

func (a *App) downloadFeed(ctx context.Context, raw string, limit int64, status *server.FeedStatus) (string, error) {
	return a.downloadFeedWithTimeout(ctx, raw, limit, 18*time.Second, status)
}

func (a *App) downloadFeedWithTimeout(ctx context.Context, raw string, limit int64, timeout time.Duration, status *server.FeedStatus) (string, error) {
	var text string
	err := a.fetchFeedWithTimeout(ctx, raw, timeout, func(resp *http.Response) (bool, error) {
		body, retryable, err := readFeedDetailed(resp, limit)
		if err != nil {
			return retryable, err
		}
		text = body
		status.Quota = feedQuota(resp.Header.Get("Subscription-Userinfo"))
		return false, nil
	})
	if err != nil {
		return "", err
	}
	return text, nil
}

// downloadAdImportWithTimeout streams an adblock filter HTTP response straight
// into dnsguard.ParseImportReader with zero full-body ReadAll or string copy.
func (a *App) downloadAdImportWithTimeout(ctx context.Context, raw string, limit int64, timeout time.Duration, status *server.FeedStatus) (*dnsguard.Import, error) {
	var rules *dnsguard.Import
	var parseFailed bool
	err := a.fetchFeedWithTimeout(ctx, raw, timeout, func(resp *http.Response) (bool, error) {
		parseFailed = false
		rules = nil
		if resp.StatusCode != http.StatusOK {
			return false, fmt.Errorf("订阅返回 HTTP %d，请使用直链", resp.StatusCode)
		}
		lr := &limitedFeedReader{r: io.LimitReader(resp.Body, limit+1), limit: limit}
		imp, parseErr := dnsguard.ParseImportReaderLimit(lr, a.adblockMaxRules())
		if lr.exceeded || errors.Is(parseErr, errFeedTooLarge) {
			return false, errFeedTooLarge
		}
		if lr.readErr != nil {
			return true, errors.New("订阅下载中断")
		}
		if parseErr != nil {
			parseFailed = true
			return false, parseErr
		}
		rules = imp
		status.Quota = feedQuota(resp.Header.Get("Subscription-Userinfo"))
		return false, nil
	})
	if err != nil {
		if !parseFailed {
			return nil, downloadError{err}
		}
		return nil, err
	}
	return rules, nil
}

func download(ctx context.Context, raw, caPath string, limit int64, status *server.FeedStatus) (string, error) {
	return downloadFeedWithOpts(ctx, raw, limit, status, feedTransportOpts{caPath: caPath})
}

func readFeed(resp *http.Response, limit int64) (string, error) {
	text, _, err := readFeedDetailed(resp, limit)
	return text, err
}

func readFeedDetailed(resp *http.Response, limit int64) (string, bool, error) {
	if resp.StatusCode != http.StatusOK {
		return "", false, fmt.Errorf("订阅返回 HTTP %d，请使用直链", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return "", true, errors.New("订阅下载中断")
	}
	if int64(len(data)) > limit {
		return "", false, errors.New("订阅超过大小限制")
	}
	return string(data), false, nil
}

// Mark download failures without exposing URLs or transport errors in diagnostics.
type downloadError struct{ error }

func (e downloadError) Unwrap() error { return e.error }

func (a *App) prepareFeed(ctx context.Context, kind string, req server.FeedRequest) (*snapshot, error) {
	cfg := a.store.Get()
	isAd := slices.Index(server.AdKinds, kind) >= 0
	limit := int64(feedLimit)
	timeout := 18 * time.Second
	if isAd {
		limit = adFeedLimit
		timeout = adDownloadTimeout
	} else if n := cfg.Core.SubscriptionMaxBytes; core.SourceIndex(kind) >= 0 && n > 0 && n < limit {
		limit = n
	}
	candidate := &snapshot{URL: strings.TrimSpace(req.URL), Text: req.Text}
	if isAd && candidate.URL != "" {
		hours := req.Hours
		if hours == 0 {
			hours = cfg.Adblock.EffectiveRefreshHours()
		}
		if req.Text != "" || hours < 1 || hours > 168 {
			return nil, errors.New("更新间隔为 1 至 168 小时")
		}
		candidate.Status.Hours = hours
		rules, err := a.downloadAdImportWithTimeout(ctx, candidate.URL, limit, timeout, &candidate.Status)
		if err != nil {
			return nil, err
		}
		candidate.Status.Preset = server.AdPresetID(candidate.URL)
		candidate.Status.Online = true
		candidate.rules = rules
		candidate.Status.Count = rules.BlockLen()
		candidate.Status.Exceptions = rules.AllowLen()
		candidate.Status.Skipped = rules.Skipped
		if candidate.Status.Count == 0 {
			return nil, fmt.Errorf("没有可用的拦截域名，已跳过 %d 条规则", rules.Skipped)
		}
		return candidate, nil
	}
	if candidate.URL != "" {
		hours := req.Hours
		if req.Text != "" || hours < 1 || hours > 168 {
			return nil, errors.New("更新间隔为 1 至 168 小时")
		}
		candidate.Status.Hours = hours
		text, err := a.downloadFeedWithTimeout(ctx, candidate.URL, limit, timeout, &candidate.Status)
		if err != nil {
			return nil, downloadError{err}
		}
		candidate.Text = text
	}
	if int64(len(candidate.Text)) > limit || !utf8.ValidString(candidate.Text) || strings.TrimSpace(candidate.Text) == "" {
		if isAd {
			return nil, errors.New("请导入 8 MiB 以内的 UTF-8 文本")
		}
		return nil, errors.New("请导入 2 MiB 以内的 UTF-8 文本")
	}
	if core.SourceIndex(kind) >= 0 {
		if cfg.Core.Driver != "meow-rs" {
			return nil, errors.New("节点导入需要 meow-rs")
		}
		if free, err := util.FreeSpace(cfg.RuntimeDir); err != nil || free < int64(len(candidate.Text))+4<<20 {
			return nil, errors.New("运行目录空间不足，请稍后重试")
		}
		a.modeMu.Lock()
		defer a.modeMu.Unlock()
		// CheckProvider invokes meow-rs -t as a standalone CLI command, so we can
		// validate real node counts & Clash YAML even while Proxy is OFF (ModeBypass).
		if !a.drv.Alive() {
			if _, statErr := os.Stat(a.drv.BinaryPath()); statErr != nil && cfg.Core.XZPath != "" {
				if prepErr := a.drv.Prepare(ctx); prepErr != nil && !errors.Is(prepErr, os.ErrNotExist) {
					return nil, errors.New("核心程序准备失败，无法验证节点")
				}
			}
		}
		n, err := a.drv.CheckProvider(ctx, []byte(candidate.Text))
		if err != nil {
			return nil, err
		}
		if err := a.checkCount(kind, n); err != nil {
			return nil, err
		}
		candidate.Status.Count = n
	} else {
		candidate.Status.Preset = server.AdPresetID(candidate.URL)
		candidate.Status.Online = candidate.URL != ""
		rules, err := dnsguard.ParseImportReaderLimit(strings.NewReader(candidate.Text), a.adblockMaxRules())
		if err != nil {
			return nil, err
		}
		// Release raw download/upload text immediately to keep heap peak low.
		candidate.Text = ""
		candidate.rules = rules
		candidate.Status.Count = rules.BlockLen()
		candidate.Status.Exceptions = rules.AllowLen()
		candidate.Status.Skipped = rules.Skipped
		if candidate.Status.Count == 0 {
			return nil, fmt.Errorf("没有可用的拦截域名，已跳过 %d 条规则", rules.Skipped)
		}
	}
	return candidate, nil
}

func (a *App) publishFeed(ctx context.Context, kind string, f *feed, candidate *snapshot, save bool) error {
	if i := slices.Index(server.AdKinds, kind); i >= 0 {
		return a.commitAd(i, candidate, save, false)
	}
	candidate.Status.Preview = ""
	if !candidate.Status.Disabled && candidate.Status.Count > 0 {
		candidate.Status.Updated = time.Now().UTC().Format(time.RFC3339)
	}
	var data []byte
	if save {
		var err error
		saved := *candidate
		if saved.URL != "" {
			// Only local imports need a durable payload. Fetch remote providers at boot.
			saved.Text = ""
		}
		data, err = json.Marshal(saved)
		if err != nil {
			return err
		}
		free, err := util.FreeSpace(filepath.Dir(a.store.Path()))
		if err != nil || free-int64(len(data)) < max(5<<20, a.store.Get().Plugins.FlashFloorBytes+65536) {
			return errors.New("可用空间不足，需保留闪存安全余量")
		}
	}
	persist := func() error {
		if save {
			return util.AtomicWriteFile(a.feedPath(kind), data, 0600)
		}
		return nil
	}
	if i := core.SourceIndex(kind); i >= 0 {
		count, previousCount := candidate.Status.Count, f.status.Count
		if candidate.Status.Disabled {
			count = 0
		}
		if f.status.Disabled {
			previousCount = 0
		}
		if err := a.checkCount(kind, count); err != nil {
			return err
		}
		src := core.Sources[i]
		a.modeMu.Lock()
		defer a.modeMu.Unlock()
		cfg := a.store.Get()
		if cfg.Core.Driver != "meow-rs" || a.sup.SafeMode() {
			return errors.New("当前核心状态无法更新节点")
		}
		if candidate.replaced {
			for _, dev := range cfg.Devices {
				if strings.HasPrefix(dev.Route, src.Prefix) {
					return errors.New("请先解除设备绑定的固定节点")
				}
			}
			for _, chain := range cfg.Proxy.Chains {
				for _, node := range []string{chain.Front, chain.Exit, chain.Backup} {
					if strings.HasPrefix(node, src.Prefix) {
						return errors.New("请先解除代理链对该来源的绑定，再替换或移除")
					}
				}
			}
		}
		rulesDir := filepath.Join(cfg.RuntimeDir, "rules")
		providerPath := filepath.Join(rulesDir, src.File)
		alive := a.drv.Alive()
		if !alive {
			if err := os.MkdirAll(rulesDir, 0o755); err != nil {
				return errors.New("无法准备节点目录")
			}
		}
		previous, err := os.ReadFile(providerPath)
		if err != nil {
			if !alive && errors.Is(err, os.ErrNotExist) {
				previous = []byte(emptyProvider)
			} else {
				return errors.New("缺少节点文件，请重新启动服务")
			}
		}
		var selected string
		if alive {
			s, err := a.drv.Selector(ctx)
			if err != nil {
				return errors.New("无法读取 PROXY 节点组")
			}
			selected = s.Now
		}
		text := candidate.Text
		if text == "" || candidate.Status.Disabled {
			text = emptyProvider
		}
		wasCustom := a.customRules(cfg)
		auto := cfg.Proxy.Automatic && dailyEnabled(cfg) && !wasCustom
		want := selected
		if auto && (selected == "DIRECT" || subscriptionNotice(selected)) {
			want = "REJECT"
		}
		if alive {
			err = a.drv.ReloadProvider(ctx, src, []byte(text), count, want)
		} else {
			err = util.AtomicWriteFile(providerPath, []byte(text), 0600)
		}
		// A removed subscription must not silently reactivate a previous
		// selection when another provider reuses the same node name.
		index, _ := core.SplitNode(cfg.Proxy.Selected)
		clear := save && !candidate.Status.Disabled && count == 0 && index == i && cfg.Proxy.Selected != "" && !strings.HasPrefix(cfg.Proxy.Selected, "ZTEPLUS-") && cfg.Proxy.Selected != "DIRECT" && cfg.Proxy.Selected != "REJECT"
		resetNodes := false
		if candidate.replaced {
			for name := range cfg.Proxy.Policy.Nodes {
				if slot, _ := core.SplitNode(name); slot == i {
					resetNodes = true
					break
				}
			}
		}
		if err == nil && (clear || resetNodes) {
			err = a.store.Update(func(c *config.Config) error {
				if clear {
					c.Proxy.Selected = "REJECT"
				}
				if resetNodes {
					for name := range c.Proxy.Policy.Nodes {
						if slot, _ := core.SplitNode(name); slot == i {
							delete(c.Proxy.Policy.Nodes, name)
						}
					}
				}
				return nil
			})
		}
		if err == nil {
			err = persist()
			if err != nil && (clear || resetNodes) {
				if a.store.Update(func(c *config.Config) error { c.Proxy = cfg.Proxy; return nil }) != nil {
					a.raiseAlert(model.Alert{Code: "outlet_reset", Level: "warn", Message: "请重新选择节点"})
				}
			}
		}
		if err != nil {
			if alive {
				rollback, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				defer cancel()
				if a.drv.ReloadProvider(rollback, src, previous, previousCount, selected) != nil {
					return errors.New("更新失败，回退状态待核对，请检查 PROXY 组")
				}
			} else {
				_ = util.AtomicWriteFile(providerPath, previous, 0600)
			}
			return errors.New("节点更新失败，已恢复原列表")
		}
		a.outlet.invalidate(i)
		if cfg.Proxy.Chains != ([4]config.Chain{}) {
			a.chains.reset()
		}
		if alive {
			if hasDeviceRoutes(cfg) && cfg.Proxy.Mode == model.ModeHybrid {
				defer a.syncDeviceRoutes(ctx, cfg)
			}
			if hasCustomRuleGroups(cfg) && cfg.Proxy.Mode != model.ModeBypass {
				defer a.syncCustomRuleGroups(ctx, cfg)
			}
			if cfg.Proxy.Chains != ([4]config.Chain{}) {
				defer a.refreshRoutes(ctx)
			}
			if auto {
				if s, err := a.drv.Selector(ctx); err == nil && (s.Now == "DIRECT" || s.Now == "REJECT" || subscriptionNotice(s.Now)) {
					a.recoverNode(ctx, s.All)
				}
			} else if selected == "REJECT" && cfg.Proxy.Selected != "REJECT" && !clear {
				// A remote provider can return after startup. Restore only the pinned name.
				if s, err := a.drv.Selector(ctx); err == nil {
					pinned := savedNode(cfg.Proxy.Selected, s.All)
					if slices.Contains(s.All, pinned) && a.drv.Select(ctx, pinned) != nil {
						a.raiseAlert(model.Alert{Code: "node_missing", Level: "warn", Message: "无法恢复固定节点"})
					}
				}
			}
			a.syncProxyServerRulesLocked(ctx, a.store.Get(), wasCustom)
		}
	}
	f.statusMu.Lock()
	f.status, f.url, f.pending = candidate.Status, candidate.URL, nil
	f.status.Error = ""
	f.failureStage = ""
	f.next = time.Now().Add(time.Duration(f.status.Hours) * time.Hour)
	if f.status.Disabled || (core.SourceIndex(kind) >= 0 && a.store.Get().Proxy.Mode == model.ModeBypass) {
		f.next = time.Time{}
	}
	f.statusMu.Unlock()
	return nil
}

// installAdPreset is a first-run shortcut for ctl. Hold the same lock as
// web previews and refreshes from the conflict check through publication.
func (a *App) installAdPreset(ctx context.Context, id string) error {
	req, ok := server.AdPresetRequest(id)
	if !ok {
		return errors.New("未知过滤预设")
	}
	a.feedMu.Lock()
	defer a.feedMu.Unlock()
	f := &a.feeds[1]
	if f.pending != nil && time.Now().Before(f.expires) {
		return errors.New("网页有待应用的过滤预览，请先完成预览或等待过期")
	}
	if f.url == req.URL && f.status.Count > 0 {
		return nil
	}
	if f.url != "" || f.status.Count > 0 || f.status.Error != "" {
		return errors.New("已有过滤来源或读取异常，请在网页核对后更换")
	}
	candidate, err := a.prepareFeed(ctx, "adblock", req)
	if err != nil {
		return err
	}
	return a.publishFeed(ctx, "adblock", f, candidate, true)
}

func (a *App) Feed(ctx context.Context, kind string, req server.FeedRequest) (server.FeedStatus, error) {
	f := a.feedByKind(kind)
	if f == nil {
		return server.FeedStatus{}, errors.New("未知订阅类型")
	}
	if req.Action == "lookup" && kind == "adblock" {
		return a.lookupAd(req.Domain)
	}
	if req.Action == "status" {
		return a.feedStatusView(kind, f), nil
	}
	a.feedMu.Lock()
	defer a.feedMu.Unlock()
	if a.restorePending {
		return server.FeedStatus{}, errors.New("正在恢复配置")
	}
	if time.Now().After(f.expires) {
		f.pending = nil
	}
	var candidate *snapshot
	ad := slices.Index(server.AdKinds, kind)
	if ad >= 0 && a.health.busy() && (req.Action == "preview" || req.Action == "refresh" || req.Action == "refresh_all" || req.Action == "install" || req.Action == "install_batch") {
		return a.feedStatusView(kind, f), errors.New("路由器负载较高，请稍后重试")
	}
	switch req.Action {
	case "undo":
		if ad < 0 || a.ads.Undo == nil {
			return a.feedStatusView(kind, f), errors.New("没有可恢复的版本")
		}
		err := a.commitAd(a.ads.Slot, a.ads.Undo, true, true)
		return a.feedStatusView(kind, f), err
	case "refresh_all":
		if ad < 0 {
			return a.feedStatusView(kind, f), errors.New("仅过滤列表支持全部更新")
		}
		return a.refreshAllAdsLocked(ctx, kind, f)
	case "install_batch":
		if ad < 0 {
			return a.feedStatusView(kind, f), errors.New("仅过滤列表支持批量安装")
		}
		return a.installAdBatchLocked(ctx, kind, f, req.Presets)
	case "install":
		if ad < 0 {
			return a.feedStatusView(kind, f), errors.New("仅过滤列表支持一键安装")
		}
		if req.Text != "" {
			return a.feedStatusView(kind, f), errors.New("一键安装仅支持预设或公网 HTTPS 地址")
		}
		var installReq server.FeedRequest
		defaultHours := a.store.Get().Adblock.EffectiveRefreshHours()
		if p := strings.TrimSpace(req.Preset); p != "" {
			pr, ok := server.AdPresetRequest(p)
			if !ok {
				return a.feedStatusView(kind, f), errors.New("未知过滤预设")
			}
			pr.Hours = defaultHours
			if req.Hours != 0 {
				if req.Hours < 1 || req.Hours > 168 {
					return a.feedStatusView(kind, f), errors.New("更新间隔为 1 至 168 小时")
				}
				pr.Hours = req.Hours
			}
			installReq = pr
		} else {
			u := strings.TrimSpace(req.URL)
			if u == "" {
				return a.feedStatusView(kind, f), errors.New("请提供过滤预设或公网 HTTPS 地址")
			}
			hours := req.Hours
			if hours == 0 {
				hours = defaultHours
			} else if hours < 1 || hours > 168 {
				return a.feedStatusView(kind, f), errors.New("更新间隔为 1 至 168 小时")
			}
			installReq = server.FeedRequest{URL: u, Hours: hours}
		}
		a.clearPendingAdPreviewsLocked()
		a.setAdProgress("正在下载并解析规则…")
		defer a.setAdProgress("")
		c, err := a.prepareFeed(ctx, kind, installReq)
		if err != nil {
			return a.feedStatusView(kind, f), err
		}
		a.setAdProgress("正在合并并写入规则…")
		c.replaced = c.URL == "" || c.URL != f.url
		candidate = c
	case "preview":
		// Keep at most one large pending proxy payload across all slots.
		if core.SourceIndex(kind) >= 0 {
			for i := range core.Sources {
				a.sourceFeed(i).pending = nil
			}
		}
		c, err := a.prepareFeed(ctx, kind, req)
		if err != nil {
			return a.feedStatusView(kind, f), err
		}
		if ad >= 0 {
			a.clearPendingAdPreviewsLocked()
			rules, err := a.mergeAds(ad, c)
			if err != nil {
				return a.feedStatusView(kind, f), err
			}
			c.Status.Added, c.Status.Removed = a.dns.Diff(rules)
			c.Status.Merged = rules.BlockLen()
			if rtDir := a.adRuntimeDir(); rtDir != "" {
				previewPath := filepath.Join(rtDir, "preview.gz")
				size, err := a.stageAdSnapshot(c, previewPath)
				if err != nil {
					return a.feedStatusView(kind, f), err
				}
				c.runtimeFile = previewPath
				c.Bytes = size
				c.Status.Bytes = size
			} else if err := packAdWithLimit(c, a.adblockMaxRules()); err != nil {
				return a.feedStatusView(kind, f), err
			}
		}
		c.Status.Preview, err = util.RandomToken(18)
		if err != nil {
			return a.feedStatusView(kind, f), err
		}
		f.pending, f.expires = c, time.Now().Add(5*time.Minute)
		return c.Status, nil
	case "apply":
		if f.pending == nil || req.Preview == "" || req.Preview != f.pending.Status.Preview {
			return a.feedStatusView(kind, f), errors.New("预览已失效，请重新预览")
		}
		candidate = f.pending
		candidate.replaced = candidate.URL == "" || candidate.URL != f.url
		f.pending = nil
		if ad >= 0 && candidate.runtimeFile != "" {
			defer os.Remove(candidate.runtimeFile)
		}
	case "remove":
		candidate = &snapshot{replaced: true}
	case "enable", "disable":
		if ad >= 0 {
			a.ensureAdLists()
			if f.status.Count == 0 {
				return a.feedStatusView(kind, f), errors.New("请先导入列表")
			}
			saved := a.ads.Lists[ad]
			saved.Status.Disabled = req.Action == "disable"
			candidate = &saved
			break
		}
		if f.url == "" && f.status.Count == 0 {
			return a.feedStatusView(kind, f), errors.New("请先添加节点来源")
		}
		disabled := req.Action == "disable"
		if f.status.Disabled == disabled {
			return a.feedStatusView(kind, f), nil
		}
		candidate = &snapshot{URL: f.url, Status: f.status}
		if f.url == "" {
			// Read local credentials only for this operation, never hold an
			// inactive provider's payload in the resident feed state.
			data, err := os.ReadFile(a.feedPath(kind))
			if err != nil || json.Unmarshal(data, candidate) != nil || candidate.Text == "" || len(candidate.Text) > feedLimit || candidate.URL != "" {
				return a.feedStatusView(kind, f), errors.New("无法恢复本地节点，请重新导入")
			}
		}
		candidate.Status.Disabled = disabled
		candidate.Status.Error = ""
		if !disabled {
			c, err := a.prepareFeed(ctx, kind, server.FeedRequest{URL: candidate.URL, Text: candidate.Text, Hours: candidate.Status.Hours})
			if err != nil {
				return a.feedStatusView(kind, f), err
			}
			candidate = c
		}
	case "settings", "interval":
		if ad >= 0 {
			return a.updateAdblockRefreshLocked(kind, f, req)
		}
		return a.updateProxyFeedSettingsLocked(ctx, kind, f, req)
	case "refresh":
		if f.status.Disabled {
			return a.feedStatusView(kind, f), errors.New("请先启用来源")
		}
		if f.url == "" {
			return a.feedStatusView(kind, f), errors.New("请先设置 HTTPS 订阅")
		}
		return a.refreshFeed(ctx, kind, f)
	default:
		return a.feedStatusView(kind, f), errors.New("未知操作")
	}
	err := a.publishFeed(ctx, kind, f, candidate, true)
	return a.feedStatusView(kind, f), err
}

func (a *App) clearPendingAdPreviewsLocked() {
	for _, key := range server.AdKinds {
		sf := a.feedByKind(key)
		if sf.pending != nil && sf.pending.runtimeFile != "" {
			_ = os.Remove(sf.pending.runtimeFile)
		}
		sf.pending = nil
	}
}

func (a *App) refreshAllAdsLocked(ctx context.Context, kind string, f *feed) (server.FeedStatus, error) {
	defer a.setAdProgress("")
	a.ensureAdLists()
	cfg := a.store.Get()
	refreshHours := cfg.Adblock.EffectiveRefreshHours()
	rtDir := a.adRuntimeDir()

	type refreshTarget struct {
		slot     int
		kind     string
		url      string
		origFile string
		sf       *feed
	}
	var targets []refreshTarget
	for i, k := range server.AdKinds {
		sf := a.feedByKind(k)
		sf.statusMu.RLock()
		u := sf.url
		disabled := sf.status.Disabled
		sf.statusMu.RUnlock()
		if u == "" || disabled {
			continue
		}
		targets = append(targets, refreshTarget{
			slot:     i,
			kind:     k,
			url:      u,
			origFile: a.ads.Lists[i].File,
			sf:       sf,
		})
	}
	if len(targets) == 0 {
		return a.feedStatusView(kind, f), nil
	}

	nowStr := time.Now().UTC().Format(time.RFC3339)
	total := len(targets)
	a.setAdProgress(fmt.Sprintf("正在并发更新规则 (0/%d)…", total))

	var resMu sync.Mutex
	slotErrs := make(map[int]error)
	refreshed := make(map[int]*snapshot, total)
	stagedTmp := make(map[int]string, total)
	defer func() {
		for _, p := range stagedTmp {
			_ = os.Remove(p)
		}
	}()

	sem := make(chan struct{}, maxConcurrentAdDownloads)
	var wg sync.WaitGroup
	var completed atomic.Int32

	for _, tgt := range targets {
		wg.Add(1)
		go func(tgt refreshTarget) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
			case <-ctx.Done():
				resMu.Lock()
				slotErrs[tgt.slot] = fmt.Errorf("%s: %w", tgt.kind, ctx.Err())
				resMu.Unlock()
				return
			}
			defer func() { <-sem }()

			defer func() {
				done := int(completed.Add(1))
				a.setAdProgress(fmt.Sprintf("正在并发更新规则 (%d/%d)…", done, total))
			}()

			stage := "validate"
			cand, err := a.prepareFeed(ctx, tgt.kind, server.FeedRequest{URL: tgt.url, Hours: refreshHours})
			if err != nil {
				if _, ok := err.(downloadError); ok {
					stage = "download"
				}
				tgt.sf.statusMu.Lock()
				tgt.sf.status.Error = err.Error()
				tgt.sf.failureStage = stage
				tgt.sf.next = time.Now().Add(15 * time.Minute)
				tgt.sf.statusMu.Unlock()
				resMu.Lock()
				slotErrs[tgt.slot] = fmt.Errorf("%s: %w", tgt.kind, err)
				resMu.Unlock()
				return
			}
			cand.Status.Preview = ""
			cand.Status.Updated = nowStr
			cand.Status.Online = true
			cand.Status.Hours = refreshHours
			var tmpPath string
			if rtDir != "" {
				tmpPath = filepath.Join(rtDir, fmt.Sprintf(".refresh-all-%d-%d.gz", tgt.slot, time.Now().UnixNano()))
				size, serr := a.stageAdSnapshot(cand, tmpPath)
				if serr != nil {
					_ = os.Remove(tmpPath)
					resMu.Lock()
					slotErrs[tgt.slot] = fmt.Errorf("%s: %w", tgt.kind, serr)
					resMu.Unlock()
					return
				}
				cand.runtimeFile = tmpPath
				cand.Bytes = size
				cand.File = tgt.origFile
			} else if perr := packAdWithLimit(cand, a.adblockMaxRules()); perr != nil {
				resMu.Lock()
				slotErrs[tgt.slot] = fmt.Errorf("%s: %w", tgt.kind, perr)
				resMu.Unlock()
				return
			}
			resMu.Lock()
			if tmpPath != "" {
				stagedTmp[tgt.slot] = tmpPath
			}
			refreshed[tgt.slot] = cand
			resMu.Unlock()
		}(tgt)
	}
	wg.Wait()

	var errs []error
	for _, tgt := range targets {
		if e, ok := slotErrs[tgt.slot]; ok {
			errs = append(errs, e)
		}
	}

	if len(refreshed) > 0 {
		a.setAdProgress("正在去重合并规则…")
		rules, err := a.mergeAdsMulti(refreshed)
		if err != nil {
			errs = append(errs, err)
		} else {
			next := adStore{
				Version: a.ads.Version,
				Lists:   slices.Clone(a.ads.Lists),
				Slot:    a.ads.Slot,
				Undo:    a.ads.Undo,
			}
			changed := make(map[int]bool, len(refreshed))
			for i, cand := range refreshed {
				if tmpPath, ok := stagedTmp[i]; ok && rtDir != "" {
					finalPath := filepath.Join(rtDir, adSlotFileName(i))
					if rerr := os.Rename(tmpPath, finalPath); rerr != nil {
						errs = append(errs, fmt.Errorf("%s: %w", server.AdKinds[i], rerr))
						continue
					}
					delete(stagedTmp, i)
					cand.runtimeFile = finalPath
				}
				next.Lists[i] = *cand
				changed[i] = true
			}
			if len(changed) > 0 {
				a.adsMetaMu.Lock()
				a.ads = next
				a.adsMetaMu.Unlock()
				a.activateAdsSet(rules, changed)
				a.dns.ClearCache()
			}
		}
	}
	return a.feedStatusView(kind, f), errors.Join(errs...)
}

func (a *App) installAdBatchLocked(ctx context.Context, kind string, f *feed, presets []string) (server.FeedStatus, error) {
	if len(presets) == 0 {
		return a.feedStatusView(kind, f), errors.New("请选择至少一个过滤列表")
	}
	defer a.setAdProgress("")
	a.ensureAdLists()
	a.clearPendingAdPreviewsLocked()

	installedURLs := map[string]bool{}
	installedIDs := map[string]bool{}
	var freeSlots []int
	for i := 0; i < server.MaxAdLists; i++ {
		s := a.ads.Lists[i]
		if adSnapshotHasContent(s) {
			if s.URL != "" {
				installedURLs[s.URL] = true
				if pid := server.AdPresetID(s.URL); pid != "" {
					installedIDs[pid] = true
				}
			}
		} else {
			freeSlots = append(freeSlots, i)
		}
	}

	seen := map[string]bool{}
	var toInstall []server.FeedRequest
	defaultHours := a.store.Get().Adblock.EffectiveRefreshHours()
	for _, rawID := range presets {
		id := strings.TrimSpace(rawID)
		if id == "" || seen[id] {
			continue
		}
		pr, ok := server.AdPresetRequest(id)
		if !ok {
			return a.feedStatusView(kind, f), fmt.Errorf("未知过滤预设：%s", id)
		}
		seen[id] = true
		if installedIDs[id] || installedURLs[pr.URL] {
			continue
		}
		pr.Hours = defaultHours
		toInstall = append(toInstall, pr)
	}
	if len(toInstall) == 0 {
		return a.feedStatusView(kind, f), nil
	}
	if len(toInstall) > len(freeSlots) {
		return a.feedStatusView(kind, f), fmt.Errorf("剩余 %d 个空槽位，不足以安装 %d 份列表", len(freeSlots), len(toInstall))
	}

	total := len(toInstall)
	a.setAdProgress(fmt.Sprintf("正在并发下载规则 (0/%d)…", total))

	stageDir := a.adStageDir()
	var resMu sync.Mutex
	staged := make(map[int]*snapshot, total)
	var tempPaths []string
	defer func() {
		for _, p := range tempPaths {
			_ = os.Remove(p)
		}
	}()

	batchCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	sem := make(chan struct{}, maxConcurrentAdDownloads)
	var wg sync.WaitGroup
	var firstErr error
	var completed atomic.Int32

	recordErr := func(err error) {
		resMu.Lock()
		if firstErr == nil {
			firstErr = err
			cancel()
		}
		resMu.Unlock()
	}

	for idx, pr := range toInstall {
		slot := freeSlots[idx]
		slotKind := server.AdKinds[slot]
		wg.Add(1)
		go func(slot int, slotKind string, pr server.FeedRequest) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
			case <-batchCtx.Done():
				return
			}
			defer func() { <-sem }()
			if batchCtx.Err() != nil {
				return
			}

			cand, err := a.prepareFeed(batchCtx, slotKind, pr)
			if err != nil {
				recordErr(err)
				return
			}
			var tmpPath string
			if stageDir != "" {
				tmpPath = filepath.Join(stageDir, fmt.Sprintf(".dl-batch-%d-%d.gz", slot, time.Now().UnixNano()))
				size, serr := a.stageAdSnapshot(cand, tmpPath)
				if serr != nil {
					_ = os.Remove(tmpPath)
					recordErr(serr)
					return
				}
				cand.runtimeFile = tmpPath
				cand.Bytes = size
			} else if perr := packAdWithLimit(cand, a.adblockMaxRules()); perr != nil {
				recordErr(perr)
				return
			}
			resMu.Lock()
			if tmpPath != "" {
				tempPaths = append(tempPaths, tmpPath)
			}
			staged[slot] = cand
			resMu.Unlock()

			done := int(completed.Add(1))
			a.setAdProgress(fmt.Sprintf("正在并发下载规则 (%d/%d)…", done, total))
		}(slot, slotKind, pr)
	}
	wg.Wait()

	if firstErr != nil {
		return a.feedStatusView(kind, f), firstErr
	}
	if err := a.commitAdBatch(staged); err != nil {
		return a.feedStatusView(kind, f), err
	}
	return a.feedStatusView(kind, f), nil
}

func (a *App) feedStatusView(kind string, f *feed) server.FeedStatus {
	f.statusMu.RLock()
	st := f.status
	u := f.url
	next := f.next
	f.statusMu.RUnlock()

	st.URL = u
	cfg := a.store.Get()
	if slices.Index(server.AdKinds, kind) >= 0 {
		st.Online = u != ""
		if st.Online {
			st.Hours = cfg.Adblock.EffectiveRefreshHours()
			if cfg.Adblock.AutoRefreshEnabled() && !st.Disabled && !next.IsZero() {
				st.NextRefresh = next.UTC().Format(time.RFC3339)
			} else {
				st.NextRefresh = ""
			}
		} else {
			st.Hours = 0
			st.NextRefresh = ""
		}
		return st
	}
	if i := core.SourceIndex(kind); i >= 0 {
		pref := cfg.Proxy.Policy.Sources[i]
		st.Settings = &pref
	}
	manual := st.Settings != nil && st.Settings.ManualRefresh && st.Count > 0
	if !manual && !st.Disabled && u != "" && !next.IsZero() && cfg.Proxy.Mode != model.ModeBypass {
		st.NextRefresh = next.UTC().Format(time.RFC3339)
	}
	return st
}

// updateAdblockRefreshLocked persists the global adblock auto-refresh policy
// (auto_refresh + refresh_hours) into config.json and reschedules all online
// adblock slots in memory without rewriting any large adblock list files.
// Caller must hold a.feedMu.
func (a *App) updateAdblockRefreshLocked(kind string, f *feed, req server.FeedRequest) (server.FeedStatus, error) {
	if kind != "adblock" {
		f.statusMu.RLock()
		curURL := f.url
		f.statusMu.RUnlock()
		if curURL == "" {
			return a.feedStatusView(kind, f), errors.New("仅在线订阅支持修改刷新间隔")
		}
	}
	if req.AutoRefresh == nil {
		if req.Hours < 1 || req.Hours > 168 {
			return a.feedStatusView(kind, f), errors.New("更新间隔为 1 至 168 小时")
		}
	} else if req.Hours != 0 && (req.Hours < 1 || req.Hours > 168) {
		return a.feedStatusView(kind, f), errors.New("更新间隔为 1 至 168 小时")
	}

	cfg := a.store.Get()
	curAuto := cfg.Adblock.AutoRefreshEnabled()
	curHours := cfg.Adblock.EffectiveRefreshHours()
	wantAuto := curAuto
	if req.AutoRefresh != nil {
		wantAuto = *req.AutoRefresh
	}
	wantHours := curHours
	if req.Hours >= 1 && req.Hours <= 168 {
		wantHours = req.Hours
	}
	if wantAuto == curAuto && wantHours == curHours {
		return a.feedStatusView(kind, f), nil
	}

	free, err := a.flashFree(filepath.Dir(a.store.Path()))
	if err != nil || free < max(5<<20, cfg.Plugins.FlashFloorBytes) {
		return a.feedStatusView(kind, f), errors.New("闪存空间不足")
	}
	if err := a.store.Update(func(c *config.Config) error {
		v := wantAuto
		c.Adblock.AutoRefresh = &v
		c.Adblock.RefreshHours = wantHours
		return nil
	}); err != nil {
		return a.feedStatusView(kind, f), err
	}

	now := time.Now()
	a.ensureAdLists()
	for i, k := range server.AdKinds {
		sf := a.feedByKind(k)
		sf.statusMu.Lock()
		if sf.url == "" {
			sf.statusMu.Unlock()
			continue
		}
		sf.status.Hours = wantHours
		if !wantAuto || sf.status.Disabled {
			sf.next = time.Time{}
		} else if sf.status.Error == "" {
			s := a.ads.Lists[i]
			if nr := adNextRefreshFor(s, true, wantHours, now); !nr.IsZero() {
				sf.next = nr
			} else if adSnapshotHasPayload(s) {
				sf.next = now.Add(time.Duration(wantHours) * time.Hour)
			}
		}
		sf.statusMu.Unlock()
	}
	return a.feedStatusView(kind, f), nil
}

// updateProxyFeedSettingsLocked handles action "settings"/"interval" on proxy
// subscription slots. When req.URL is non-empty and changed from the current URL,
// it validates, downloads, and publishes the new URL (using req.Hours if given,
// working whether Proxy is ON or OFF). Otherwise it keeps the fast in-place
// interval update path with zero re-download. Caller must hold a.feedMu.
func (a *App) updateProxyFeedSettingsLocked(ctx context.Context, kind string, f *feed, req server.FeedRequest) (server.FeedStatus, error) {
	f.statusMu.RLock()
	curURL := f.url
	curStatus := f.status
	f.statusMu.RUnlock()

	nextURL := strings.TrimSpace(req.URL)
	if nextURL == "" || nextURL == curURL {
		if req.Hours == 0 && nextURL != "" && nextURL == curURL && curStatus.Hours >= 1 && curStatus.Hours <= 168 {
			return a.feedStatusView(kind, f), nil
		}
		return a.updateFeedIntervalLocked(kind, f, req.Hours)
	}
	hours := req.Hours
	if hours == 0 {
		hours = curStatus.Hours
		if hours < 1 || hours > 168 {
			hours = 12
		}
	}
	if hours < 1 || hours > 168 {
		return a.feedStatusView(kind, f), errors.New("更新间隔为 1 至 168 小时")
	}
	cand, err := a.prepareFeed(ctx, kind, server.FeedRequest{URL: nextURL, Hours: hours})
	if err != nil {
		return a.feedStatusView(kind, f), err
	}
	cand.Status.Disabled = curStatus.Disabled
	cand.replaced = curURL != "" || curStatus.Count > 0
	if err := a.publishFeed(ctx, kind, f, cand, true); err != nil {
		return a.feedStatusView(kind, f), err
	}
	return a.feedStatusView(kind, f), nil
}

// updateFeedIntervalLocked updates the periodic refresh interval (1..168h) on
// an existing online proxy subscription without requiring the caller to
// re-submit the hidden URL or re-downloading the feed. Caller must hold a.feedMu.
func (a *App) updateFeedIntervalLocked(kind string, f *feed, hours int) (server.FeedStatus, error) {
	if hours < 1 || hours > 168 {
		return a.feedStatusView(kind, f), errors.New("更新间隔为 1 至 168 小时")
	}
	f.statusMu.RLock()
	curURL := f.url
	curStatus := f.status
	f.statusMu.RUnlock()
	if curURL == "" {
		return a.feedStatusView(kind, f), errors.New("仅在线订阅支持修改刷新间隔")
	}
	if curStatus.Hours == hours {
		return a.feedStatusView(kind, f), nil
	}
	now := time.Now()
	saved := snapshot{URL: curURL, Status: curStatus}
	saved.Text = ""
	saved.Status.Preview = ""
	saved.Status.Hours = hours
	data, err := json.Marshal(saved)
	if err != nil {
		return a.feedStatusView(kind, f), err
	}
	free, err := a.flashFree(filepath.Dir(a.store.Path()))
	if err != nil || free-int64(len(data)) < max(5<<20, a.store.Get().Plugins.FlashFloorBytes+65536) {
		return a.feedStatusView(kind, f), errors.New("可用空间不足，需保留闪存安全余量")
	}
	if err := util.AtomicWriteFile(a.feedPath(kind), data, 0600); err != nil {
		return a.feedStatusView(kind, f), errors.New("订阅设置保存失败")
	}
	bypass := core.SourceIndex(kind) >= 0 && a.store.Get().Proxy.Mode == model.ModeBypass
	f.statusMu.Lock()
	f.status.Hours = hours
	if f.status.Disabled || bypass {
		f.next = time.Time{}
	} else if f.status.Error == "" {
		if updated, err := time.Parse(time.RFC3339, f.status.Updated); err == nil && !updated.After(now) && f.status.Count > 0 {
			f.next = updated.Add(time.Duration(hours) * time.Hour)
		} else {
			f.next = now.Add(time.Duration(hours) * time.Hour)
		}
	}
	f.statusMu.Unlock()
	return a.feedStatusView(kind, f), nil
}

// onProxyModeChanged reconciles proxy subscription status and refresh timers
// when App.SetMode enters or leaves ModeBypass. Called outside a.modeMu to
// preserve the feedMu -> modeMu lock order.
func (a *App) onProxyModeChanged(_ context.Context, prevMode, nextMode model.Mode) {
	a.feedMu.Lock()
	defer a.feedMu.Unlock()

	cfg := a.store.Get()
	now := time.Now()

	switch {
	case nextMode == model.ModeBypass:
		for i := range core.Sources {
			f := a.sourceFeed(i)
			f.statusMu.Lock()
			if strings.Contains(f.status.Error, "请先启动核心") {
				f.status.Error = ""
				f.failureStage = ""
			}
			f.next = time.Time{}
			f.statusMu.Unlock()
		}
	case prevMode == model.ModeBypass && nextMode != model.ModeBypass:
		for i, src := range core.Sources {
			f := a.sourceFeed(i)
			f.statusMu.Lock()
			if strings.Contains(f.status.Error, "请先启动核心") {
				f.status.Error = ""
				f.failureStage = ""
			}
			if !f.status.Disabled && f.url != "" {
				needsHydrate := f.status.Count == 0
				if !needsHydrate {
					raw, err := os.ReadFile(filepath.Join(cfg.RuntimeDir, "rules", src.File))
					trimmed := strings.TrimSpace(string(raw))
					if err != nil || trimmed == "" || trimmed == strings.TrimSpace(emptyProvider) {
						needsHydrate = true
						f.status.Count = 0
					}
				}
				if needsHydrate {
					f.next = now
				} else if f.status.Error == "" {
					hours := f.status.Hours
					if hours < 1 || hours > 168 {
						hours = 12
					}
					if updated, err := time.Parse(time.RFC3339, f.status.Updated); err == nil && !updated.After(now) {
						f.next = updated.Add(time.Duration(hours) * time.Hour)
					} else {
						f.next = now.Add(time.Duration(hours) * time.Hour)
					}
				}
			}
			f.statusMu.Unlock()
		}
	}
}

func (a *App) refreshFeed(ctx context.Context, kind string, f *feed) (server.FeedStatus, error) {
	stage := "validate"
	hours := f.status.Hours
	if slices.Index(server.AdKinds, kind) >= 0 {
		hours = a.store.Get().Adblock.EffectiveRefreshHours()
	}
	candidate, err := a.prepareFeed(ctx, kind, server.FeedRequest{URL: f.url, Hours: hours})
	if err == nil {
		stage = "apply"
		err = a.publishFeed(ctx, kind, f, candidate, false)
	} else if _, ok := err.(downloadError); ok {
		stage = "download"
	}
	if err != nil {
		bypass := core.SourceIndex(kind) >= 0 && a.store.Get().Proxy.Mode == model.ModeBypass
		f.statusMu.Lock()
		f.status.Error = err.Error()
		f.failureStage = stage
		if bypass {
			f.next = time.Time{}
		} else {
			f.next = time.Now().Add(15 * time.Minute)
		}
		f.statusMu.Unlock()
	}
	return a.feedStatusView(kind, f), err
}

func (a *App) feedTick(ctx context.Context) bool {
	for _, kind := range feedKinds {
		if ctx.Err() != nil {
			return false
		}
		a.feedMu.Lock()
		if a.restorePending {
			a.feedMu.Unlock()
			return false
		}
		f := a.feedByKind(kind)
		if time.Now().After(f.expires) {
			if f.pending != nil && f.pending.runtimeFile != "" {
				_ = os.Remove(f.pending.runtimeFile)
			}
			f.pending = nil
		}
		cfg := a.store.Get()
		manual := false
		if i := core.SourceIndex(kind); i >= 0 {
			// Skip proxy subscription auto-refresh while Proxy is OFF, SafeMode,
			// or core is stopped so we never spam transient core-stopped alerts.
			if cfg.Proxy.Mode == model.ModeBypass || a.sup.SafeMode() || !a.drv.Alive() {
				a.feedMu.Unlock()
				continue
			}
			if f.status.Count > 0 && f.url != "" {
				manual = cfg.Proxy.Policy.Sources[i].ManualRefresh
			}
		} else if slices.Index(server.AdKinds, kind) >= 0 {
			manual = !cfg.Adblock.AutoRefreshEnabled()
		}
		if !manual && !f.status.Disabled && f.url != "" && f.pending == nil && !time.Now().Before(f.next) && !a.health.busy() && !a.UpdatePending() {
			_, _ = a.refreshFeed(ctx, kind, f)
		}
		a.feedMu.Unlock()
	}
	return true
}

func (a *App) feedLoop(ctx context.Context) {
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for {
		if !a.feedTick(ctx) {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}
