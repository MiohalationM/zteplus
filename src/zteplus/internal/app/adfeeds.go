package app

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"zteplus/internal/config"
	"zteplus/internal/dnsguard"
	"zteplus/internal/server"
	"zteplus/internal/util"
)

const (
	feedLimit                = 2 << 20
	maxConcurrentAdDownloads = 3
	maxFeedRedirects         = 3
)

type feed struct {
	// Writers hold App.feedMu and statusMu for status and schedule changes.
	// Readers can fetch the last committed status during a slow download.
	statusMu     sync.RWMutex
	status       server.FeedStatus
	failureStage string
	delay        taskRetry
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

var feedKinds = slices.Clone(server.AdKinds)

func (a *App) feedPath(kind string) string {
	return filepath.Join(filepath.Dir(a.store.Path()), kind+"-feed.json")
}

func (a *App) feedByKind(kind string) *feed {
	if i := slices.Index(server.AdKinds, kind); i > 0 {
		return &a.extraAds[i-1]
	} else if i == 0 {
		return &a.feeds[1]
	}
	return nil
}

func (a *App) restoreFeeds(_ config.Config) {
	a.restoreAds()
}

// feedReservedPrefixes are the non-routable / reserved blocks a feed or update
// URL must never resolve into.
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

// feedFakeIPPrefix is the RFC 2544 benchmarking block that transparent proxies
// (OpenClash / Mihomo / sing-box Fake-IP mode) hand out as synthetic DNS
// answers. No real LAN device or admin page lives there, so a *hostname* that
// resolves into it is dialed (integrity still rests on TLS + SHA-256 +
// Ed25519). Literal 198.18.x.x URLs stay rejected by publicFeedIP.
var feedFakeIPPrefix = netip.MustParsePrefix("198.18.0.0/15")

// feedDialIPs keeps the resolved addresses that may be dialed: public IPv4
// first, public IPv6 second, and Fake-IP answers last. Putting IPv4 ahead of
// IPv6 avoids stalling on broken ISP IPv6 routes to overseas CDNs.
func feedDialIPs(ips []netip.Addr) []netip.Addr {
	var v4, v6, fake []netip.Addr
	for _, ip := range ips {
		u := ip.Unmap()
		switch {
		case publicFeedIP(u):
			if u.Is4() {
				v4 = append(v4, u)
			} else {
				v6 = append(v6, u)
			}
		case u.Is4() && feedFakeIPPrefix.Contains(u):
			fake = append(fake, u)
		}
	}
	out := make([]netip.Addr, 0, len(v4)+len(v6)+len(fake))
	out = append(out, v4...)
	out = append(out, v6...)
	return append(out, fake...)
}

const maxFeedDialIPs = 4

// capFeedDialIPs bounds serial dial attempts per host so dead edge IPs do not
// burn the entire HTTP request timeout. When both IPv4 and IPv6 exist, keep up
// to 2 from each family so dual-stack fallback still works.
func capFeedDialIPs(ips []netip.Addr) []netip.Addr {
	if len(ips) <= maxFeedDialIPs {
		return ips
	}
	var v4, v6, fake []netip.Addr
	for _, ip := range ips {
		switch {
		case ip.Is4() && feedFakeIPPrefix.Contains(ip):
			fake = append(fake, ip)
		case ip.Is4():
			v4 = append(v4, ip)
		default:
			v6 = append(v6, ip)
		}
	}
	out := make([]netip.Addr, 0, maxFeedDialIPs)
	v4Cap := maxFeedDialIPs
	if len(v6) > 0 && v4Cap > 2 {
		v4Cap = 2
	}
	for i := 0; i < len(v4) && i < v4Cap; i++ {
		out = append(out, v4[i])
	}
	for i := 0; i < len(v6) && len(out) < maxFeedDialIPs; i++ {
		out = append(out, v6[i])
	}
	for i := 0; i < len(v4) && len(out) < maxFeedDialIPs; i++ {
		if i >= v4Cap {
			out = append(out, v4[i])
		}
	}
	for i := 0; i < len(fake) && len(out) < maxFeedDialIPs; i++ {
		out = append(out, fake[i])
	}
	return out
}

// interleaveFeedDialIPs interleaves public IPv4 and IPv6 addresses (IPv4 first)
// capped to maxFeedDialIPs so short-timeout checks like manifest fetches can
// reach IPv6 on attempt #2 instead of spending the full window on dead IPv4s.
func interleaveFeedDialIPs(ips []netip.Addr) []netip.Addr {
	ordered := feedDialIPs(ips)
	if len(ordered) <= 1 {
		return ordered
	}
	var v4, v6, fake []netip.Addr
	for _, ip := range ordered {
		switch {
		case ip.Is4() && feedFakeIPPrefix.Contains(ip):
			fake = append(fake, ip)
		case ip.Is4():
			v4 = append(v4, ip)
		default:
			v6 = append(v6, ip)
		}
	}
	out := make([]netip.Addr, 0, min(len(ordered), maxFeedDialIPs))
	for i := 0; len(out) < maxFeedDialIPs && (i < len(v4) || i < len(v6)); i++ {
		if i < len(v4) && len(out) < maxFeedDialIPs {
			out = append(out, v4[i])
		}
		if i < len(v6) && len(out) < maxFeedDialIPs {
			out = append(out, v6[i])
		}
	}
	for _, ip := range fake {
		if len(out) >= maxFeedDialIPs {
			break
		}
		out = append(out, ip)
	}
	return out
}

const (
	defaultFeedLocalDNSPort = 1054
	feedPrimaryDNSTimeout   = 2 * time.Second
	feedLoopbackDNSTimeout  = 3 * time.Second

	feedBootPollInterval = 3 * time.Second
	feedBootWaitMax      = 60 * time.Second
	feedBootSettleDelay  = 5 * time.Second
)

var (
	feedLocalDNSPort  atomic.Int32
	feedLookupMu      sync.RWMutex
	feedPrimaryLookup = func(ctx context.Context, network, host string) ([]netip.Addr, error) {
		return net.DefaultResolver.LookupNetIP(ctx, network, host)
	}
	feedFallbackLookup = lookupFeedIPsLoopback
	feedDialFunc       = func(ctx context.Context, network, addr string) (net.Conn, error) {
		return (&net.Dialer{Timeout: 4 * time.Second}).DialContext(ctx, network, addr)
	}
)

func init() {
	feedLocalDNSPort.Store(defaultFeedLocalDNSPort)
}

func setFeedLocalDNSPort(port int) {
	if port <= 0 || port > 65535 {
		feedLocalDNSPort.Store(defaultFeedLocalDNSPort)
		return
	}
	feedLocalDNSPort.Store(int32(port))
}

func getFeedLocalDNSPort() int {
	p := int(feedLocalDNSPort.Load())
	if p <= 0 || p > 65535 {
		return defaultFeedLocalDNSPort
	}
	return p
}

func lookupFeedIPs(ctx context.Context, network, host string) ([]netip.Addr, error) {
	feedLookupMu.RLock()
	primary := feedPrimaryLookup
	fallback := feedFallbackLookup
	feedLookupMu.RUnlock()
	return lookupFeedIPsWith(ctx, network, host, primary, fallback)
}

func primaryLookupBudget(ctx context.Context, capTimeout time.Duration) time.Duration {
	if capTimeout <= 0 {
		capTimeout = feedPrimaryDNSTimeout
	}
	if dl, ok := ctx.Deadline(); ok {
		rem := time.Until(dl)
		if rem <= 0 {
			return time.Millisecond
		}
		if half := rem / 2; half < capTimeout {
			if half < 50*time.Millisecond {
				return 50 * time.Millisecond
			}
			return half
		}
	}
	return capTimeout
}

func lookupFeedIPsWith(
	ctx context.Context,
	network, host string,
	primary, fallback func(context.Context, string, string) ([]netip.Addr, error),
) ([]netip.Addr, error) {
	pCtx := ctx
	var cancel context.CancelFunc
	if fallback != nil {
		pCtx, cancel = context.WithTimeout(ctx, primaryLookupBudget(ctx, feedPrimaryDNSTimeout))
	}
	ips, err := primary(pCtx, network, host)
	if cancel != nil {
		cancel()
	}
	if err == nil {
		return ips, nil
	}
	if ctx.Err() != nil || fallback == nil {
		return nil, err
	}
	fbIPs, fbErr := fallback(ctx, network, host)
	if fbErr == nil {
		return fbIPs, nil
	}
	return nil, errors.Join(err, fmt.Errorf("local dns fallback: %w", fbErr))
}

func lookupFeedIPsLoopback(ctx context.Context, network, host string) ([]netip.Addr, error) {
	return lookupFeedIPsAtPort(ctx, network, host, getFeedLocalDNSPort())
}

func lookupFeedIPsAtPort(ctx context.Context, network, host string, port int) ([]netip.Addr, error) {
	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	resolver := &net.Resolver{
		PreferGo: true,
		Dial: func(dialCtx context.Context, proto, _ string) (net.Conn, error) {
			if strings.HasPrefix(proto, "tcp") {
				proto = "tcp4"
			} else {
				proto = "udp4"
			}
			d := net.Dialer{Timeout: feedLoopbackDNSTimeout}
			return d.DialContext(dialCtx, proto, addr)
		},
	}
	fbCtx, cancel := context.WithTimeout(ctx, feedLoopbackDNSTimeout)
	defer cancel()
	return resolver.LookupNetIP(fbCtx, network, host)
}

func dialFeed(ctx context.Context, network, addr string) (net.Conn, error) {
	return dialFeedWithLookup(ctx, network, addr, lookupFeedIPs)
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
	feedLookupMu.RLock()
	dialFn := feedDialFunc
	feedLookupMu.RUnlock()
	if dialFn == nil {
		dialFn = (&net.Dialer{Timeout: 4 * time.Second}).DialContext
	}
	candidates := capFeedDialIPs(feedDialIPs(ips))
	var publicCount int
	var lastErr error
	for _, ip := range candidates {
		publicCount++
		conn, err := dialFn(ctx, network, net.JoinHostPort(ip.String(), port))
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

// errFeedPolicy marks SSRF/URL/redirect policy rejections.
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

func loadFeedTLSConfig(caPath string) (*tls.Config, error) {
	if caPath == "" {
		return nil, nil
	}
	pool, err := util.LoadCertPool(caPath)
	if err == nil {
		return &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}, nil
	}
	if errors.Is(err, util.ErrInvalidPEMBundle) {
		return nil, errors.New("订阅证书库无效")
	}
	return nil, nil
}

// localProxyURL always returns "" because the built-in proxy core has been removed.
func (a *App) localProxyURL(context.Context) string { return "" }

type feedTransportOpts struct {
	caPath        string
	directDial    func(ctx context.Context, network, addr string) (net.Conn, error)
	validateURL   func(string) error
	proxyURL      func(context.Context) string
	directTLS     *tls.Config
	directTimeout time.Duration
	proxyTimeout  time.Duration
}

var errFeedTooLarge = errors.New("订阅超过大小限制")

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

func formatFeedDownloadError(err error) string {
	if err == nil {
		return "下载失败，请检查路由器联网、DNS、时间及 HTTPS 证书，或导入本地文件"
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		return "下载失败（域名解析失败），请检查路由器联网与 DNS，或导入本地文件"
	}
	var (
		unkAuth x509.UnknownAuthorityError
		certInv x509.CertificateInvalidError
		hostErr x509.HostnameError
		recErr  tls.RecordHeaderError
	)
	msg := strings.ToLower(err.Error())
	if errors.As(err, &unkAuth) || errors.As(err, &certInv) || errors.As(err, &hostErr) || errors.As(err, &recErr) ||
		strings.Contains(msg, "x509:") || strings.Contains(msg, "tls:") {
		return "下载失败（HTTPS 证书或握手失败），请检查路由器时间及网络环境，或导入本地文件"
	}
	var netErr net.Error
	if errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &netErr) && netErr.Timeout()) || strings.Contains(msg, "timeout") {
		return "下载失败（连接或响应超时），请检查路由器联网或稍后重试，或导入本地文件"
	}
	if errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.ECONNREFUSED) ||
		errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) ||
		strings.Contains(msg, "connection reset") || strings.Contains(msg, "connection refused") {
		return "下载失败（连接被重置或拒绝），请检查路由器联网环境，或导入本地文件"
	}
	return "下载失败，请检查路由器联网、DNS、时间及 HTTPS 证书，或导入本地文件"
}

func feedURLHost(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" {
		return "<invalid>"
	}
	return u.Hostname()
}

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
	directTr := newProxyAwareTransport(
		&http.Transport{
			DialContext:           dial,
			DisableKeepAlives:     true,
			TLSClientConfig:       tlsCfg,
			TLSHandshakeTimeout:   6 * time.Second,
			ResponseHeaderTimeout: 10 * time.Second,
		},
		clampFetchTimeout(5*time.Second, 5*time.Second, directTimeout),
	)
	defer directTr.CloseIdleConnections()
	client := &http.Client{
		Transport: directTr,
		Timeout:   directTimeout,
		CheckRedirect: feedCheckRedirect(func(_ context.Context, next string) error {
			return validateURL(next)
		}),
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, raw, nil)
	if err != nil {
		return errors.New("订阅地址格式错误")
	}
	req.Header.Set("User-Agent", "zteplus")
	resp, err := client.Do(req)
	if err != nil {
		var policyErr feedPolicyError
		if errors.As(err, &policyErr) {
			return policyErr
		}
		if errors.Is(err, errFeedPolicy) {
			return err
		}
		return errors.New(formatFeedDownloadError(err))
	}
	defer resp.Body.Close()
	_, err = consume(resp)
	return err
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
		req.Header.Set("User-Agent", "zteplus")
		resp, err := cp.Do(req)
		if err != nil {
			var policyErr feedPolicyError
			if errors.As(err, &policyErr) {
				return policyErr
			}
			if errors.Is(err, errFeedPolicy) {
				return err
			}
			return errors.New(formatFeedDownloadError(err))
		}
		defer resp.Body.Close()
		_, err = consume(resp)
		return err
	}
	return fetchFeedWithOpts(ctx, raw, feedTransportOpts{
		caPath:        filepath.Join(filepath.Dir(a.store.Path()), "ca-certificates.crt"),
		directTimeout: timeout,
	}, consume)
}

func (a *App) adDownloadConcurrency() int {
	if a.compactTier() {
		return 1
	}
	return maxConcurrentAdDownloads
}

func (a *App) reclaimCompactMemory() {
	if a.compactTier() {
		runtime.GC()
		debug.FreeOSMemory()
	}
}

func (a *App) downloadAdImportOnce(ctx context.Context, raw string, limit int64, timeout time.Duration, _ *server.FeedStatus) (*dnsguard.Import, error) {
	var rules *dnsguard.Import
	var parseFailed bool
	err := a.fetchFeedWithTimeout(ctx, raw, timeout, func(resp *http.Response) (bool, error) {
		parseFailed = false
		rules = nil
		if resp.StatusCode != http.StatusOK {
			return false, fmt.Errorf("过滤列表返回 HTTP %d，请使用直链", resp.StatusCode)
		}
		lr := &limitedFeedReader{r: io.LimitReader(resp.Body, limit+1), limit: limit}
		imp, parseErr := dnsguard.ParseImportReaderLimit(lr, a.adblockMaxRules())
		if lr.exceeded || errors.Is(parseErr, errFeedTooLarge) {
			return false, errFeedTooLarge
		}
		if lr.readErr != nil {
			return true, errors.New("下载中断")
		}
		if parseErr != nil {
			parseFailed = true
			return false, parseErr
		}
		if imp == nil || imp.BlockLen() == 0 {
			skipped := 0
			if imp != nil {
				skipped = imp.Skipped
			}
			return true, fmt.Errorf("没有可用的拦截域名，已跳过 %d 条规则", skipped)
		}
		rules = imp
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

const (
	adMirrorChainBudget   = 80 * time.Second
	adMirrorMinAttemptRem = 5 * time.Second
)

func (a *App) downloadAdImportWithTimeout(ctx context.Context, raw string, limit int64, timeout time.Duration, st *server.FeedStatus) (*dnsguard.Import, error) {
	if timeout <= 0 {
		timeout = 18 * time.Second
	}
	chainDeadline := time.Now().Add(adMirrorChainBudget)
	if dl, ok := ctx.Deadline(); ok && dl.Before(chainDeadline) {
		chainDeadline = dl
	}
	attemptTimeout := timeout
	if rem := time.Until(chainDeadline); rem > 0 && rem < attemptTimeout {
		attemptTimeout = rem
	}
	rules, err := a.downloadAdImportOnce(ctx, raw, limit, attemptTimeout, st)
	if err == nil {
		return rules, nil
	}
	var dlErr downloadError
	if !errors.As(err, &dlErr) || errors.Is(err, errFeedTooLarge) || errors.Is(err, errFeedPolicy) || ctx.Err() != nil {
		return nil, err
	}
	fallbacks := server.AdPresetFallbackURLs(raw)
	if a.log != nil {
		a.log.Printf("adblock: primary fetch %s failed (%v); fallbacks=%d", feedURLHost(raw), err, len(fallbacks))
	}
	triedMirrors := 0
	for _, fallback := range fallbacks {
		if ctx.Err() != nil {
			break
		}
		rem := time.Until(chainDeadline)
		if rem < adMirrorMinAttemptRem {
			if a.log != nil {
				a.log.Printf("adblock: mirror budget exhausted for %s after %d fallback(s)", feedURLHost(raw), triedMirrors)
			}
			break
		}
		fbTimeout := timeout
		if rem < fbTimeout {
			fbTimeout = rem
		}
		triedMirrors++
		fbRules, fbErr := a.downloadAdImportOnce(ctx, fallback, limit, fbTimeout, st)
		if fbErr == nil {
			if a.log != nil {
				a.log.Printf("adblock: fetched %s via fallback mirror %s", feedURLHost(raw), feedURLHost(fallback))
			}
			return fbRules, nil
		}
		if a.log != nil {
			a.log.Printf("adblock: fallback mirror %s failed (%v)", feedURLHost(fallback), fbErr)
		}
	}
	if triedMirrors > 0 {
		return nil, fmt.Errorf("%w（已自动尝试 %d 个备用镜像）", err, triedMirrors)
	}
	return nil, err
}

type downloadError struct{ error }

func (e downloadError) Unwrap() error { return e.error }

func (a *App) prepareFeed(ctx context.Context, kind string, req server.FeedRequest) (*snapshot, error) {
	cfg := a.store.Get()
	if slices.Index(server.AdKinds, kind) < 0 {
		return nil, errors.New("不支持的订阅类型")
	}
	candidate := &snapshot{URL: strings.TrimSpace(req.URL), Text: req.Text}
	if candidate.URL != "" {
		hours := req.Hours
		if hours == 0 {
			hours = cfg.Adblock.EffectiveRefreshHours()
		}
		if req.Text != "" || hours < 1 || hours > 168 {
			return nil, errors.New("更新间隔为 1 至 168 小时")
		}
		candidate.Status.Hours = hours
		rules, err := a.downloadAdImportWithTimeout(ctx, candidate.URL, adFeedLimit, adDownloadTimeout, &candidate.Status)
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
	candidate.Status.Preset = ""
	candidate.Status.Online = false
	rules, err := dnsguard.ParseImportReaderLimit(strings.NewReader(candidate.Text), a.adblockMaxRules())
	if err != nil {
		return nil, err
	}
	candidate.Text = ""
	candidate.rules = rules
	candidate.Status.Count = rules.BlockLen()
	candidate.Status.Exceptions = rules.AllowLen()
	candidate.Status.Skipped = rules.Skipped
	if candidate.Status.Count == 0 {
		return nil, fmt.Errorf("没有可用的拦截域名，已跳过 %d 条规则", rules.Skipped)
	}
	return candidate, nil
}

func (a *App) publishFeed(_ context.Context, kind string, _ *feed, candidate *snapshot, save bool) error {
	i := slices.Index(server.AdKinds, kind)
	if i < 0 {
		return errors.New("不支持的订阅类型")
	}
	return a.commitAd(i, candidate, save, false)
}

// A download may span several samples. Recheck before expanding the old
// tables alongside the new data. Removal and recovery skip this step.
func (a *App) checkFeedMerge() error {
	if _, reason := a.checkCompactHeavy(); reason != "" {
		return errors.New(reason + "，已保留原规则")
	}
	return nil
}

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
	if a.compactTier() {
		done, reason := a.beginHeavyTask(false)
		if reason != "" {
			return errors.New(reason + "，请稍后重试")
		}
		defer done()
	}
	candidate, err := a.prepareFeed(ctx, "adblock", req)
	if err != nil {
		return err
	}
	if err := a.checkFeedMerge(); err != nil {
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
	// Even a one-line preview can expand and merge all existing lists.
	// Cleanup, rollback and status reads must remain available under load.
	if req.Action == "preview" || req.Action == "refresh" || req.Action == "refresh_all" || req.Action == "install" || req.Action == "install_batch" ||
		(a.compactTier() && (req.Action == "apply" || req.Action == "enable")) {
		done, reason := a.beginHeavyTask(false)
		if reason != "" {
			return a.feedStatusView(kind, f), errors.New(reason + "，请稍后重试")
		}
		defer done()
	}
	switch req.Action {
	case "undo":
		if a.ads.Undo == nil {
			return a.feedStatusView(kind, f), errors.New("没有可恢复的版本")
		}
		err := a.commitAd(a.ads.Slot, a.ads.Undo, true, true)
		return a.feedStatusView(kind, f), err
	case "refresh_all":
		return a.refreshAllAdsLocked(ctx, kind, f)
	case "install_batch":
		return a.installAdBatchLocked(ctx, kind, f, req.Presets)
	case "install":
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
		c, err := a.prepareFeed(ctx, kind, req)
		if err != nil {
			return a.feedStatusView(kind, f), err
		}
		if err := a.checkFeedMerge(); err != nil {
			return a.feedStatusView(kind, f), err
		}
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
		if candidate.runtimeFile != "" {
			defer os.Remove(candidate.runtimeFile)
		}
	case "remove":
		candidate = &snapshot{replaced: true}
	case "enable", "disable":
		a.ensureAdLists()
		if f.status.Count == 0 {
			return a.feedStatusView(kind, f), errors.New("请先导入列表")
		}
		saved := a.ads.Lists[ad]
		saved.Status.Disabled = req.Action == "disable"
		candidate = &saved
	case "settings", "interval":
		return a.updateAdblockRefreshLocked(kind, f, req)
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
	if req.Action == "install" {
		if err := a.checkFeedMerge(); err != nil {
			return a.feedStatusView(kind, f), err
		}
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

// promoteAdRefresh installs exactly the files that went into the merged
// matcher. An individual rename cannot be skipped after merging. Keep a
// temporary hard link to each old tmpfs file until every promotion succeeds.
func promoteAdRefresh(dir string, staged map[int]string) error {
	type move struct{ dst, backup string }
	var moved []move
	rollback := func(cause error) error {
		for _, m := range moved {
			if m.backup != "" {
				cause = errors.Join(cause, os.Rename(m.backup, m.dst))
			} else {
				cause = errors.Join(cause, os.Remove(m.dst))
			}
		}
		return cause
	}
	for slot, kind := range server.AdKinds {
		tmp, ok := staged[slot]
		if !ok {
			continue
		}
		m := move{dst: filepath.Join(dir, adSlotFileName(slot)), backup: tmp + ".previous"}
		if err := os.Link(m.dst, m.backup); os.IsNotExist(err) {
			m.backup = ""
		} else if err != nil {
			return rollback(fmt.Errorf("%s: %w", kind, err))
		}
		if err := os.Rename(tmp, m.dst); err != nil {
			if m.backup != "" {
				_ = os.Remove(m.backup)
			}
			return rollback(fmt.Errorf("%s: %w", kind, err))
		}
		moved = append(moved, m)
	}
	for _, m := range moved {
		if m.backup != "" {
			_ = os.Remove(m.backup)
		}
	}
	return nil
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
		targets = append(targets, refreshTarget{slot: i, kind: k, url: u, origFile: a.ads.Lists[i].File, sf: sf})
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

	sem := make(chan struct{}, a.adDownloadConcurrency())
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
				tgt.sf.delay = taskRetry{}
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
				a.reclaimCompactMemory()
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
		if err := a.checkFeedMerge(); err != nil {
			return a.feedStatusView(kind, f), err
		}
		a.setAdProgress("正在去重合并规则…")
		rules, err := a.mergeAdsMulti(refreshed)
		if err != nil {
			errs = append(errs, err)
		} else if err := promoteAdRefresh(rtDir, stagedTmp); err != nil {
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
				if _, ok := stagedTmp[i]; ok {
					delete(stagedTmp, i)
					cand.runtimeFile = filepath.Join(rtDir, adSlotFileName(i))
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
				a.reclaimCompactMemory()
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
	type batchPreset struct {
		id  string
		req server.FeedRequest
	}
	seen := map[string]bool{}
	var toInstall []batchPreset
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
		toInstall = append(toInstall, batchPreset{id: id, req: pr})
	}
	if len(toInstall) == 0 {
		return a.feedStatusView(kind, f), nil
	}
	if len(toInstall) > len(freeSlots) {
		return a.feedStatusView(kind, f), fmt.Errorf("剩余 %d 个空槽位，不足以安装 %d 份列表", len(freeSlots), len(toInstall))
	}

	total := len(toInstall)
	progressVerb := "正在并发下载规则"
	if a.compactTier() {
		progressVerb = "正在逐个下载并压缩规则"
	}
	a.setAdProgress(fmt.Sprintf("%s (0/%d)…", progressVerb, total))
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
	sem := make(chan struct{}, a.adDownloadConcurrency())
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
	for idx, item := range toInstall {
		slot := freeSlots[idx]
		slotKind := server.AdKinds[slot]
		wg.Add(1)
		go func(slot int, slotKind string, item batchPreset) {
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
			label := server.AdPresetName(item.id)
			cand, err := a.prepareFeed(batchCtx, slotKind, item.req)
			if err != nil {
				recordErr(fmt.Errorf("%s: %w", label, err))
				return
			}
			var tmpPath string
			if stageDir != "" {
				tmpPath = filepath.Join(stageDir, fmt.Sprintf(".dl-batch-%d-%d.gz", slot, time.Now().UnixNano()))
				size, serr := a.stageAdSnapshot(cand, tmpPath)
				if serr != nil {
					_ = os.Remove(tmpPath)
					recordErr(fmt.Errorf("%s: %w", label, serr))
					return
				}
				cand.runtimeFile = tmpPath
				cand.Bytes = size
				a.reclaimCompactMemory()
			} else if perr := packAdWithLimit(cand, a.adblockMaxRules()); perr != nil {
				recordErr(fmt.Errorf("%s: %w", label, perr))
				return
			}
			resMu.Lock()
			if tmpPath != "" {
				tempPaths = append(tempPaths, tmpPath)
			}
			staged[slot] = cand
			resMu.Unlock()
			done := int(completed.Add(1))
			a.setAdProgress(fmt.Sprintf("%s (%d/%d)…", progressVerb, done, total))
		}(slot, slotKind, item)
	}
	wg.Wait()
	if firstErr != nil {
		return a.feedStatusView(kind, f), firstErr
	}
	if err := a.checkFeedMerge(); err != nil {
		return a.feedStatusView(kind, f), err
	}
	if err := ctx.Err(); err != nil {
		return a.feedStatusView(kind, f), err
	}
	if len(staged) != total {
		return a.feedStatusView(kind, f), fmt.Errorf("规则列表下载不完整（%d/%d）", len(staged), total)
	}
	if err := a.commitAdBatch(staged); err != nil {
		return a.feedStatusView(kind, f), err
	}
	return a.feedStatusView(kind, f), nil
}

func (a *App) feedStatusView(_ string, f *feed) server.FeedStatus {
	f.statusMu.RLock()
	st := f.status
	u := f.url
	next := f.next
	delay := f.delay.message
	f.statusMu.RUnlock()
	st.URL = u
	cfg := a.store.Get()
	st.Online = u != ""
	if st.Online {
		st.Hours = cfg.Adblock.EffectiveRefreshHours()
		if cfg.Adblock.AutoRefreshEnabled() && !st.Disabled && !next.IsZero() {
			st.NextRefresh = next.UTC().Format(time.RFC3339)
			if delay != "" {
				if st.Error != "" {
					st.Error += " · "
				}
				st.Error += delay
			}
		} else {
			st.NextRefresh = ""
		}
	} else {
		st.Hours = 0
		st.NextRefresh = ""
	}
	return st
}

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
		sf.delay = taskRetry{}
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

func (a *App) refreshFeed(ctx context.Context, kind string, f *feed) (server.FeedStatus, error) {
	stage := "validate"
	hours := a.store.Get().Adblock.EffectiveRefreshHours()
	candidate, err := a.prepareFeed(ctx, kind, server.FeedRequest{URL: f.url, Hours: hours})
	if err == nil {
		stage = "apply"
		if _, reason := a.checkCompactHeavy(); reason != "" {
			a.delayFeed(f, reason, hours)
			return a.feedStatusView(kind, f), errors.New(reason + "，已保留原规则")
		}
		err = a.publishFeed(ctx, kind, f, candidate, false)
	} else if _, ok := err.(downloadError); ok {
		stage = "download"
	}
	if err != nil {
		f.statusMu.Lock()
		f.status.Error = err.Error()
		f.delay = taskRetry{}
		f.failureStage = stage
		f.next = time.Now().Add(15 * time.Minute)
		f.statusMu.Unlock()
	}
	return a.feedStatusView(kind, f), err
}

// Caller holds feedMu. Keep scheduling notes out of the committed feed
// status so a deferral cannot overwrite a download error or raise an alert.
func (a *App) delayFeed(f *feed, reason string, hours int) {
	now := a.now()
	f.statusMu.Lock()
	defer f.statusMu.Unlock()
	delay := f.delay.next(reason, time.Minute, time.Duration(hours)*time.Hour)
	f.next = now.Add(delay)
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
		manual := !cfg.Adblock.AutoRefreshEnabled()
		now := time.Now()
		if a.compactTier() {
			now = a.now()
		}
		if !manual && !f.status.Disabled && f.url != "" && f.pending == nil && !now.Before(f.next) && !a.UpdatePending() {
			done, reason := a.beginHeavyTask(true)
			if reason == "" {
				_, _ = a.refreshFeed(ctx, kind, f)
				done()
				if a.compactTier() {
					a.feedMu.Unlock()
					return true // one scheduled refresh per turn, then resample
				}
			} else if a.compactTier() {
				a.delayFeed(f, reason, cfg.Adblock.EffectiveRefreshHours())
			}
		}
		a.feedMu.Unlock()
	}
	return true
}

func (a *App) wanReadyForFeeds() bool {
	if a.mon == nil {
		return false
	}
	return a.wanLinkUp(a.mon.WAN())
}

func (a *App) waitForFeedBootWAN(ctx context.Context) {
	if a.opts.Plane != nil {
		return
	}
	waitForWANBeforeFirstFeed(ctx, a.wanReadyForFeeds, feedBootPollInterval, feedBootWaitMax, feedBootSettleDelay)
}

// waitForWANBeforeFirstFeed defers the initial cold-boot feed refresh until
// WAN is up (plus a brief settle delay) or waitMax elapses. It returns
// immediately when WAN is already up or ctx is canceled.
func waitForWANBeforeFirstFeed(ctx context.Context, wanUp func() bool, pollInterval, waitMax, settleDelay time.Duration) {
	if wanUp == nil || wanUp() {
		return
	}
	if pollInterval <= 0 {
		pollInterval = feedBootPollInterval
	}
	if waitMax <= 0 {
		waitMax = feedBootWaitMax
	}
	deadline := time.NewTimer(waitMax)
	defer deadline.Stop()
	ticker := time.NewTicker(pollInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-deadline.C:
			return
		case <-ticker.C:
			if wanUp() {
				if settleDelay > 0 {
					settle := time.NewTimer(settleDelay)
					select {
					case <-ctx.Done():
					case <-settle.C:
					}
					settle.Stop()
				}
				return
			}
		}
	}
}

func (a *App) feedLoop(ctx context.Context) {
	a.waitForFeedBootWAN(ctx)
	if ctx.Err() != nil {
		return
	}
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
