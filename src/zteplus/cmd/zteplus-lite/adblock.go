package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	feedTimeout       = 15 * time.Second
	maxBlockedLogSize = 50
)

var maxFeedBytes = maxFeedBytesFor(runtime.GOARCH)

type BlockedEntry struct {
	Domain string `json:"domain"`
	QType  string `json:"qtype"`
	Client string `json:"client"`
	Reason string `json:"reason"`
	Time   string `json:"time"`
}

type adblockState struct {
	enabled   bool
	rules     []string // sorted, deduplicated
	whitelist []string // sorted, deduplicated
	blacklist []string // sorted, deduplicated
	source    string
	loadedAt  string
}

var errRefreshInProgress = errors.New("adblock refresh already in progress")

type Adblock struct {
	mu           sync.RWMutex
	refreshMu    sync.Mutex
	state        adblockState
	localDNSAddr string
	resolveReal  func(context.Context, string) (netip.Addr, error)
	logMu        sync.Mutex
	ring         [maxBlockedLogSize]BlockedEntry
	ringIdx      int
	ringLen      int
}

func NewAdblock() *Adblock {
	return &Adblock{}
}

// SetRealResolver configures a direct upstream resolver (DNSServer.ResolveRealIPv4)
// that bypasses Adblock, Hosts, and Fake-IP while keeping the public-IP SSRF allowlist.
func (a *Adblock) SetRealResolver(fn func(context.Context, string) (netip.Addr, error)) {
	a.mu.Lock()
	a.resolveReal = fn
	a.mu.Unlock()
}

// SetLocalDNSAddr configures the local ZTEPlus-Lite DNS listen address (e.g. "0.0.0.0:1055")
// so adblock feed refreshes prefer encrypted DoT resolution over stock /etc/resolv.conf
// (avoiding upstream Fake-IP 198.18.x.x collisions and ISP DNS hijacking while preserving
// the strict public-IP SSRF allowlist).
func (a *Adblock) SetLocalDNSAddr(listenDNS string) {
	port := extractPort(listenDNS, DefaultDNSPort)
	a.mu.Lock()
	a.localDNSAddr = net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	a.mu.Unlock()
}

func (a *Adblock) Reload(cfg Config, dataDir, runDir string) (int, string, error) {
	maxRules := cfg.MaxRules
	if maxRules <= 0 || maxRules > HardMaxRulesCap {
		maxRules = DefaultMaxRules
	}
	var (
		rules  []string
		source string
		err    error
	)
	if cfg.AdblockEnabled {
		rules, source, err = loadAdblockFeed(dataDir, runDir, maxRules)
		if err != nil {
			return 0, "", err
		}
	}
	a.mu.Lock()
	a.state = adblockState{
		enabled:   cfg.AdblockEnabled,
		rules:     rules,
		whitelist: normalizeDomainList(cfg.Whitelist),
		blacklist: normalizeDomainList(cfg.Blacklist),
		source:    source,
		loadedAt:  time.Now().Format(time.RFC3339),
	}
	a.mu.Unlock()
	return len(rules), source, nil
}

func (a *Adblock) SetListsOnly(enabled bool, whitelist, blacklist []string) {
	a.mu.Lock()
	a.state.enabled = enabled
	a.state.whitelist = normalizeDomainList(whitelist)
	a.state.blacklist = normalizeDomainList(blacklist)
	a.mu.Unlock()
}

func (a *Adblock) Stats() (rules int, source, loadedAt string) {
	a.mu.RLock()
	rules = len(a.state.rules)
	source = a.state.source
	loadedAt = a.state.loadedAt
	a.mu.RUnlock()
	return
}

// Match returns (blocked, reason). Precedence: whitelist > blacklist > adblock feed.
func (a *Adblock) Match(domain string) (bool, string) {
	d := strings.TrimSuffix(strings.ToLower(domain), ".")
	if d == "" {
		return false, ""
	}
	a.mu.RLock()
	st := a.state
	a.mu.RUnlock()

	if !st.enabled {
		return false, ""
	}
	if matchSuffixSorted(st.whitelist, d) {
		return false, "whitelist"
	}
	if matchSuffixSorted(st.blacklist, d) {
		return true, "blacklist"
	}
	if matchSuffixSorted(st.rules, d) {
		return true, "adblock"
	}
	return false, ""
}

func (a *Adblock) RecordBlocked(domain, qtype, client, reason string) {
	entry := BlockedEntry{
		Domain: domain,
		QType:  qtype,
		Client: client,
		Reason: reason,
		Time:   time.Now().Format("15:04:05"),
	}
	a.logMu.Lock()
	a.ring[a.ringIdx] = entry
	a.ringIdx = (a.ringIdx + 1) % maxBlockedLogSize
	if a.ringLen < maxBlockedLogSize {
		a.ringLen++
	}
	a.logMu.Unlock()
}

func (a *Adblock) RecentBlocked() []BlockedEntry {
	a.logMu.Lock()
	defer a.logMu.Unlock()
	out := make([]BlockedEntry, 0, a.ringLen)
	for i := 0; i < a.ringLen; i++ {
		idx := (a.ringIdx - 1 - i + maxBlockedLogSize) % maxBlockedLogSize
		out = append(out, a.ring[idx])
	}
	return out
}

func matchSuffixSorted(sorted []string, domain string) bool {
	if len(sorted) == 0 {
		return false
	}
	cur := domain
	for {
		lo, hi := 0, len(sorted)
		for lo < hi {
			mid := int(uint(lo+hi) >> 1)
			if sorted[mid] < cur {
				lo = mid + 1
			} else {
				hi = mid
			}
		}
		if lo < len(sorted) && sorted[lo] == cur {
			return true
		}
		dot := strings.IndexByte(cur, '.')
		if dot < 0 || dot+1 >= len(cur) {
			return false
		}
		cur = cur[dot+1:]
	}
}

func readFileMaybeGzip(path string, isGzip bool, maxBytes int) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	raw, err := io.ReadAll(io.LimitReader(f, int64(maxBytes)+1))
	_ = f.Close()
	if err != nil || len(raw) == 0 {
		return nil, err
	}
	if len(raw) > maxBytes {
		return nil, errors.New("file exceeds limit")
	}
	if isGzip {
		return gunzipBytes(raw, maxBytes)
	}
	return raw, nil
}

func loadAdblockFeed(dataDir, runDir string, maxRules int) ([]string, string, error) {
	candidates := []struct {
		path   string
		source string
		gzip   bool
	}{
		{filepath.Join(runDir, "ads-live.txt"), "ram:ads-live.txt", false},
		{filepath.Join(dataDir, "ads.txt.gz"), "flash:ads.txt.gz", true},
		{filepath.Join(dataDir, "ads.txt"), "flash:ads.txt", false},
	}
	for _, c := range candidates {
		st, err := os.Stat(c.path)
		if err != nil || st.IsDir() || st.Size() == 0 {
			continue
		}
		data, err := readFileMaybeGzip(c.path, c.gzip, maxFeedBytes)
		if err != nil {
			if c.gzip {
				return nil, "", errors.New("gunzip " + c.path + ": " + err.Error())
			}
			continue
		}
		rules, perr := parseAdblockStream(bytes.NewReader(data), maxRules)
		if perr != nil {
			return nil, "", perr
		}
		if len(rules) > 0 {
			return rules, c.source, nil
		}
	}
	return nil, "none", nil
}

func parseAdblockStream(r io.Reader, maxRules int) ([]string, error) {
	if maxRules <= 0 || maxRules > HardMaxRulesCap {
		maxRules = DefaultMaxRules
	}
	br := bufio.NewReaderSize(r, 4096)
	rules := make([]string, 0, 1024)
	for {
		line, skipped, err := readAdblockLine(br, 4096)
		if err != nil {
			if err == io.EOF {
				break
			}
			return nil, err
		}
		if skipped {
			continue
		}
		d, ok := parseDomainLine(line, "adblock")
		if !ok {
			continue
		}
		rules = append(rules, d)
		if len(rules) >= maxRules {
			break
		}
	}
	if len(rules) == 0 {
		return nil, nil
	}
	sortStrings(rules)
	n := 1
	for i := 1; i < len(rules); i++ {
		if rules[i] != rules[n-1] {
			rules[n] = rules[i]
			n++
		}
	}
	return rules[:n], nil
}

func writeDomainListFile(path, tmpPrefix string, rules []string) error {
	var buf bytes.Buffer
	for _, r := range rules {
		buf.WriteString(r)
		buf.WriteByte('\n')
	}
	return writeFileAtomic(path, tmpPrefix, buf.Bytes())
}

func parseDomainLine(line, mode string) (string, bool) {
	// Reject cosmetic/element-hiding rules BEFORE any '#' comment stripping
	// so rules like "youtube.com##ytd-ad" are never truncated into "youtube.com".
	if strings.Contains(line, "##") || strings.Contains(line, "#@#") ||
		strings.Contains(line, "#?#") || strings.Contains(line, "#$#") ||
		strings.Contains(line, "#%#") {
		return "", false
	}
	// Strip '#' comment only when at start of line or preceded by whitespace.
	for i := 0; i < len(line); i++ {
		if line[i] == '#' && (i == 0 || line[i-1] == ' ' || line[i-1] == '\t') {
			line = line[:i]
			break
		}
	}
	s := strings.TrimSpace(line)
	if s == "" || s[0] == '!' || strings.HasPrefix(s, "@@") || s[0] == '/' || s[0] == '[' {
		return "", false
	}
	// Strip AdBlock/AdGuard domain anchor syntax: ||domain^ or ||domain^$important
	if strings.HasPrefix(s, "||") {
		s = s[2:]
		if idx := strings.IndexByte(s, '^'); idx >= 0 {
			rest := s[idx+1:]
			if rest != "" && rest != "$important" && rest != "$all" {
				return "", false
			}
			s = s[:idx]
		} else if strings.ContainsAny(s, "/$*:") {
			return "", false
		}
	} else {
		// Standard domain-list text rule prefixes (optional trailing action).
		rulePrefixed := false
		for _, pfx := range [...]string{"DOMAIN-SUFFIX,", "DOMAIN,", "domain:", "full:"} {
			if strings.HasPrefix(s, pfx) {
				s = s[len(pfx):]
				rulePrefixed = true
				break
			}
		}
		if rulePrefixed {
			if dom, rest, ok := strings.Cut(s, ","); ok {
				act := strings.ToUpper(strings.TrimSpace(rest))
				switch act {
				case "", "REJECT":
				case "PROXY":
					if mode == "adblock" {
						return "", false
					}
				default:
					return "", false
				}
				s = dom
			}
			s = strings.TrimSpace(s)
		}
		// Wildcard .list domain prefixes: +.example.com, *.example.com, .example.com.
		switch {
		case strings.HasPrefix(s, "+."), strings.HasPrefix(s, "*."):
			s = s[2:]
		case strings.HasPrefix(s, "."):
			s = s[1:]
		}
		if !rulePrefixed {
			// Hosts format: 0.0.0.0 domain  OR  127.0.0.1 domain
			fields := strings.Fields(s)
			if len(fields) >= 2 && (fields[0] == "0.0.0.0" || fields[0] == "127.0.0.1" || fields[0] == "::" || fields[0] == "::1") {
				s = fields[1]
			} else if len(fields) != 1 {
				return "", false
			}
		}
	}
	if strings.ContainsAny(s, "/*$:?|@[]") {
		return "", false
	}
	d, ok := normalizeDomain(s)
	if !ok {
		return "", false
	}
	// Never allow blocking localhost / local domains from external feeds.
	if d == "localhost" || d == "localhost.localdomain" || d == "local" || d == "broadcasthost" ||
		strings.HasSuffix(d, ".localhost") || !strings.ContainsRune(d, '.') {
		return "", false
	}
	return d, true
}

func normalizeDomain(raw string) (string, bool) {
	s := strings.TrimSuffix(strings.TrimSpace(strings.ToLower(raw)), ".")
	if len(s) == 0 || len(s) > 253 {
		return "", false
	}
	if _, err := netip.ParseAddr(s); err == nil {
		return "", false
	}
	labels := strings.Split(s, ".")
	for _, lbl := range labels {
		if len(lbl) == 0 || len(lbl) > 63 {
			return "", false
		}
		if lbl[0] == '-' || lbl[len(lbl)-1] == '-' {
			return "", false
		}
		for i := 0; i < len(lbl); i++ {
			c := lbl[i]
			ok := (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_'
			if !ok {
				return "", false
			}
		}
	}
	return s, true
}

// LoadCAPool loads custom Root CAs from runDir/dataDir (supports plain PEM or gzipped PEM).
func LoadCAPool(dataDir, runDir string) (*x509.CertPool, bool) {
	candidates := []struct {
		path string
		gzip bool
	}{
		{filepath.Join(runDir, "ca-certificates.crt"), false},
		{filepath.Join(dataDir, "ca-certificates.crt"), false},
		{filepath.Join(dataDir, "ca-certificates.crt.gz"), true},
		{"/etc/ssl/certs/ca-certificates.crt", false},
		{"/etc/ssl/cert.pem", false},
	}
	for _, c := range candidates {
		pemData, err := readFileMaybeGzip(c.path, c.gzip, 2<<20)
		if err != nil || len(pemData) == 0 {
			continue
		}
		pool := x509.NewCertPool()
		if pool.AppendCertsFromPEM(pemData) {
			return pool, true
		}
	}
	return nil, false
}

// RefreshFromURL downloads an adblock list strictly into RAM (runDir/ads-live.txt).
// Streams body via tmpfs (.feed.raw / .feed.dec) to keep peak heap tiny on 256 MiB routers.
func (a *Adblock) RefreshFromURL(ctx context.Context, rawURL string, cfg Config, runDir string, caPool *x509.CertPool) (int, int, error) {
	a.mu.RLock()
	localDNS := a.localDNSAddr
	realFn := a.resolveReal
	a.mu.RUnlock()
	resFn := func(rctx context.Context, host string) (netip.Addr, error) {
		return resolveSafeIPWithReal(rctx, host, realFn, localDNS)
	}
	return a.refreshFromURLWith(ctx, rawURL, cfg, runDir, caPool, resFn, nil)
}

func (a *Adblock) refreshFromURLWith(
	ctx context.Context,
	rawURL string,
	cfg Config,
	runDir string,
	caPool *x509.CertPool,
	resolveFn func(context.Context, string) (netip.Addr, error),
	dialFn func(context.Context, string, string) (net.Conn, error),
) (int, int, error) {
	if !a.refreshMu.TryLock() {
		return 0, 0, errRefreshInProgress
	}
	defer a.refreshMu.Unlock()

	rawURL = strings.TrimSpace(rawURL)
	if rawURL == "" {
		return 0, 0, errors.New("adblock_url is empty")
	}
	if err := os.MkdirAll(runDir, 0o700); err != nil {
		return 0, 0, err
	}
	rctx, cancel := context.WithTimeout(ctx, feedTimeout)
	defer cancel()

	rawPath := filepath.Join(runDir, ".feed.raw")
	decPath := filepath.Join(runDir, ".feed.dec")
	defer os.Remove(rawPath)
	defer os.Remove(decPath)

	isGzip, rawBytes, err := fetchFeedURLToFile(rctx, rawURL, caPool, 4, rawPath, resolveFn, dialFn)
	if err != nil {
		return 0, 0, formatLiteFeedError(err)
	}
	parsePath := rawPath
	feedBytes := int(rawBytes)
	if isGzip {
		rf, oerr := os.Open(rawPath)
		if oerr != nil {
			return 0, 0, oerr
		}
		df, cerr := os.OpenFile(decPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
		if cerr != nil {
			_ = rf.Close()
			return 0, 0, cerr
		}
		decN, gerr := gunzipStream(rf, df, maxFeedBytes)
		_ = rf.Close()
		closeErr := df.Close()
		_ = os.Remove(rawPath)
		if gerr != nil {
			return 0, 0, errors.New("invalid gzip response: " + gerr.Error())
		}
		if closeErr != nil {
			return 0, 0, closeErr
		}
		parsePath = decPath
		feedBytes = decN
	}

	maxRules := cfg.MaxRules
	if maxRules <= 0 || maxRules > HardMaxRulesCap {
		maxRules = DefaultMaxRules
	}
	pf, err := os.Open(parsePath)
	if err != nil {
		return 0, feedBytes, err
	}
	rules, err := parseAdblockStream(pf, maxRules)
	_ = pf.Close()
	_ = os.Remove(parsePath)
	if err != nil {
		return 0, 0, errors.New("parse feed: " + err.Error())
	}
	if len(rules) == 0 {
		return 0, feedBytes, errors.New("feed contained zero valid domain rules")
	}

	// Store normalized domain list in tmpfs only (NEVER flash).
	if err := writeDomainListFile(filepath.Join(runDir, "ads-live.txt"), ".ads-live.tmp.", rules); err != nil {
		return 0, feedBytes, err
	}
	a.mu.Lock()
	a.state = adblockState{
		enabled:   cfg.AdblockEnabled,
		rules:     rules,
		whitelist: normalizeDomainList(cfg.Whitelist),
		blacklist: normalizeDomainList(cfg.Blacklist),
		source:    "ram:ads-live.txt",
		loadedAt:  time.Now().Format(time.RFC3339),
	}
	a.mu.Unlock()
	return len(rules), feedBytes, nil
}

func formatLiteFeedError(err error) error {
	if err == nil {
		return nil
	}
	raw := err.Error()
	low := strings.ToLower(raw)
	// Preserve explicit SSRF / URL validation errors verbatim.
	if strings.Contains(low, "blocked ") || strings.Contains(low, "malformed url") ||
		strings.Contains(low, "only http://") || strings.Contains(low, "too many redirects") ||
		strings.Contains(low, "downgrade") {
		return err
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) || strings.Contains(low, "resolve failed") || strings.Contains(low, "no such host") {
		return errors.New("域名解析失败（请检查联网与 DNS）：" + raw)
	}
	var (
		unkAuth x509.UnknownAuthorityError
		certInv x509.CertificateInvalidError
		hostErr x509.HostnameError
		recErr  tls.RecordHeaderError
	)
	if errors.As(err, &unkAuth) || errors.As(err, &certInv) || errors.As(err, &hostErr) || errors.As(err, &recErr) ||
		strings.Contains(low, "x509:") || strings.Contains(low, "tls:") || strings.Contains(low, "certificate") {
		return errors.New("HTTPS 证书或握手失败（请检查路由器时间）：" + raw)
	}
	var netErr net.Error
	if errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &netErr) && netErr.Timeout()) || strings.Contains(low, "timeout") {
		return errors.New("连接或响应超时（请检查联网或更换镜像源）：" + raw)
	}
	if errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.ECONNREFUSED) ||
		errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) ||
		strings.Contains(low, "connection reset") || strings.Contains(low, "connection refused") {
		return errors.New("连接被重置或拒绝（请检查联网或更换镜像源）：" + raw)
	}
	if strings.Contains(raw, "HTTP ") {
		return errors.New("源站返回异常状态：" + raw)
	}
	return err
}

type parsedURL struct {
	scheme string
	host   string // hostname without port/brackets
	port   string
	target string // path + optional ?query
}

func parseHTTPURL(raw string) (parsedURL, error) {
	var u parsedURL
	switch {
	case strings.HasPrefix(raw, "https://"):
		u.scheme = "https"
		u.port = "443"
		raw = raw[8:]
	case strings.HasPrefix(raw, "http://"):
		u.scheme = "http"
		u.port = "80"
		raw = raw[7:]
	default:
		return u, errors.New("only http:// and https:// URLs are allowed")
	}
	if raw == "" {
		return u, errors.New("malformed URL")
	}
	for i := 0; i < len(raw); i++ {
		if raw[i] < 0x20 || raw[i] == 0x7f || raw[i] == ' ' {
			return u, errors.New("malformed URL")
		}
	}
	// Split authority and path/query.
	slash := strings.IndexAny(raw, "/?#")
	auth := raw
	if slash >= 0 {
		auth = raw[:slash]
		rest := raw[slash:]
		if hash := strings.IndexByte(rest, '#'); hash >= 0 {
			rest = rest[:hash]
		}
		if rest == "" || rest[0] == '?' {
			rest = "/" + rest
		}
		u.target = rest
	} else {
		u.target = "/"
	}
	if strings.ContainsRune(auth, '@') {
		return u, errors.New("userinfo not allowed in URL")
	}
	if strings.HasPrefix(auth, "[") {
		end := strings.IndexByte(auth, ']')
		if end < 0 {
			return u, errors.New("unclosed IPv6 host")
		}
		u.host = auth[1:end]
		if end+1 < len(auth) {
			if auth[end+1] != ':' {
				return u, errors.New("invalid IPv6 port syntax")
			}
			u.port = auth[end+2:]
		}
	} else if col := strings.LastIndexByte(auth, ':'); col >= 0 {
		u.host = auth[:col]
		u.port = auth[col+1:]
	} else {
		u.host = auth
	}
	if u.host == "" {
		return u, errors.New("empty host")
	}
	p, err := strconv.Atoi(u.port)
	if err != nil || p < 1 || p > 65535 {
		return u, errors.New("invalid port")
	}
	return u, nil
}

func isBlockedSSRFAddr(addr netip.Addr) bool {
	if !addr.IsValid() || addr.Zone() != "" {
		return true
	}
	addr = addr.Unmap()
	if addr.IsLoopback() || addr.IsPrivate() ||
		addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() ||
		addr.IsMulticast() || addr.IsUnspecified() || addr.IsInterfaceLocalMulticast() {
		return true
	}
	if addr.Is4() {
		b := addr.As4()
		switch {
		case b[0] == 0: // 0.0.0.0/8
			return true
		case b[0] == 100 && b[1]&0xc0 == 64: // 100.64.0.0/10 CGNAT
			return true
		case b[0] == 192 && b[1] == 0 && b[2] == 0: // 192.0.0.0/24 IETF protocol assignments
			return true
		case b[0] == 192 && b[1] == 0 && b[2] == 2: // 192.0.2.0/24 TEST-NET-1
			return true
		case b[0] == 198 && b[1]&0xfe == 18: // 198.18.0.0/15 benchmarking
			return true
		case b[0] == 198 && b[1] == 51 && b[2] == 100: // 198.51.100.0/24 TEST-NET-2
			return true
		case b[0] == 203 && b[1] == 0 && b[2] == 113: // 203.0.113.0/24 TEST-NET-3
			return true
		case b[0] >= 224: // 224.0.0.0/4 multicast + 240.0.0.0/4 reserved/broadcast
			return true
		}
		return false
	}
	if !addr.Is6() {
		return true
	}
	b := addr.As16()
	// Allowlist only global unicast 2000::/3 (blocks ::/128, ::1, 64:ff9b::/96, 100::/64, fc00::/7, fe80::/10, fec0::/10, ff00::/8).
	if b[0]&0xe0 != 0x20 {
		return true
	}
	// Exclude special-purpose prefixes inside 2000::/3:
	// 2001::/32 (Teredo), 2001:2::/48 (benchmarking), 2001:db8::/32 (docs), 2002::/16 (6to4).
	if b[0] == 0x20 && b[1] == 0x01 {
		if b[2] == 0x00 && b[3] == 0x00 {
			return true
		}
		if b[2] == 0x00 && b[3] == 0x02 && b[4] == 0x00 && b[5] == 0x00 {
			return true
		}
		if b[2] == 0x0d && b[3] == 0xb8 {
			return true
		}
	}
	return b[0] == 0x20 && b[1] == 0x02
}

func resolveSafeIP(ctx context.Context, host string) (netip.Addr, error) {
	return resolveSafeIPWithLocal(ctx, host, "")
}

func resolveSafeIPWithReal(ctx context.Context, host string, resolveReal func(context.Context, string) (netip.Addr, error), localDNSAddr string) (netip.Addr, error) {
	if resolveReal == nil {
		return resolveSafeIPWithLocal(ctx, host, localDNSAddr)
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		if isBlockedSSRFAddr(addr) {
			return netip.Addr{}, errors.New("blocked non-public IP " + addr.String())
		}
		return addr.Unmap(), nil
	}
	low := strings.TrimSuffix(strings.ToLower(host), ".")
	if low == "localhost" || strings.HasSuffix(low, ".localhost") || low == "local" || strings.HasSuffix(low, ".local") {
		return netip.Addr{}, errors.New("blocked local host " + host)
	}
	ip, err := resolveReal(ctx, host)
	if err != nil {
		return netip.Addr{}, err
	}
	if isBlockedSSRFAddr(ip) {
		return netip.Addr{}, errors.New("blocked resolved non-public IP " + ip.String())
	}
	return ip.Unmap(), nil
}

func resolveSafeIPWithLocal(ctx context.Context, host, localDNSAddr string) (netip.Addr, error) {
	if addr, err := netip.ParseAddr(host); err == nil {
		if isBlockedSSRFAddr(addr) {
			return netip.Addr{}, errors.New("blocked non-public IP " + addr.String())
		}
		return addr.Unmap(), nil
	}
	low := strings.TrimSuffix(strings.ToLower(host), ".")
	if low == "localhost" || strings.HasSuffix(low, ".localhost") || low == "local" || strings.HasSuffix(low, ".local") {
		return netip.Addr{}, errors.New("blocked local host " + host)
	}
	if localDNSAddr != "" {
		localRes := &net.Resolver{
			PreferGo: true,
			Dial: func(dctx context.Context, network, _ string) (net.Conn, error) {
				d := net.Dialer{Timeout: 3 * time.Second}
				return d.DialContext(dctx, network, localDNSAddr)
			},
		}
		if ips, err := localRes.LookupNetIP(ctx, "ip4", host); err == nil && len(ips) > 0 {
			allSafe := true
			for _, ip := range ips {
				if isBlockedSSRFAddr(ip) {
					allSafe = false
					break
				}
			}
			if allSafe {
				return ips[0].Unmap(), nil
			}
		}
	}
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil || len(ips) == 0 {
		return netip.Addr{}, errors.New("resolve failed: " + host)
	}
	// Reject if ANY resolved address is private/loopback/Fake-IP.
	for _, ip := range ips {
		if isBlockedSSRFAddr(ip) {
			return netip.Addr{}, errors.New("blocked resolved non-public IP " + ip.String())
		}
	}
	// Prefer IPv4 on legacy routers where IPv6 WAN may be absent.
	for _, ip := range ips {
		if ip.Unmap().Is4() {
			return ip.Unmap(), nil
		}
	}
	return ips[0].Unmap(), nil
}

func closeOnCancel(ctx context.Context, c net.Conn) func() {
	if ctx.Done() == nil {
		return func() {}
	}
	done := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			_ = c.Close()
		case <-done:
		}
	}()
	return func() { close(done) }
}

func fetchFeedURLToFile(
	ctx context.Context,
	rawURL string,
	caPool *x509.CertPool,
	redirectsLeft int,
	rawPath string,
	resolveFn func(context.Context, string) (netip.Addr, error),
	dialFn func(context.Context, string, string) (net.Conn, error),
) (bool, int64, error) {
	outFile, err := os.OpenFile(rawPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return false, 0, err
	}
	isGZ, n, err := fetchURLToWriter(ctx, rawURL, "ZTEPlus-Lite/"+Version, int64(maxFeedBytes), caPool, redirectsLeft, outFile, resolveFn, dialFn)
	closeErr := outFile.Close()
	if err != nil {
		return false, 0, err
	}
	if closeErr != nil {
		return false, 0, closeErr
	}
	return isGZ, n, nil
}

func fetchURLToWriter(
	ctx context.Context,
	rawURL string,
	userAgent string,
	maxBytes int64,
	caPool *x509.CertPool,
	redirectsLeft int,
	dst io.Writer,
	resolveFn func(context.Context, string) (netip.Addr, error),
	dialFn func(context.Context, string, string) (net.Conn, error),
) (bool, int64, error) {
	if resolveFn == nil {
		resolveFn = resolveSafeIP
	}
	if dialFn == nil {
		dialer := net.Dialer{Timeout: 5 * time.Second}
		dialFn = dialer.DialContext
	}
	for {
		u, err := parseHTTPURL(rawURL)
		if err != nil {
			return false, 0, err
		}
		ip, err := resolveFn(ctx, u.host)
		if err != nil {
			return false, 0, err
		}
		dialTarget := net.JoinHostPort(ip.String(), u.port)
		rawConn, err := dialFn(ctx, "tcp", dialTarget)
		if err != nil {
			return false, 0, errors.New("connect " + u.host + ": " + err.Error())
		}
		stopWatch := closeOnCancel(ctx, rawConn)
		conn := rawConn
		if u.scheme == "https" {
			tlsCfg := &tls.Config{
				ServerName: u.host,
				MinVersion: tls.VersionTLS12,
				RootCAs:    caPool,
				Time:       clampedNow,
			}
			tconn := tls.Client(rawConn, tlsCfg)
			if dl, ok := ctx.Deadline(); ok {
				_ = tconn.SetDeadline(dl)
			}
			if err := tconn.HandshakeContext(ctx); err != nil {
				stopWatch()
				_ = rawConn.Close()
				if ctx.Err() != nil {
					return false, 0, ctx.Err()
				}
				return false, 0, errors.New("tls handshake " + u.host + ": " + err.Error())
			}
			conn = tconn
		}
		if dl, ok := ctx.Deadline(); ok {
			_ = conn.SetDeadline(dl)
		} else {
			_ = conn.SetDeadline(time.Now().Add(feedTimeout))
		}

		hostHeader := u.host
		if (u.scheme == "https" && u.port != "443") || (u.scheme == "http" && u.port != "80") {
			hostHeader = net.JoinHostPort(u.host, u.port)
		}
		req := "GET " + u.target + " HTTP/1.1\r\n" +
			"Host: " + hostHeader + "\r\n" +
			"User-Agent: " + userAgent + "\r\n" +
			"Accept-Encoding: gzip\r\n" +
			"Connection: close\r\n\r\n"
		if _, err := io.WriteString(conn, req); err != nil {
			stopWatch()
			_ = conn.Close()
			if ctx.Err() != nil {
				return false, 0, ctx.Err()
			}
			return false, 0, err
		}
		br := bufio.NewReaderSize(conn, 8192)
		status, headers, err := readHTTPHeaders(br)
		if err != nil {
			stopWatch()
			_ = conn.Close()
			if ctx.Err() != nil {
				return false, 0, ctx.Err()
			}
			return false, 0, err
		}
		if status >= 300 && status < 400 && redirectsLeft > 0 {
			stopWatch()
			_ = conn.Close()
			nextURL, rerr := nextRedirectURL(u, hostHeader, headers["location"])
			if rerr != nil {
				return false, 0, rerr
			}
			rawURL = nextURL
			redirectsLeft--
			continue
		}
		if status != 200 {
			stopWatch()
			_ = conn.Close()
			return false, 0, errors.New("HTTP " + strconv.Itoa(status) + " fetching feed")
		}
		n, bodyErr := copyHTTPBodyToWriter(br, headers, dst, maxBytes)
		stopWatch()
		_ = conn.Close()
		if bodyErr != nil {
			if ctx.Err() != nil {
				return false, 0, ctx.Err()
			}
			return false, 0, bodyErr
		}
		return strings.EqualFold(headers["content-encoding"], "gzip"), n, nil
	}
}

func nextRedirectURL(base parsedURL, hostHeader, rawLoc string) (string, error) {
	loc := strings.TrimSpace(rawLoc)
	if loc == "" {
		return "", errors.New("redirect without Location")
	}
	var nextURL string
	switch {
	case strings.HasPrefix(loc, "//"):
		nextURL = base.scheme + ":" + loc
	case strings.HasPrefix(loc, "/"):
		nextURL = base.scheme + "://" + hostHeader + loc
	case strings.Contains(loc, "://"):
		nextURL = loc
	default:
		path := base.target
		if q := strings.IndexByte(path, '?'); q >= 0 {
			path = path[:q]
		}
		if strings.HasPrefix(loc, "?") {
			nextURL = base.scheme + "://" + hostHeader + path + loc
		} else {
			if slash := strings.LastIndexByte(path, '/'); slash >= 0 {
				path = path[:slash+1]
			} else {
				path = "/"
			}
			nextURL = base.scheme + "://" + hostHeader + path + loc
		}
	}
	if base.scheme == "https" && strings.HasPrefix(strings.ToLower(nextURL), "http://") {
		return "", errors.New("refusing HTTPS to HTTP redirect downgrade")
	}
	if _, err := parseHTTPURL(nextURL); err != nil {
		return "", err
	}
	return nextURL, nil
}

func readHTTPHeaders(br *bufio.Reader) (int, map[string]string, error) {
	statusLine, err := readLimitedLine(br, 4096)
	if err != nil {
		return 0, nil, err
	}
	parts := strings.SplitN(statusLine, " ", 3)
	if len(parts) < 2 || !strings.HasPrefix(parts[0], "HTTP/1.") {
		return 0, nil, errors.New("invalid HTTP status line")
	}
	status, err := strconv.Atoi(parts[1])
	if err != nil {
		return 0, nil, errors.New("invalid HTTP status code")
	}
	headers := make(map[string]string)
	endOfHeaders := false
	for i := 0; i <= 64; i++ {
		line, err := readLimitedLine(br, 4096)
		if err != nil {
			return 0, nil, err
		}
		if line == "" {
			endOfHeaders = true
			break
		}
		if i == 64 {
			return 0, nil, errors.New("too many headers")
		}
		col := strings.IndexByte(line, ':')
		if col <= 0 {
			continue
		}
		k := strings.ToLower(strings.TrimSpace(line[:col]))
		v := strings.TrimSpace(line[col+1:])
		headers[k] = v
	}
	if !endOfHeaders {
		return 0, nil, errors.New("too many headers")
	}
	return status, headers, nil
}

func copyHTTPBodyToWriter(br *bufio.Reader, headers map[string]string, dst io.Writer, maxBytes int64) (int64, error) {
	if strings.Contains(strings.ToLower(headers["transfer-encoding"]), "chunked") {
		return readChunkedToWriter(br, dst, maxBytes)
	}
	if clStr := headers["content-length"]; clStr != "" {
		cl, cerr := strconv.ParseInt(clStr, 10, 64)
		if cerr != nil || cl < 0 || cl > maxBytes {
			return 0, errors.New("response too large or bad content-length")
		}
		return io.CopyN(dst, br, cl)
	}
	n, err := io.Copy(dst, io.LimitReader(br, maxBytes+1))
	if err != nil {
		return n, err
	}
	if n > maxBytes {
		return n, errors.New("response exceeds size limit")
	}
	return n, nil
}

func readHTTPClientResponse(br *bufio.Reader, maxBytes int64) (int, map[string]string, []byte, error) {
	status, headers, err := readHTTPHeaders(br)
	if err != nil {
		return 0, nil, nil, err
	}
	var buf bytes.Buffer
	if _, err := copyHTTPBodyToWriter(br, headers, &buf, maxBytes); err != nil {
		return status, headers, nil, err
	}
	raw := buf.Bytes()
	if strings.EqualFold(headers["content-encoding"], "gzip") {
		dec, gerr := gunzipBytes(raw, int(maxBytes))
		if gerr != nil {
			return status, headers, nil, errors.New("invalid gzip response: " + gerr.Error())
		}
		return status, headers, dec, nil
	}
	return status, headers, raw, nil
}

func readChunkedToWriter(br *bufio.Reader, dst io.Writer, maxBytes int64) (int64, error) {
	var written int64
	var scratch [8192]byte
	for {
		line, err := readLimitedLine(br, 1024)
		if err != nil {
			return written, err
		}
		if sc := strings.IndexByte(line, ';'); sc >= 0 {
			line = line[:sc]
		}
		n, err := strconv.ParseInt(strings.TrimSpace(line), 16, 64)
		if err != nil || n < 0 {
			return written, errors.New("invalid chunk size")
		}
		if n == 0 {
			for i := 0; i < 32; i++ {
				tr, terr := readLimitedLine(br, 1024)
				if terr != nil {
					if terr == io.EOF {
						return written, nil
					}
					return written, terr
				}
				if tr == "" {
					return written, nil
				}
			}
			return written, errors.New("too many chunk trailers")
		}
		if written+n > maxBytes {
			return written, errors.New("chunked response exceeds size limit")
		}
		rem := n
		for rem > 0 {
			step := int64(len(scratch))
			if rem < step {
				step = rem
			}
			nr, rerr := br.Read(scratch[:step])
			if nr > 0 {
				if _, werr := dst.Write(scratch[:nr]); werr != nil {
					return written, werr
				}
				written += int64(nr)
				rem -= int64(nr)
			}
			if rerr != nil {
				return written, rerr
			}
		}
		// Trailing CRLF after chunk payload.
		tail, err := readLimitedLine(br, 16)
		if err != nil {
			return written, err
		}
		if tail != "" {
			return written, errors.New("malformed chunk terminator")
		}
	}
}

func readLineBounded(br *bufio.Reader, limit int, drain bool) (string, bool, error) {
	var buf []byte
	skipped := false
	for {
		frag, isPrefix, err := br.ReadLine()
		if err != nil {
			if err == io.EOF && len(buf) > 0 && !skipped {
				return string(buf), false, nil
			}
			return "", skipped, err
		}
		if !skipped {
			if len(buf)+len(frag) > limit {
				if !drain {
					return "", false, errors.New("HTTP line too long")
				}
				skipped = true
				buf = nil
			} else {
				buf = append(buf, frag...)
			}
		}
		if !isPrefix {
			if skipped {
				return "", true, nil
			}
			return string(buf), false, nil
		}
	}
}

func readAdblockLine(br *bufio.Reader, limit int) (string, bool, error) {
	return readLineBounded(br, limit, true)
}

func readLimitedLine(br *bufio.Reader, limit int) (string, error) {
	line, _, err := readLineBounded(br, limit, false)
	return line, err
}
