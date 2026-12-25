package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	dnsHeaderLen = 12
	dnsTypeA     = 1
	dnsTypeAAAA  = 28
	dnsTypeOPT   = 41
	dnsTypeSVCB  = 64
	dnsTypeHTTPS = 65
	dnsClassIN   = 1

	dnsRcodeOK       = 0
	dnsRcodeFormErr  = 1
	dnsRcodeServFail = 2
	dnsRcodeNXDomain = 3

	dnsMinCacheTTL     = 30 * time.Second
	dnsMaxCacheTTL     = 1800 * time.Second
	dnsUDPFallbackTTL  = 30 * time.Second
	dnsLocalTTL        = uint32(60)
	dnsDialTimeout     = 3 * time.Second
	dnsQueryTimeout    = 3 * time.Second
	dotBackoffDur      = 30 * time.Second
	maxDNSPacketLen    = 4096
	maxCacheEntryBytes = 4096
	cacheEvictSample   = 32
	maxIdleDoTPerHost  = 3

	upstreamProtoUDP uint8 = iota
	upstreamProtoDoT
	upstreamProtoDoH
)

var maxCacheBytes = maxCacheBytesFor(runtime.GOARCH)

var bootTime = time.Now()

func monoNowNano() int64 {
	return int64(time.Since(bootTime))
}

type UpstreamTarget struct {
	Addr    string // host:port
	TLS     bool
	SNI     string
	DoH     bool
	DoHHost string
	DoHPath string
}

type UpstreamPresetInfo struct {
	ID      string `json:"id"`
	Label   string `json:"label"`
	Primary string `json:"primary"`
}

var BuiltinUpstreamPresets = []UpstreamPresetInfo{
	{ID: "alidns-dot", Label: "AliDNS DoT (223.5.5.5:853 · 推荐)", Primary: "223.5.5.5:853#dns.alidns.com"},
	{ID: "dnspod-dot", Label: "DNSPod DoT (1.12.12.12:853)", Primary: "1.12.12.12:853#dot.pub"},
	{ID: "alidns-doh", Label: "AliDNS DoH (223.5.5.5:443 · HTTPS)", Primary: "https://223.5.5.5/dns-query#dns.alidns.com"},
	{ID: "dnspod-doh", Label: "DNSPod DoH (1.12.12.12:443 · HTTPS)", Primary: "https://1.12.12.12/dns-query#doh.pub"},
	{ID: "alidns-udp", Label: "AliDNS UDP (223.5.5.5:53 · 明文)", Primary: "223.5.5.5:53"},
	{ID: "custom", Label: "自定义上游 (DoT/DoH/UDP)", Primary: ""},
}

func resolveUpstreams(cfg Config) (primary []UpstreamTarget, udpFallback []UpstreamTarget) {
	switch cfg.UpstreamPreset {
	case "dnspod-dot":
		primary = []UpstreamTarget{
			{Addr: "1.12.12.12:853", TLS: true, SNI: "dot.pub"},
			{Addr: "120.53.53.53:853", TLS: true, SNI: "dot.pub"},
		}
		if cfg.AllowUDPFallbk {
			udpFallback = []UpstreamTarget{
				{Addr: "1.12.12.12:53"},
				{Addr: "120.53.53.53:53"},
			}
		}
	case "alidns-doh":
		primary = []UpstreamTarget{
			{Addr: "223.5.5.5:443", TLS: true, SNI: "dns.alidns.com", DoH: true, DoHHost: "dns.alidns.com", DoHPath: "/dns-query"},
			{Addr: "223.6.6.6:443", TLS: true, SNI: "dns.alidns.com", DoH: true, DoHHost: "dns.alidns.com", DoHPath: "/dns-query"},
		}
		if cfg.AllowUDPFallbk {
			udpFallback = []UpstreamTarget{
				{Addr: "223.5.5.5:53"},
				{Addr: "223.6.6.6:53"},
			}
		}
	case "dnspod-doh":
		primary = []UpstreamTarget{
			{Addr: "1.12.12.12:443", TLS: true, SNI: "doh.pub", DoH: true, DoHHost: "doh.pub", DoHPath: "/dns-query"},
			{Addr: "120.53.53.53:443", TLS: true, SNI: "doh.pub", DoH: true, DoHHost: "doh.pub", DoHPath: "/dns-query"},
		}
		if cfg.AllowUDPFallbk {
			udpFallback = []UpstreamTarget{
				{Addr: "1.12.12.12:53"},
				{Addr: "120.53.53.53:53"},
			}
		}
	case "alidns-udp":
		primary = []UpstreamTarget{
			{Addr: "223.5.5.5:53"},
			{Addr: "223.6.6.6:53"},
		}
	case "custom":
		parsed, err := parseCustomUpstreams(cfg.CustomUpstream)
		if err == nil && len(parsed) > 0 {
			primary = parsed
			if cfg.AllowUDPFallbk {
				for _, u := range parsed {
					if u.TLS {
						if host, _, serr := net.SplitHostPort(u.Addr); serr == nil {
							udpFallback = append(udpFallback, UpstreamTarget{Addr: net.JoinHostPort(host, "53")})
						}
					}
				}
			}
			return
		}
		// Fallback safely to AliDNS UDP if custom somehow empty
		primary = []UpstreamTarget{{Addr: "223.5.5.5:53"}, {Addr: "223.6.6.6:53"}}
	default: // alidns-dot
		primary = []UpstreamTarget{
			{Addr: "223.5.5.5:853", TLS: true, SNI: "dns.alidns.com"},
			{Addr: "223.6.6.6:853", TLS: true, SNI: "dns.alidns.com"},
		}
		if cfg.AllowUDPFallbk {
			udpFallback = []UpstreamTarget{
				{Addr: "223.5.5.5:53"},
				{Addr: "223.6.6.6:53"},
			}
		}
	}
	return
}

func validateUpstreamHost(host string) error {
	if addr, err := netip.ParseAddr(host); err == nil {
		ip := addr.Unmap()
		if ip.IsLoopback() || ip.IsUnspecified() || ip.IsMulticast() ||
			ip.IsLinkLocalMulticast() || ip.IsInterfaceLocalMulticast() {
			return errors.New("disallowed upstream IP")
		}
		return nil
	}
	norm, ok := normalizeDomain(host)
	if !ok {
		return errors.New("invalid upstream host")
	}
	if norm == "localhost" || strings.HasSuffix(norm, ".localhost") {
		return errors.New("disallowed upstream host")
	}
	return nil
}

func parseDoHUpstream(raw string) (UpstreamTarget, error) {
	s := strings.TrimSpace(raw)
	if !strings.HasPrefix(s, "https://") {
		return UpstreamTarget{}, errors.New("DoH upstream must use https://")
	}
	var sni string
	if hash := strings.IndexByte(s, '#'); hash >= 0 {
		sni = strings.TrimSpace(s[hash+1:])
		s = strings.TrimSpace(s[:hash])
		if sni == "" {
			return UpstreamTarget{}, errors.New("empty SNI in DoH upstream")
		}
		if _, ok := normalizeDomain(sni); !ok {
			return UpstreamTarget{}, errors.New("invalid DoH SNI")
		}
	}
	u, err := parseHTTPURL(s)
	if err != nil || u.scheme != "https" {
		return UpstreamTarget{}, errors.New("invalid DoH URL (expected https://host[:port]/path[#sni])")
	}
	if err := validateUpstreamHost(u.host); err != nil {
		return UpstreamTarget{}, err
	}
	if sni == "" {
		sni = u.host
	}
	dohHost := sni
	if strings.ContainsRune(dohHost, ':') {
		dohHost = "[" + dohHost + "]"
	}
	if u.port != "443" {
		dohHost += ":" + u.port
	}
	return UpstreamTarget{
		Addr:    net.JoinHostPort(u.host, u.port),
		TLS:     true,
		SNI:     sni,
		DoH:     true,
		DoHHost: dohHost,
		DoHPath: u.target,
	}, nil
}

func parseCustomUpstreams(raw string) ([]UpstreamTarget, error) {
	parts := strings.Split(raw, ",")
	out := make([]UpstreamTarget, 0, len(parts))
	for _, p := range parts {
		s := strings.TrimSpace(p)
		if s == "" {
			continue
		}
		if strings.HasPrefix(s, "https://") || strings.HasPrefix(s, "http://") {
			target, err := parseDoHUpstream(s)
			if err != nil {
				return nil, err
			}
			out = append(out, target)
			if len(out) >= 4 {
				break
			}
			continue
		}
		var target UpstreamTarget
		if hash := strings.IndexByte(s, '#'); hash >= 0 {
			target.SNI = strings.TrimSpace(s[hash+1:])
			s = strings.TrimSpace(s[:hash])
			target.TLS = true
		}
		host, portStr, err := net.SplitHostPort(s)
		if err != nil {
			return nil, errors.New("expected host:port[#sni] or https://host[:port]/path[#sni]")
		}
		if err := validateUpstreamHost(host); err != nil {
			return nil, err
		}
		port := extractPort(":"+portStr, 0)
		if port < 1 || port > 65535 {
			return nil, errors.New("invalid upstream port")
		}
		if port == 853 && !target.TLS {
			target.TLS = true
		}
		if target.TLS && target.SNI == "" {
			target.SNI = host
		}
		target.Addr = net.JoinHostPort(host, portStr)
		out = append(out, target)
		if len(out) >= 4 {
			break
		}
	}
	if len(out) == 0 {
		return nil, errors.New("custom_upstream is empty")
	}
	return out, nil
}

func parseSplitDNSUpstream(raw string) (UpstreamTarget, string, error) {
	s := strings.TrimSpace(raw)
	if s == "" || strings.ContainsRune(s, ',') {
		return UpstreamTarget{}, "", errors.New("invalid split_dns upstream")
	}
	if strings.HasPrefix(s, "https://") || strings.HasPrefix(s, "http://") {
		u, err := parseDoHUpstream(s)
		if err != nil {
			return UpstreamTarget{}, "", err
		}
		host, port, _ := net.SplitHostPort(u.Addr)
		auth := host
		if strings.ContainsRune(auth, ':') {
			auth = "[" + auth + "]"
		}
		if port != "443" {
			auth += ":" + port
		}
		canon := "https://" + auth + u.DoHPath
		if u.SNI != "" && u.SNI != host {
			canon += "#" + u.SNI
		}
		return u, canon, nil
	}
	hostPart, sni, hasHash := strings.Cut(s, "#")
	hostPart = strings.TrimSpace(hostPart)
	sni = strings.TrimSpace(sni)
	if hasHash && sni == "" {
		return UpstreamTarget{}, "", errors.New("empty SNI in split_dns upstream")
	}
	if _, _, err := net.SplitHostPort(hostPart); err != nil {
		bare := strings.Trim(hostPart, "[]")
		port := "53"
		if hasHash {
			port = "853"
		}
		if _, perr := netip.ParseAddr(bare); perr == nil {
			hostPart = net.JoinHostPort(bare, port)
		} else if _, ok := normalizeDomain(bare); ok {
			hostPart = net.JoinHostPort(bare, port)
		} else {
			return UpstreamTarget{}, "", errors.New("invalid split_dns upstream")
		}
	}
	candidate := hostPart
	if hasHash {
		candidate += "#" + sni
	}
	parsed, err := parseCustomUpstreams(candidate)
	if err != nil || len(parsed) != 1 {
		if err != nil {
			return UpstreamTarget{}, "", err
		}
		return UpstreamTarget{}, "", errors.New("invalid split_dns upstream")
	}
	u := parsed[0]
	canon := u.Addr
	if u.TLS && u.SNI != "" {
		canon += "#" + u.SNI
	}
	return u, canon, nil
}

func rejectSelfUpstreams(targets []UpstreamTarget, listenDNS string) error {
	listenPort := extractPort(listenDNS, DefaultDNSPort)
	lh, _, _ := net.SplitHostPort(listenDNS)
	listenIP, lhErr := netip.ParseAddr(lh)
	listenIP = listenIP.Unmap()
	var localIPs []netip.Addr
	loaded := false
	for _, u := range targets {
		host, portStr, err := net.SplitHostPort(u.Addr)
		if err != nil || extractPort(":"+portStr, 0) != listenPort {
			continue
		}
		addr, err := netip.ParseAddr(host)
		if err != nil {
			continue
		}
		ip := addr.Unmap()
		if lhErr == nil && listenIP == ip {
			return errors.New("upstream points to self listen_dns")
		}
		if !loaded {
			loaded = true
			if addrs, aerr := net.InterfaceAddrs(); aerr == nil {
				for _, a := range addrs {
					if ipn, ok := a.(*net.IPNet); ok {
						if lip, ok := netip.AddrFromSlice(ipn.IP); ok {
							localIPs = append(localIPs, lip.Unmap())
						}
					}
				}
			}
		}
		for _, lip := range localIPs {
			if lip == ip {
				return errors.New("upstream points to local listen_dns port")
			}
		}
	}
	return nil
}

type dnsCacheEntry struct {
	pkt      []byte
	storedAt time.Time
	expires  time.Time
}

type dnsCache struct {
	mu       sync.Mutex
	maxSize  int
	maxBytes int
	curBytes int
	items    map[string]dnsCacheEntry
}

func newDNSCache(maxSize int) *dnsCache {
	if maxSize <= 0 || maxSize > HardCacheSizeCap {
		maxSize = DefaultCacheSize
	}
	return &dnsCache{
		maxSize:  maxSize,
		maxBytes: maxCacheBytes,
		items:    make(map[string]dnsCacheEntry, 128),
	}
}

func (c *dnsCache) setMax(maxSize int) {
	if maxSize <= 0 || maxSize > HardCacheSizeCap {
		maxSize = DefaultCacheSize
	}
	now := time.Now()
	c.mu.Lock()
	c.maxSize = maxSize
	for len(c.items) > maxSize {
		if !c.evictOneLocked(now) {
			break
		}
	}
	c.mu.Unlock()
}

func (c *dnsCache) clear() {
	c.mu.Lock()
	clear(c.items)
	c.curBytes = 0
	c.mu.Unlock()
}

func (c *dnsCache) size() int {
	c.mu.Lock()
	n := len(c.items)
	c.mu.Unlock()
	return n
}

func (c *dnsCache) bytes() int {
	c.mu.Lock()
	b := c.curBytes
	c.mu.Unlock()
	return b
}

func (c *dnsCache) deleteKeyLocked(k string, ent dnsCacheEntry) {
	delete(c.items, k)
	c.curBytes -= len(k) + len(ent.pkt)
	if c.curBytes < 0 {
		c.curBytes = 0
	}
}

func (c *dnsCache) get(key string, reqID uint16, now time.Time) ([]byte, bool) {
	c.mu.Lock()
	ent, ok := c.items[key]
	if !ok {
		c.mu.Unlock()
		return nil, false
	}
	if !now.Before(ent.expires) {
		c.deleteKeyLocked(key, ent)
		c.mu.Unlock()
		return nil, false
	}
	out := make([]byte, len(ent.pkt))
	copy(out, ent.pkt)
	elapsed := uint32(now.Sub(ent.storedAt) / time.Second)
	c.mu.Unlock()
	rewriteResponseIDAndTTL(out, reqID, elapsed)
	return out, true
}

func (c *dnsCache) put(key string, pkt []byte, ttl time.Duration, now time.Time) {
	if len(pkt) == 0 || len(pkt) > maxCacheEntryBytes {
		return
	}
	entrySize := len(key) + len(pkt)
	if ttl < dnsMinCacheTTL {
		ttl = dnsMinCacheTTL
	}
	if ttl > dnsMaxCacheTTL {
		ttl = dnsMaxCacheTTL
	}
	stored := make([]byte, len(pkt))
	copy(stored, pkt)
	c.mu.Lock()
	if entrySize > c.maxBytes {
		c.mu.Unlock()
		return
	}
	if old, exists := c.items[key]; exists {
		c.deleteKeyLocked(key, old)
	}
	for len(c.items) >= c.maxSize || c.curBytes+entrySize > c.maxBytes {
		if !c.evictOneLocked(now) {
			break
		}
	}
	c.items[key] = dnsCacheEntry{
		pkt:      stored,
		storedAt: now,
		expires:  now.Add(ttl),
	}
	c.curBytes += entrySize
	c.mu.Unlock()
}

// evictOneLocked performs bounded sampling (<= 32 map slots) to avoid O(N) scans.
func (c *dnsCache) evictOneLocked(now time.Time) bool {
	if len(c.items) == 0 {
		return false
	}
	var victimKey string
	var victimEnt dnsCacheEntry
	var victimExp time.Time
	first := true
	deleted := false
	scanned := 0
	for k, v := range c.items {
		scanned++
		if !now.Before(v.expires) {
			c.deleteKeyLocked(k, v)
			deleted = true
			if scanned >= cacheEvictSample {
				break
			}
			continue
		}
		if first || v.expires.Before(victimExp) {
			victimKey = k
			victimEnt = v
			victimExp = v.expires
			first = false
		}
		if scanned >= cacheEvictSample {
			break
		}
	}
	if deleted {
		return true
	}
	if victimKey != "" {
		c.deleteKeyLocked(victimKey, victimEnt)
		return true
	}
	return false
}

type dotPool struct {
	mu           sync.Mutex
	conns        map[string][]*tls.Conn
	sessionCache tls.ClientSessionCache
}

func newDotPool() *dotPool {
	return &dotPool{
		conns:        make(map[string][]*tls.Conn),
		sessionCache: tls.NewLRUClientSessionCache(8),
	}
}

func (p *dotPool) take(key string) *tls.Conn {
	p.mu.Lock()
	list := p.conns[key]
	if len(list) == 0 {
		p.mu.Unlock()
		return nil
	}
	last := len(list) - 1
	c := list[last]
	list[last] = nil
	if last == 0 {
		delete(p.conns, key)
	} else {
		p.conns[key] = list[:last]
	}
	p.mu.Unlock()
	return c
}

func (p *dotPool) put(key string, c *tls.Conn) {
	if c == nil {
		return
	}
	var evicted *tls.Conn
	p.mu.Lock()
	list := p.conns[key]
	for _, existing := range list {
		if existing == c {
			p.mu.Unlock()
			return
		}
	}
	if len(list) >= maxIdleDoTPerHost {
		evicted = list[0]
		copy(list, list[1:])
		list[len(list)-1] = c
		p.conns[key] = list
	} else {
		p.conns[key] = append(list, c)
	}
	p.mu.Unlock()
	if evicted != nil {
		_ = evicted.Close()
	}
}

func (p *dotPool) closeAll() {
	p.mu.Lock()
	var toClose []*tls.Conn
	for k, list := range p.conns {
		toClose = append(toClose, list...)
		delete(p.conns, k)
	}
	p.mu.Unlock()
	for _, c := range toClose {
		_ = c.Close()
	}
}

type dohConn struct {
	conn *tls.Conn
	br   *bufio.Reader
}

type dohPool struct {
	mu    sync.Mutex
	conns map[string][]*dohConn
}

func newDohPool() *dohPool {
	return &dohPool{
		conns: make(map[string][]*dohConn),
	}
}

func (p *dohPool) take(key string) *dohConn {
	p.mu.Lock()
	list := p.conns[key]
	if len(list) == 0 {
		p.mu.Unlock()
		return nil
	}
	last := len(list) - 1
	c := list[last]
	list[last] = nil
	if last == 0 {
		delete(p.conns, key)
	} else {
		p.conns[key] = list[:last]
	}
	p.mu.Unlock()
	return c
}

func (p *dohPool) put(key string, c *dohConn) {
	if c == nil || c.conn == nil {
		return
	}
	var evicted *dohConn
	p.mu.Lock()
	list := p.conns[key]
	for _, existing := range list {
		if existing == c {
			p.mu.Unlock()
			return
		}
	}
	if len(list) >= maxIdleDoTPerHost {
		evicted = list[0]
		copy(list, list[1:])
		list[len(list)-1] = c
		p.conns[key] = list
	} else {
		p.conns[key] = append(list, c)
	}
	p.mu.Unlock()
	if evicted != nil {
		_ = evicted.conn.Close()
	}
}

func (p *dohPool) closeAll() {
	p.mu.Lock()
	var toClose []*dohConn
	for k, list := range p.conns {
		toClose = append(toClose, list...)
		delete(p.conns, k)
	}
	p.mu.Unlock()
	for _, c := range toClose {
		_ = c.conn.Close()
	}
}

type DNSStats struct {
	Queries        uint64 `json:"queries"`
	Blocked        uint64 `json:"blocked"`
	CacheHits      uint64 `json:"cache_hits"`
	HostsHits      uint64 `json:"hosts_hits"`
	SplitDNSHits   uint64 `json:"split_dns_hits"`
	DoTQueries     uint64 `json:"dot_queries"`
	DoHQueries     uint64 `json:"doh_queries"`
	UDPQueries     uint64 `json:"udp_queries"`
	UDPFallbacks   uint64 `json:"udp_fallbacks"`
	UpstreamErrors uint64 `json:"upstream_errors"`
	CacheEntries   int    `json:"cache_entries"`
	CALoaded       bool   `json:"ca_loaded"`
	DoTBackoff     bool   `json:"dot_backoff"`
	Running        bool   `json:"running"`
}

type DNSServer struct {
	adblock *Adblock
	cache   *dnsCache
	dotPool *dotPool
	dohPool *dohPool

	cfgMu       sync.RWMutex
	cfg         Config
	primary     []UpstreamTarget
	udpFallback []UpstreamTarget
	hosts       map[string]netip.Addr
	splitDNS    map[string]UpstreamTarget
	caPool      *x509.CertPool
	caLoaded    bool

	dotBackoffUntil atomic.Int64 // monotonic nanos since bootTime
	realQueryID     atomic.Uint32

	// Optional hook for unit testing custom upstreams without altering global presets.
	overrideUpstreams func() (primary, fallback []UpstreamTarget)

	queries        atomic.Uint64
	blocked        atomic.Uint64
	cacheHits      atomic.Uint64
	hostsHits      atomic.Uint64
	splitDNSHits   atomic.Uint64
	dotQueries     atomic.Uint64
	dohQueries     atomic.Uint64
	udpQueries     atomic.Uint64
	udpFallbacks   atomic.Uint64
	upstreamErrors atomic.Uint64
	running        atomic.Bool

	udpConn *net.UDPConn
	tcpLn   net.Listener
	wg      sync.WaitGroup
}

func NewDNSServer(cfg Config, adblock *Adblock, caPool *x509.CertPool, caLoaded bool) *DNSServer {
	s := &DNSServer{
		adblock:  adblock,
		cache:    newDNSCache(cfg.CacheSize),
		dotPool:  newDotPool(),
		dohPool:  newDohPool(),
		caPool:   caPool,
		caLoaded: caLoaded,
	}
	s.ApplyConfig(cfg)
	return s
}

func (s *DNSServer) ApplyConfig(cfg Config) {
	prim, fb := resolveUpstreams(cfg)
	hosts := make(map[string]netip.Addr, len(cfg.Hosts))
	for d, ipStr := range cfg.Hosts {
		if addr, err := netip.ParseAddr(ipStr); err == nil {
			hosts[strings.ToLower(strings.TrimSuffix(d, "."))] = addr.Unmap()
		}
	}
	splitDNS := make(map[string]UpstreamTarget, len(cfg.SplitDNS))
	for _, r := range cfg.SplitDNS {
		d, ok := normalizeDomain(strings.Trim(strings.TrimSpace(strings.ToLower(r.Domain)), "."))
		if !ok {
			continue
		}
		if u, _, err := parseSplitDNSUpstream(r.Upstream); err == nil {
			splitDNS[d] = u
		}
	}
	s.cfgMu.Lock()
	prevPreset := s.cfg.UpstreamPreset
	prevCustom := s.cfg.CustomUpstream
	prevAllowUDP := s.cfg.AllowUDPFallbk
	splitChanged := !splitMapsEqual(s.splitDNS, splitDNS)
	s.cfg = cfg.Clone()
	s.primary = prim
	s.udpFallback = fb
	s.hosts = hosts
	s.splitDNS = splitDNS
	s.cfgMu.Unlock()

	s.cache.setMax(cfg.CacheSize)
	if prevPreset != cfg.UpstreamPreset || prevCustom != cfg.CustomUpstream || prevAllowUDP != cfg.AllowUDPFallbk || splitChanged {
		s.dotPool.closeAll()
		s.dohPool.closeAll()
		s.dotBackoffUntil.Store(0)
		s.cache.clear()
	}
}

func splitMapsEqual(a, b map[string]UpstreamTarget) bool {
	if len(a) != len(b) {
		return false
	}
	for k, va := range a {
		if vb, ok := b[k]; !ok || va != vb {
			return false
		}
	}
	return true
}

func matchSplitDNSLocked(table map[string]UpstreamTarget, normName string) (UpstreamTarget, bool) {
	if len(table) == 0 || normName == "" {
		return UpstreamTarget{}, false
	}
	cur := normName
	for {
		if u, ok := table[cur]; ok {
			return u, true
		}
		dot := strings.IndexByte(cur, '.')
		if dot < 0 {
			return UpstreamTarget{}, false
		}
		cur = cur[dot+1:]
	}
}

func (s *DNSServer) Start(addr string) error {
	if addr == "" {
		addr = DefaultDNSAddr
	}
	udpAddr, err := net.ResolveUDPAddr("udp4", addr)
	if err != nil {
		return err
	}
	udpConn, err := net.ListenUDP("udp4", udpAddr)
	if err != nil {
		return fmt.Errorf("listen dns udp %s: %w", addr, err)
	}
	tcpLn, err := net.Listen("tcp4", addr)
	if err != nil {
		_ = udpConn.Close()
		return fmt.Errorf("listen dns tcp %s: %w", addr, err)
	}
	s.udpConn = udpConn
	s.tcpLn = tcpLn
	s.running.Store(true)

	s.wg.Add(2)
	go s.serveUDP()
	go s.serveTCP()
	return nil
}

func (s *DNSServer) LocalAddr() (udpAddr, tcpAddr string) {
	if s.udpConn != nil {
		udpAddr = s.udpConn.LocalAddr().String()
	}
	if s.tcpLn != nil {
		tcpAddr = s.tcpLn.Addr().String()
	}
	return
}

func (s *DNSServer) Close() {
	s.running.Store(false)
	if s.udpConn != nil {
		_ = s.udpConn.Close()
	}
	if s.tcpLn != nil {
		_ = s.tcpLn.Close()
	}
	s.dotPool.closeAll()
	s.dohPool.closeAll()
	waitWithTimeout(&s.wg, 5*time.Second)
	s.dotPool.closeAll()
	s.dohPool.closeAll()
}

func (s *DNSServer) CAPool() *x509.CertPool {
	s.cfgMu.RLock()
	p := s.caPool
	s.cfgMu.RUnlock()
	return p
}

func (s *DNSServer) Stats() DNSStats {
	s.cfgMu.RLock()
	caLoaded := s.caLoaded
	s.cfgMu.RUnlock()
	until := s.dotBackoffUntil.Load()
	backoff := until > 0 && monoNowNano() < until
	return DNSStats{
		Queries:        s.queries.Load(),
		Blocked:        s.blocked.Load(),
		CacheHits:      s.cacheHits.Load(),
		HostsHits:      s.hostsHits.Load(),
		SplitDNSHits:   s.splitDNSHits.Load(),
		DoTQueries:     s.dotQueries.Load(),
		DoHQueries:     s.dohQueries.Load(),
		UDPQueries:     s.udpQueries.Load(),
		UDPFallbacks:   s.udpFallbacks.Load(),
		UpstreamErrors: s.upstreamErrors.Load(),
		CacheEntries:   s.cache.size(),
		CALoaded:       caLoaded,
		DoTBackoff:     backoff,
		Running:        s.running.Load(),
	}
}

func (s *DNSServer) serveUDP() {
	defer s.wg.Done()
	// Semaphore limits concurrent DNS worker goroutines on tiny RAM.
	sem := make(chan struct{}, 32)
	buf := make([]byte, maxDNSPacketLen)
	for {
		n, raddr, err := s.udpConn.ReadFromUDP(buf)
		if err != nil {
			if !s.running.Load() {
				return
			}
			continue
		}
		if n < dnsHeaderLen {
			continue
		}
		req := make([]byte, n)
		copy(req, buf[:n])
		select {
		case sem <- struct{}{}:
			s.wg.Add(1)
			go func() {
				defer func() {
					if r := recover(); r != nil {
						logMsg("panic in dns udp worker: %v", r)
					}
					<-sem
					s.wg.Done()
				}()
				resp := s.HandlePacket(req, raddr.IP.String())
				if len(resp) > 0 {
					if len(resp) > 1232 {
						// Signal truncation only when client sent small non-EDNS UDP.
						resp = truncateUDP(req, resp)
					}
					_, _ = s.udpConn.WriteToUDP(resp, raddr)
				}
			}()
		default:
			// Drop under extreme storm instead of OOMing 256 MiB router.
		}
	}
}

func (s *DNSServer) serveTCP() {
	defer s.wg.Done()
	sem := make(chan struct{}, 16)
	for {
		conn, err := s.tcpLn.Accept()
		if err != nil {
			if !s.running.Load() {
				return
			}
			continue
		}
		select {
		case sem <- struct{}{}:
			s.wg.Add(1)
			go func() {
				defer func() {
					if r := recover(); r != nil {
						logMsg("panic in dns tcp worker: %v", r)
					}
					_ = conn.Close()
					<-sem
					s.wg.Done()
				}()
				s.handleTCPConn(conn)
			}()
		default:
			_ = conn.Close()
		}
	}
}

func (s *DNSServer) handleTCPConn(conn net.Conn) {
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	clientIP := ""
	if ra, ok := conn.RemoteAddr().(*net.TCPAddr); ok {
		clientIP = ra.IP.String()
	}
	var lenBuf [2]byte
	if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
		return
	}
	qlen := int(binary.BigEndian.Uint16(lenBuf[:]))
	if qlen < dnsHeaderLen || qlen > maxDNSPacketLen {
		return
	}
	req := make([]byte, qlen)
	if _, err := io.ReadFull(conn, req); err != nil {
		return
	}
	resp := s.HandlePacket(req, clientIP)
	if len(resp) == 0 || len(resp) > 65535 {
		return
	}
	binary.BigEndian.PutUint16(lenBuf[:], uint16(len(resp)))
	_, _ = conn.Write(lenBuf[:])
	_, _ = conn.Write(resp)
}

func (s *DNSServer) HandlePacket(req []byte, clientIP string) []byte {
	s.queries.Add(1)
	if len(req) < dnsHeaderLen {
		return nil
	}
	q, err := parseDNSQuery(req)
	if err != nil {
		return buildErrorResponse(req, dnsRcodeFormErr)
	}
	qtypeStr := qtypeName(q.QType)
	normName := strings.ToLower(strings.TrimSuffix(q.Name, "."))

	s.cfgMu.RLock()
	cfgSnap := s.cfg
	blockMode := cfgSnap.BlockMode
	hostAddr, hasHost := s.hosts[normName]
	splitTarget, hasSplit := matchSplitDNSLocked(s.splitDNS, normName)
	caPool := s.caPool
	s.cfgMu.RUnlock()

	// 1. Custom LAN hosts (highest precedence).
	if hasHost && q.QClass == dnsClassIN && (q.QType == dnsTypeA || q.QType == dnsTypeAAAA) {
		s.hostsHits.Add(1)
		if hostAddr.Is4() && q.QType == dnsTypeA {
			return buildIPResponse(req, q, hostAddr, dnsLocalTTL)
		}
		if hostAddr.Is6() && q.QType == dnsTypeAAAA {
			return buildIPResponse(req, q, hostAddr, dnsLocalTTL)
		}
		return buildEmptyNoError(req, q)
	}

	// 2. Adblock & user whitelist/blacklist.
	if s.adblock != nil && q.QClass == dnsClassIN {
		if blocked, reason := s.adblock.Match(normName); blocked {
			s.blocked.Add(1)
			s.adblock.RecordBlocked(normName, qtypeStr, clientIP, reason)
			if blockMode == "nxdomain" {
				return buildNXDomainResponse(req, q)
			}
			if q.QType == dnsTypeA {
				return buildIPResponse(req, q, netip.IPv4Unspecified(), dnsLocalTTL)
			}
			if q.QType == dnsTypeAAAA {
				return buildIPResponse(req, q, netip.IPv6Unspecified(), dnsLocalTTL)
			}
			return buildEmptyNoError(req, q)
		}
	}

	// 3. Split-DNS longest suffix match (isolated cache key, no public fallback).
	cacheKey := normName + "|" + string([]byte{byte(q.QType >> 8), byte(q.QType), byte(q.QClass >> 8), byte(q.QClass)})
	if hasSplit {
		s.splitDNSHits.Add(1)
		cacheKey += "|s=" + splitTarget.Addr
		if splitTarget.DoH {
			cacheKey += "|h=" + splitTarget.DoHHost + splitTarget.DoHPath
		} else if splitTarget.TLS {
			cacheKey += "#" + splitTarget.SNI
		}
		now := time.Now()
		if cached, ok := s.cache.get(cacheKey, q.ID, now); ok {
			s.cacheHits.Add(1)
			return cached
		}
		var (
			resp []byte
			err  error
		)
		if splitTarget.DoH {
			resp, err = s.queryDoH(splitTarget, caPool, req)
			if err == nil {
				s.dohQueries.Add(1)
			}
		} else if splitTarget.TLS {
			resp, err = s.queryDoT(splitTarget, caPool, req)
			if err == nil {
				s.dotQueries.Add(1)
			}
		} else {
			resp, err = queryUDP(splitTarget.Addr, req)
			if err == nil {
				s.udpQueries.Add(1)
			}
		}
		if err != nil {
			s.upstreamErrors.Add(1)
			return buildErrorResponse(req, dnsRcodeServFail)
		}
		s.cacheResponse(cacheKey, resp, now, dnsMaxCacheTTL)
		return resp
	}

	// 4. In-memory TTL cache for default upstream.
	now := time.Now()
	if cached, ok := s.cache.get(cacheKey, q.ID, now); ok {
		s.cacheHits.Add(1)
		return cached
	}

	// 5. Default upstream resolution (DoT/DoH with short backoff + automatic UDP fallback).
	resp, proto, usedFallback, err := s.forwardUpstream(req)
	if err != nil {
		s.upstreamErrors.Add(1)
		return buildErrorResponse(req, dnsRcodeServFail)
	}
	switch proto {
	case upstreamProtoDoH:
		s.dohQueries.Add(1)
	case upstreamProtoDoT:
		s.dotQueries.Add(1)
	default:
		s.udpQueries.Add(1)
		if usedFallback {
			s.udpFallbacks.Add(1)
		}
	}

	ttlCap := dnsMaxCacheTTL
	if usedFallback {
		ttlCap = dnsUDPFallbackTTL
	}
	s.cacheResponse(cacheKey, resp, now, ttlCap)
	return resp
}

func (s *DNSServer) cacheResponse(cacheKey string, resp []byte, now time.Time, ttlCap time.Duration) {
	// Cache NOERROR and NXDOMAIN responses (skip TC=1 truncated responses).
	if len(resp) >= dnsHeaderLen && resp[2]&0x02 == 0 {
		rcode := resp[3] & 0x0F
		if rcode == dnsRcodeOK || rcode == dnsRcodeNXDomain {
			ttl := extractMinTTL(resp)
			if rcode == dnsRcodeNXDomain && ttl > 120*time.Second {
				ttl = 120 * time.Second
			}
			if ttlCap > 0 && ttl > ttlCap {
				ttl = ttlCap
			}
			s.cache.put(cacheKey, resp, ttl, now)
		}
	}
}

// ResolveRealIPv4 queries upstream DoT (with safe UDP fallback if allowed) directly,
// bypassing Adblock, custom Hosts, Split-DNS, and dnsCache.
func (s *DNSServer) ResolveRealIPv4(ctx context.Context, host string) (netip.Addr, error) {
	h := strings.TrimSuffix(strings.TrimSpace(host), ".")
	if addr, err := netip.ParseAddr(h); err == nil {
		u := addr.Unmap()
		if !u.Is4() {
			return netip.Addr{}, errors.New("non-IPv4 literal: " + host)
		}
		return u, nil
	}
	norm, ok := normalizeDomain(h)
	if !ok {
		return netip.Addr{}, errors.New("invalid domain: " + host)
	}
	id := uint16(s.realQueryID.Add(1))
	req, err := buildDNSQueryPacket(id, norm, dnsTypeA)
	if err != nil {
		return netip.Addr{}, err
	}
	resp, _, _, err := s.forwardUpstreamCtx(ctx, req)
	if err != nil {
		return netip.Addr{}, err
	}
	return parseFirstIPv4Answer(resp)
}

func buildDNSQueryPacket(id uint16, name string, qtype uint16) ([]byte, error) {
	labels := strings.Split(name, ".")
	pkt := make([]byte, dnsHeaderLen, dnsHeaderLen+len(name)+6)
	binary.BigEndian.PutUint16(pkt[0:2], id)
	binary.BigEndian.PutUint16(pkt[2:4], 0x0100) // RD=1
	binary.BigEndian.PutUint16(pkt[4:6], 1)
	for _, lbl := range labels {
		if len(lbl) == 0 || len(lbl) > 63 {
			return nil, errors.New("invalid DNS label")
		}
		pkt = append(pkt, byte(len(lbl)))
		pkt = append(pkt, lbl...)
	}
	pkt = append(pkt, 0, byte(qtype>>8), byte(qtype), 0, byte(dnsClassIN))
	return pkt, nil
}

func parseFirstIPv4Answer(pkt []byte) (netip.Addr, error) {
	if len(pkt) < dnsHeaderLen {
		return netip.Addr{}, errors.New("short DNS response")
	}
	if pkt[2]&0x80 == 0 {
		return netip.Addr{}, errors.New("not a DNS response")
	}
	if rcode := pkt[3] & 0x0F; rcode != dnsRcodeOK {
		return netip.Addr{}, fmt.Errorf("DNS rcode %d", rcode)
	}
	qd := int(binary.BigEndian.Uint16(pkt[4:6]))
	an := int(binary.BigEndian.Uint16(pkt[6:8]))
	off := dnsHeaderLen
	var err error
	for i := 0; i < qd; i++ {
		off, err = skipDNSName(pkt, off)
		if err != nil || off+4 > len(pkt) {
			return netip.Addr{}, errors.New("malformed DNS question")
		}
		off += 4
	}
	for i := 0; i < an; i++ {
		off, err = skipDNSName(pkt, off)
		if err != nil || off+10 > len(pkt) {
			return netip.Addr{}, errors.New("malformed DNS answer")
		}
		rrType := binary.BigEndian.Uint16(pkt[off : off+2])
		rrClass := binary.BigEndian.Uint16(pkt[off+2 : off+4])
		rdlen := int(binary.BigEndian.Uint16(pkt[off+8 : off+10]))
		off += 10
		if off+rdlen > len(pkt) {
			return netip.Addr{}, errors.New("truncated DNS rdata")
		}
		if rrType == dnsTypeA && rrClass == dnsClassIN && rdlen == 4 {
			var ip4 [4]byte
			copy(ip4[:], pkt[off:off+4])
			return netip.AddrFrom4(ip4), nil
		}
		off += rdlen
	}
	return netip.Addr{}, errors.New("no IPv4 A record in response")
}

func (s *DNSServer) forwardUpstream(req []byte) (resp []byte, proto uint8, usedFallback bool, err error) {
	return s.forwardUpstreamCtx(context.Background(), req)
}

func (s *DNSServer) forwardUpstreamCtx(ctx context.Context, req []byte) (resp []byte, proto uint8, usedFallback bool, err error) {
	var prim, fb []UpstreamTarget
	if s.overrideUpstreams != nil {
		prim, fb = s.overrideUpstreams()
	} else {
		s.cfgMu.RLock()
		prim = append([]UpstreamTarget{}, s.primary...)
		fb = append([]UpstreamTarget{}, s.udpFallback...)
		s.cfgMu.RUnlock()
	}
	s.cfgMu.RLock()
	caPool := s.caPool
	s.cfgMu.RUnlock()

	hasTLS := false
	for _, u := range prim {
		if u.TLS {
			hasTLS = true
			break
		}
	}

	until := s.dotBackoffUntil.Load()
	inBackoff := hasTLS && len(fb) > 0 && until > 0 && monoNowNano() < until
	var lastErr error
	if !inBackoff {
		tlsFailed := 0
		tlsTotal := 0
		for _, u := range prim {
			if err := ctx.Err(); err != nil {
				return nil, upstreamProtoUDP, false, err
			}
			if u.DoH {
				tlsTotal++
				r, e := s.queryDoHCtx(ctx, u, caPool, req)
				if e == nil {
					s.dotBackoffUntil.Store(0)
					return r, upstreamProtoDoH, false, nil
				}
				tlsFailed++
				lastErr = e
			} else if u.TLS {
				tlsTotal++
				r, e := s.queryDoTCtx(ctx, u, caPool, req)
				if e == nil {
					s.dotBackoffUntil.Store(0)
					return r, upstreamProtoDoT, false, nil
				}
				tlsFailed++
				lastErr = e
			} else {
				r, e := queryUDPCtx(ctx, u.Addr, req)
				if e == nil {
					return r, upstreamProtoUDP, false, nil
				}
				lastErr = e
			}
		}
		if tlsTotal > 0 && tlsFailed == tlsTotal && len(fb) > 0 && ctx.Err() == nil {
			s.dotBackoffUntil.Store(monoNowNano() + int64(dotBackoffDur))
		}
	}
	for _, u := range fb {
		if err := ctx.Err(); err != nil {
			return nil, upstreamProtoUDP, false, err
		}
		r, e := queryUDPCtx(ctx, u.Addr, req)
		if e == nil {
			return r, upstreamProtoUDP, true, nil
		}
		lastErr = e
	}
	if lastErr == nil {
		lastErr = errors.New("no upstream configured")
	}
	return nil, upstreamProtoUDP, false, lastErr
}

func effectiveDeadline(ctx context.Context, dur time.Duration) time.Time {
	dl := time.Now().Add(dur)
	if cdl, ok := ctx.Deadline(); ok && cdl.Before(dl) {
		return cdl
	}
	return dl
}

func (s *DNSServer) queryDoT(u UpstreamTarget, caPool *x509.CertPool, req []byte) ([]byte, error) {
	return s.queryDoTCtx(context.Background(), u, caPool, req)
}

func (s *DNSServer) queryDoTCtx(ctx context.Context, u UpstreamTarget, caPool *x509.CertPool, req []byte) ([]byte, error) {
	if len(req) > 65535 {
		return nil, errors.New("dns query too large")
	}
	poolKey := u.Addr + "|" + u.SNI
	frame := make([]byte, 2+len(req))
	binary.BigEndian.PutUint16(frame[:2], uint16(len(req)))
	copy(frame[2:], req)

	for attempt := 0; attempt < 2; attempt++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		conn := s.dotPool.take(poolKey)
		reused := conn != nil
		if conn == nil {
			dialer := &net.Dialer{Timeout: dnsDialTimeout}
			rawConn, err := dialer.DialContext(ctx, "tcp", u.Addr)
			if err != nil {
				return nil, err
			}
			tlsCfg := &tls.Config{
				ServerName:         u.SNI,
				MinVersion:         tls.VersionTLS12,
				RootCAs:            caPool,
				ClientSessionCache: s.dotPool.sessionCache,
				Time:               clampedNow,
			}
			tconn := tls.Client(rawConn, tlsCfg)
			_ = tconn.SetDeadline(effectiveDeadline(ctx, dnsQueryTimeout))
			if err := tconn.HandshakeContext(ctx); err != nil {
				_ = rawConn.Close()
				return nil, err
			}
			conn = tconn
		}
		stopWatch := closeOnCancel(ctx, conn)
		_ = conn.SetDeadline(effectiveDeadline(ctx, dnsQueryTimeout))
		if _, err := conn.Write(frame); err != nil {
			stopWatch()
			_ = conn.Close()
			if reused && ctx.Err() == nil {
				continue
			}
			return nil, err
		}
		var lenBuf [2]byte
		if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
			stopWatch()
			_ = conn.Close()
			if reused && ctx.Err() == nil {
				continue
			}
			return nil, err
		}
		rlen := int(binary.BigEndian.Uint16(lenBuf[:]))
		if rlen < dnsHeaderLen || rlen > 65535 {
			stopWatch()
			_ = conn.Close()
			return nil, fmt.Errorf("invalid DoT response length %d", rlen)
		}
		resp := make([]byte, rlen)
		if _, err := io.ReadFull(conn, resp); err != nil {
			stopWatch()
			_ = conn.Close()
			return nil, err
		}
		stopWatch()
		if resp[0] != req[0] || resp[1] != req[1] {
			_ = conn.Close()
			return nil, errors.New("DoT transaction ID mismatch")
		}
		s.dotPool.put(poolKey, conn)
		return resp, nil
	}
	return nil, errors.New("DoT retry exhausted")
}

func (s *DNSServer) queryDoH(u UpstreamTarget, caPool *x509.CertPool, req []byte) ([]byte, error) {
	return s.queryDoHCtx(context.Background(), u, caPool, req)
}

func (s *DNSServer) queryDoHCtx(ctx context.Context, u UpstreamTarget, caPool *x509.CertPool, req []byte) ([]byte, error) {
	if len(req) < dnsHeaderLen || len(req) > maxDNSPacketLen {
		return nil, errors.New("dns query size out of range")
	}
	path := u.DoHPath
	if path == "" {
		path = "/dns-query"
	}
	hostHdr := u.DoHHost
	if hostHdr == "" {
		hostHdr = u.SNI
	}
	if hostHdr == "" {
		hostHdr = u.Addr
	}
	hdr := "POST " + path + " HTTP/1.1\r\n" +
		"Host: " + hostHdr + "\r\n" +
		"Content-Type: application/dns-message\r\n" +
		"Accept: application/dns-message\r\n" +
		"Content-Length: " + strconv.Itoa(len(req)) + "\r\n" +
		"Connection: keep-alive\r\n\r\n"
	payload := make([]byte, len(hdr)+len(req))
	copy(payload, hdr)
	copy(payload[len(hdr):], req)

	poolKey := u.Addr + "|" + u.SNI
	for attempt := 0; attempt < 2; attempt++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		dc := s.dohPool.take(poolKey)
		reused := dc != nil
		if dc == nil {
			dialer := &net.Dialer{Timeout: dnsDialTimeout}
			rawConn, err := dialer.DialContext(ctx, "tcp", u.Addr)
			if err != nil {
				return nil, err
			}
			tlsCfg := &tls.Config{
				ServerName:         u.SNI,
				MinVersion:         tls.VersionTLS12,
				RootCAs:            caPool,
				ClientSessionCache: s.dotPool.sessionCache,
				NextProtos:         []string{"http/1.1"},
				Time:               clampedNow,
			}
			tconn := tls.Client(rawConn, tlsCfg)
			_ = tconn.SetDeadline(effectiveDeadline(ctx, dnsQueryTimeout))
			if err := tconn.HandshakeContext(ctx); err != nil {
				_ = rawConn.Close()
				return nil, err
			}
			dc = &dohConn{
				conn: tconn,
				br:   bufio.NewReaderSize(tconn, 4096),
			}
		}
		stopWatch := closeOnCancel(ctx, dc.conn)
		_ = dc.conn.SetDeadline(effectiveDeadline(ctx, dnsQueryTimeout))
		if _, err := dc.conn.Write(payload); err != nil {
			stopWatch()
			_ = dc.conn.Close()
			if reused && ctx.Err() == nil {
				continue
			}
			return nil, err
		}
		status, headers, err := readHTTPHeaders(dc.br)
		if err != nil {
			stopWatch()
			_ = dc.conn.Close()
			if reused && ctx.Err() == nil {
				continue
			}
			return nil, err
		}
		if status != 200 {
			stopWatch()
			_ = dc.conn.Close()
			return nil, fmt.Errorf("DoH HTTP %d", status)
		}
		if ct := strings.ToLower(headers["content-type"]); ct != "" && !strings.HasPrefix(ct, "application/dns-message") {
			stopWatch()
			_ = dc.conn.Close()
			return nil, errors.New("unexpected DoH content-type")
		}
		isChunked := strings.Contains(strings.ToLower(headers["transfer-encoding"]), "chunked")
		hasCL := headers["content-length"] != ""
		var bodyBuf bytes.Buffer
		if _, err := copyHTTPBodyToWriter(dc.br, headers, &bodyBuf, maxDNSPacketLen); err != nil {
			stopWatch()
			_ = dc.conn.Close()
			return nil, err
		}
		stopWatch()
		resp := bodyBuf.Bytes()
		if strings.EqualFold(headers["content-encoding"], "gzip") {
			dec, gerr := gunzipBytes(resp, maxDNSPacketLen)
			if gerr != nil {
				_ = dc.conn.Close()
				return nil, errors.New("DoH gzip decode failed")
			}
			resp = dec
		}
		if len(resp) < dnsHeaderLen || len(resp) > maxDNSPacketLen {
			_ = dc.conn.Close()
			return nil, errors.New("invalid DoH DNS response size")
		}
		if resp[0] != req[0] || resp[1] != req[1] {
			_ = dc.conn.Close()
			return nil, errors.New("DoH transaction ID mismatch")
		}
		wantClose := strings.Contains(strings.ToLower(headers["connection"]), "close")
		if !wantClose && (hasCL || isChunked) && dc.br.Buffered() == 0 {
			s.dohPool.put(poolKey, dc)
		} else {
			_ = dc.conn.Close()
		}
		return resp, nil
	}
	return nil, errors.New("DoH retry exhausted")
}

func queryUDP(addr string, req []byte) ([]byte, error) {
	return queryUDPCtx(context.Background(), addr, req)
}

func queryUDPCtx(ctx context.Context, addr string, req []byte) ([]byte, error) {
	dialer := net.Dialer{Timeout: dnsDialTimeout}
	conn, err := dialer.DialContext(ctx, "udp", addr)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	stopWatch := closeOnCancel(ctx, conn)
	defer stopWatch()
	_ = conn.SetDeadline(effectiveDeadline(ctx, dnsQueryTimeout))
	if _, err := conn.Write(req); err != nil {
		return nil, err
	}
	buf := make([]byte, maxDNSPacketLen)
	n, err := conn.Read(buf)
	if err != nil {
		return nil, err
	}
	if n < dnsHeaderLen {
		return nil, errors.New("short UDP DNS response")
	}
	if buf[0] != req[0] || buf[1] != req[1] {
		return nil, errors.New("UDP transaction ID mismatch")
	}
	// If truncated over UDP, retry over TCP.
	if buf[2]&0x02 != 0 {
		return queryTCPCtx(ctx, addr, req)
	}
	return buf[:n], nil
}

func queryTCPCtx(ctx context.Context, addr string, req []byte) ([]byte, error) {
	dialer := net.Dialer{Timeout: dnsDialTimeout}
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	stopWatch := closeOnCancel(ctx, conn)
	defer stopWatch()
	_ = conn.SetDeadline(effectiveDeadline(ctx, dnsQueryTimeout))
	var lenBuf [2]byte
	binary.BigEndian.PutUint16(lenBuf[:], uint16(len(req)))
	if _, err := conn.Write(lenBuf[:]); err != nil {
		return nil, err
	}
	if _, err := conn.Write(req); err != nil {
		return nil, err
	}
	if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
		return nil, err
	}
	rlen := int(binary.BigEndian.Uint16(lenBuf[:]))
	if rlen < dnsHeaderLen || rlen > 65535 {
		return nil, errors.New("bad TCP DNS response length")
	}
	resp := make([]byte, rlen)
	if _, err := io.ReadFull(conn, resp); err != nil {
		return nil, err
	}
	if resp[0] != req[0] || resp[1] != req[1] {
		return nil, errors.New("TCP transaction ID mismatch")
	}
	return resp, nil
}

type dnsQuestion struct {
	ID     uint16
	Flags  uint16
	Name   string
	QType  uint16
	QClass uint16
	RawEnd int // byte offset right after the question section
}

func parseDNSQuery(pkt []byte) (dnsQuestion, error) {
	var q dnsQuestion
	if len(pkt) < dnsHeaderLen {
		return q, errors.New("packet too short")
	}
	q.ID = binary.BigEndian.Uint16(pkt[0:2])
	q.Flags = binary.BigEndian.Uint16(pkt[2:4])
	qdcount := binary.BigEndian.Uint16(pkt[4:6])
	if qdcount < 1 {
		return q, errors.New("no question section")
	}
	name, next, err := decodeDNSName(pkt, dnsHeaderLen)
	if err != nil {
		return q, err
	}
	if next+4 > len(pkt) {
		return q, errors.New("truncated question")
	}
	q.Name = name
	q.QType = binary.BigEndian.Uint16(pkt[next : next+2])
	q.QClass = binary.BigEndian.Uint16(pkt[next+2 : next+4])
	q.RawEnd = next + 4
	return q, nil
}

func decodeDNSName(pkt []byte, offset int) (string, int, error) {
	var sb strings.Builder
	cur := offset
	nextOffset := -1
	jumps := 0
	for {
		if cur >= len(pkt) {
			return "", 0, errors.New("name overflow")
		}
		l := int(pkt[cur])
		if l == 0 {
			if nextOffset < 0 {
				nextOffset = cur + 1
			}
			break
		}
		if l&0xC0 == 0xC0 {
			if cur+1 >= len(pkt) {
				return "", 0, errors.New("truncated pointer")
			}
			if nextOffset < 0 {
				nextOffset = cur + 2
			}
			ptr := ((l & 0x3F) << 8) | int(pkt[cur+1])
			if ptr >= len(pkt) {
				return "", 0, errors.New("invalid pointer")
			}
			jumps++
			if jumps > 16 {
				return "", 0, errors.New("compression loop")
			}
			cur = ptr
			continue
		}
		if l&0xC0 != 0 {
			return "", 0, errors.New("invalid label prefix")
		}
		cur++
		if cur+l > len(pkt) {
			return "", 0, errors.New("label overflow")
		}
		if sb.Len() > 0 {
			sb.WriteByte('.')
		}
		sb.Write(pkt[cur : cur+l])
		if sb.Len() > 255 {
			return "", 0, errors.New("domain too long")
		}
		cur += l
	}
	return sb.String(), nextOffset, nil
}

func skipDNSName(pkt []byte, offset int) (int, error) {
	cur := offset
	jumps := 0
	for {
		if cur >= len(pkt) {
			return 0, errors.New("name overflow")
		}
		l := int(pkt[cur])
		if l == 0 {
			return cur + 1, nil
		}
		if l&0xC0 == 0xC0 {
			if cur+1 >= len(pkt) {
				return 0, errors.New("truncated pointer")
			}
			jumps++
			if jumps > 16 {
				return 0, errors.New("pointer loop")
			}
			return cur + 2, nil
		}
		if l&0xC0 != 0 {
			return 0, errors.New("bad label")
		}
		cur += 1 + l
		if cur > len(pkt) {
			return 0, errors.New("label overflow")
		}
	}
}

func buildBaseResponse(req []byte, q dnsQuestion, rcode byte, ancount uint16) []byte {
	resp := make([]byte, q.RawEnd)
	copy(resp[:dnsHeaderLen], req[:dnsHeaderLen])
	// QR=1, keep RD bit, set RA=1, clear TC/AA/AD/CD, set rcode.
	rd := req[2] & 0x01
	resp[2] = 0x80 | rd
	resp[3] = 0x80 | (rcode & 0x0F)
	binary.BigEndian.PutUint16(resp[4:6], 1)
	binary.BigEndian.PutUint16(resp[6:8], ancount)
	binary.BigEndian.PutUint16(resp[8:10], 0)
	binary.BigEndian.PutUint16(resp[10:12], 0)
	copy(resp[dnsHeaderLen:q.RawEnd], req[dnsHeaderLen:q.RawEnd])
	return resp
}

func buildErrorResponse(req []byte, rcode byte) []byte {
	resp := make([]byte, dnsHeaderLen)
	copy(resp, req[:dnsHeaderLen])
	resp[2] = 0x80 | (req[2] & 0x01)
	resp[3] = 0x80 | (rcode & 0x0F)
	binary.BigEndian.PutUint16(resp[4:6], 0)
	binary.BigEndian.PutUint16(resp[6:8], 0)
	binary.BigEndian.PutUint16(resp[8:10], 0)
	binary.BigEndian.PutUint16(resp[10:12], 0)
	return resp
}

func buildEmptyNoError(req []byte, q dnsQuestion) []byte {
	return buildBaseResponse(req, q, dnsRcodeOK, 0)
}

func buildNXDomainResponse(req []byte, q dnsQuestion) []byte {
	return buildBaseResponse(req, q, dnsRcodeNXDomain, 0)
}

func buildIPResponse(req []byte, q dnsQuestion, addr netip.Addr, ttl uint32) []byte {
	resp := buildBaseResponse(req, q, dnsRcodeOK, 1)
	var rdata []byte
	var rtype uint16
	if addr.Is4() {
		a := addr.As4()
		rdata = a[:]
		rtype = dnsTypeA
	} else {
		a := addr.As16()
		rdata = a[:]
		rtype = dnsTypeAAAA
	}
	// Name compression pointer to question name at offset 12 (0xC00C).
	ans := make([]byte, 12+len(rdata))
	ans[0] = 0xC0
	ans[1] = 0x0C
	binary.BigEndian.PutUint16(ans[2:4], rtype)
	binary.BigEndian.PutUint16(ans[4:6], dnsClassIN)
	binary.BigEndian.PutUint32(ans[6:10], ttl)
	binary.BigEndian.PutUint16(ans[10:12], uint16(len(rdata)))
	copy(ans[12:], rdata)
	return append(resp, ans...)
}

func truncateUDP(req, resp []byte) []byte {
	if len(req) < dnsHeaderLen || len(resp) < dnsHeaderLen {
		return resp
	}
	q, err := parseDNSQuery(req)
	if err != nil {
		return resp[:512]
	}
	out := buildBaseResponse(req, q, resp[3]&0x0F, 0)
	out[2] |= 0x02 // TC=1
	return out
}

func extractMinTTL(pkt []byte) time.Duration {
	if len(pkt) < dnsHeaderLen {
		return dnsMinCacheTTL
	}
	qd := int(binary.BigEndian.Uint16(pkt[4:6]))
	an := int(binary.BigEndian.Uint16(pkt[6:8]))
	ns := int(binary.BigEndian.Uint16(pkt[8:10]))
	ar := int(binary.BigEndian.Uint16(pkt[10:12]))
	off := dnsHeaderLen
	var err error
	for i := 0; i < qd; i++ {
		off, err = skipDNSName(pkt, off)
		if err != nil || off+4 > len(pkt) {
			return dnsMinCacheTTL
		}
		off += 4
	}
	found := false
	minTTL := uint32(dnsMaxCacheTTL / time.Second)
	totalRR := an + ns + ar
	for i := 0; i < totalRR; i++ {
		off, err = skipDNSName(pkt, off)
		if err != nil || off+10 > len(pkt) {
			break
		}
		rrType := binary.BigEndian.Uint16(pkt[off : off+2])
		ttl := binary.BigEndian.Uint32(pkt[off+4 : off+8])
		rdlen := int(binary.BigEndian.Uint16(pkt[off+8 : off+10]))
		off += 10 + rdlen
		if off > len(pkt) {
			break
		}
		if rrType == dnsTypeOPT {
			continue
		}
		if !found || ttl < minTTL {
			minTTL = ttl
			found = true
		}
	}
	if !found {
		return dnsMinCacheTTL
	}
	d := time.Duration(minTTL) * time.Second
	if d < dnsMinCacheTTL {
		return dnsMinCacheTTL
	}
	if d > dnsMaxCacheTTL {
		return dnsMaxCacheTTL
	}
	return d
}

func rewriteResponseIDAndTTL(pkt []byte, id uint16, elapsedSec uint32) {
	if len(pkt) < dnsHeaderLen {
		return
	}
	binary.BigEndian.PutUint16(pkt[0:2], id)
	if elapsedSec == 0 {
		return
	}
	qd := int(binary.BigEndian.Uint16(pkt[4:6]))
	an := int(binary.BigEndian.Uint16(pkt[6:8]))
	ns := int(binary.BigEndian.Uint16(pkt[8:10]))
	ar := int(binary.BigEndian.Uint16(pkt[10:12]))
	off := dnsHeaderLen
	var err error
	for i := 0; i < qd; i++ {
		off, err = skipDNSName(pkt, off)
		if err != nil || off+4 > len(pkt) {
			return
		}
		off += 4
	}
	for i := 0; i < an+ns+ar; i++ {
		off, err = skipDNSName(pkt, off)
		if err != nil || off+10 > len(pkt) {
			return
		}
		rrType := binary.BigEndian.Uint16(pkt[off : off+2])
		rdlen := int(binary.BigEndian.Uint16(pkt[off+8 : off+10]))
		if rrType != dnsTypeOPT {
			ttl := binary.BigEndian.Uint32(pkt[off+4 : off+8])
			if ttl > elapsedSec {
				ttl -= elapsedSec
			} else {
				ttl = 1
			}
			binary.BigEndian.PutUint32(pkt[off+4:off+8], ttl)
		}
		off += 10 + rdlen
		if off > len(pkt) {
			return
		}
	}
}

func qtypeName(t uint16) string {
	switch t {
	case dnsTypeA:
		return "A"
	case dnsTypeAAAA:
		return "AAAA"
	case 5:
		return "CNAME"
	case 15:
		return "MX"
	case 16:
		return "TXT"
	case 2:
		return "NS"
	case 12:
		return "PTR"
	case 33:
		return "SRV"
	case 64:
		return "SVCB"
	case 65:
		return "HTTPS"
	default:
		return fmt.Sprintf("T%d", t)
	}
}
