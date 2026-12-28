package dnsguard

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"zteplus/internal/util"
)

// ResolverUpstream is one candidate passed to ApplyResolverConfig.
type ResolverUpstream struct {
	ID      string
	Name    string
	Address string
	Role    string
}

// ResolverConfig is the hot-swappable optimiser configuration.
type ResolverConfig struct {
	Strategy      string
	Upstreams     []ResolverUpstream
	StockFallback bool
	CacheEnabled  bool
	CacheSize     int
	CacheMaxBytes int // optional byte budget; 0 uses default 4 MiB
	MinTTL        int
	MaxTTL        int
	// StockAddress is the original factory resolver used as the last resort.
	// It is always dialled directly, never through another candidate.
	StockAddress string
	// OutboundMark sets Linux SO_MARK on outbound non-loopback upstream sockets
	// so queries follow a specific dual-WAN policy routing table (e.g. 0x3 -> WAN2).
	OutboundMark uint32
}

const (
	kindPlain = iota
	kindDoH
	kindDoT
)

const (
	// upstreamTimeout bounds one attempt at one candidate.
	upstreamTimeout = 2500 * time.Millisecond
	// queryBudget is the total time a single client query may consume.
	queryBudget = 3 * time.Second
	// stockGrace is the minimum time the stock fallback gets, even when slow
	// upstreams have already used up queryBudget.
	stockGrace = 500 * time.Millisecond
	// hedgeDelay is when fastest sends a duplicate to the runner-up.
	hedgeDelay = 450 * time.Millisecond
	// failThreshold opens the circuit breaker.
	failThreshold = 3
	// cooldownPeriod is how long a tripped candidate stays out.
	cooldownPeriod = 30 * time.Second
	// maxDoHBody caps a DoH response body.
	maxDoHBody = 64 << 10
)

// Health is the per-upstream metrics view served by the API.
type Health struct {
	ID               string    `json:"id"`
	Name             string    `json:"name"`
	Address          string    `json:"address"`
	Role             string    `json:"role"`
	Queries          int64     `json:"queries"`
	Errors           int64     `json:"errors"`
	ConsecutiveFails int       `json:"consecutive_fails"`
	EWMAMS           float64   `json:"ewma_ms"`
	LastRTTMS        int64     `json:"last_rtt_ms"`
	LastError        string    `json:"last_error,omitempty"`
	LastOK           time.Time `json:"last_ok,omitempty"`
	CooldownUntil    time.Time `json:"cooldown_until,omitempty"`
	Tripped          bool      `json:"tripped"`
	SuccessRate      float64   `json:"success_rate"`
	Stock            bool      `json:"stock,omitempty"`
}

type metrics struct {
	queries          atomic.Int64
	errs             atomic.Int64
	consecutiveFails atomic.Int32
	ewma             atomic.Int64 // microseconds
	lastRTT          atomic.Int64 // milliseconds
	mu               sync.Mutex
	lastError        string
	lastOK           time.Time
	cooldownUntil    time.Time
}

func (m *metrics) recordSuccess(rtt time.Duration, now time.Time) {
	m.queries.Add(1)
	m.consecutiveFails.Store(0)
	ms := rtt.Milliseconds()
	m.lastRTT.Store(ms)
	micros := rtt.Microseconds()
	old := m.ewma.Load()
	if old == 0 {
		m.ewma.Store(micros)
	} else {
		// 1/4 weight on the newest sample keeps the ordering responsive
		// without letting one spike reorder the list.
		m.ewma.Store(old + (micros-old)/4)
	}
	m.mu.Lock()
	m.lastError = ""
	m.lastOK = now
	m.cooldownUntil = time.Time{}
	m.mu.Unlock()
}

func (m *metrics) recordFailure(err error, now time.Time) {
	m.queries.Add(1)
	m.errs.Add(1)
	trip := m.consecutiveFails.Add(1) >= failThreshold
	// One lock acquisition keeps the cooldown and the error string consistent.
	m.mu.Lock()
	if trip {
		m.cooldownUntil = now.Add(cooldownPeriod)
	}
	if err != nil {
		m.lastError = err.Error()
	}
	m.mu.Unlock()
}

func (m *metrics) tripped(now time.Time) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return now.Before(m.cooldownUntil)
}

func (m *metrics) view() (string, time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.lastError, m.cooldownUntil
}

func (m *metrics) ok() time.Time {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.lastOK
}

// upstream is one resolved candidate.
type upstream struct {
	id      string
	name    string
	address string
	role    string
	kind    int
	host    string // hostname or IP for DoT
	port    string
	url     *url.URL
	stock   bool
	metrics metrics
}

func (u *upstream) ewmaMS() float64 { return float64(u.metrics.ewma.Load()) / 1000 }

// resolver owns the candidate list, the cache and the shared transports.
type resolver struct {
	strategy  string
	upstreams []*upstream
	stock     *upstream
	cache     *Cache
	now       func() time.Time
	http      *http.Client
	caFile    string
	roots     *x509.CertPool
	bootstrap func(context.Context, string) ([]string, error)
	dialer    *net.Dialer
	// tlsSessions caches DoT session tickets so repeated handshakes skip a
	// full ECDHE key exchange on the dual-core A53.
	tlsSessions tls.ClientSessionCache
}

// Health returns a snapshot sorted the way the UI renders it.
func (r *resolver) Health() []Health {
	if r == nil {
		return nil
	}
	now := r.now()
	all := make([]*upstream, 0, len(r.upstreams)+1)
	all = append(all, r.upstreams...)
	if r.stock != nil {
		all = append(all, r.stock)
	}
	out := make([]Health, 0, len(all))
	for _, u := range all {
		lastErr, until := u.metrics.view()
		queries := u.metrics.queries.Load()
		errs := u.metrics.errs.Load()
		rate := 1.0
		if queries > 0 {
			rate = 1 - float64(errs)/float64(queries)
		}
		h := Health{
			ID: u.id, Name: u.name, Address: u.address, Role: u.role,
			Queries: queries, Errors: errs,
			ConsecutiveFails: int(u.metrics.consecutiveFails.Load()),
			EWMAMS:           u.ewmaMS(),
			LastRTTMS:        u.metrics.lastRTT.Load(),
			LastError:        lastErr, LastOK: u.metrics.ok(),
			CooldownUntil: until, Tripped: now.Before(until),
			SuccessRate: rate, Stock: u.stock,
		}
		out = append(out, h)
	}
	return out
}

func newResolver(cfg ResolverConfig, now func() time.Time) (*resolver, error) {
	if now == nil {
		now = time.Now
	}
	r := &resolver{strategy: cfg.Strategy, now: now, tlsSessions: tls.NewLRUClientSessionCache(16)}
	switch cfg.Strategy {
	case "", "fastest":
		r.strategy = "fastest"
	case "race", "failover":
		r.strategy = cfg.Strategy
	default:
		return nil, fmt.Errorf("dnsguard: unsupported strategy %q", cfg.Strategy)
	}
	for _, in := range cfg.Upstreams {
		u, err := parseUpstream(in)
		if err != nil {
			return nil, err
		}
		r.upstreams = append(r.upstreams, u)
	}
	if cfg.CacheEnabled {
		size := cfg.CacheSize
		if size <= 0 {
			size = 2048
		}
		r.cache = newCache(size, cfg.MinTTL, cfg.MaxTTL, cfg.CacheMaxBytes)
	}
	// The stock resolver is a real candidate only when it is configured; it is
	// never added to the user-visible list so the panel keeps showing just the
	// operator's choices.
	stockAddr := strings.TrimSpace(cfg.StockAddress)
	if stockAddr != "" {
		stock, err := parseUpstream(ResolverUpstream{ID: "stock", Name: "原厂 DNS", Address: stockAddr, Role: "domestic"})
		if err == nil {
			stock.stock = true
			r.stock = stock
		}
	}
	return r, nil
}

func parseUpstream(in ResolverUpstream) (*upstream, error) {
	addr := strings.TrimSpace(in.Address)
	u := &upstream{id: in.ID, name: in.Name, address: addr, role: in.Role}
	switch {
	case strings.HasPrefix(addr, "https://"):
		parsed, err := url.Parse(addr)
		if err != nil || parsed.Host == "" {
			return nil, fmt.Errorf("dnsguard: invalid DoH upstream %q", addr)
		}
		u.kind = kindDoH
		u.url = parsed
		u.host = parsed.Hostname()
		u.port = parsed.Port()
		if u.port == "" {
			u.port = "443"
		}
	case strings.HasPrefix(addr, "tls://"):
		rest := strings.TrimPrefix(addr, "tls://")
		host, port, err := net.SplitHostPort(rest)
		if err != nil {
			host, port = rest, "853"
		}
		if host == "" {
			return nil, fmt.Errorf("dnsguard: invalid DoT upstream %q", addr)
		}
		u.kind = kindDoT
		u.host, u.port = host, port
	default:
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, fmt.Errorf("dnsguard: upstream %q must be host:port", addr)
		}
		u.kind = kindPlain
		u.host, u.port = host, port
	}
	return u, nil
}

// applyTLS installs the BE5100 CA bundle (when present) on a TLS config.
func (r *resolver) applyTLS(cfg *tls.Config, serverName string) {
	cfg.ServerName = serverName
	cfg.MinVersion = tls.VersionTLS12
	if r.roots != nil {
		cfg.RootCAs = r.roots
	}
	if r.tlsSessions != nil {
		cfg.ClientSessionCache = r.tlsSessions
	}
}

// loadRoots reads <configDir>/ca-certificates.crt when it exists via the
// shared cached pool.  A missing or invalid bundle simply leaves RootCAs nil
// so Go falls back to the system pool.
func (r *resolver) loadRoots() {
	if pool, err := util.LoadCertPool(r.caFile); err == nil {
		r.roots = pool
	}
}

// setup builds the shared HTTP transport.  It is called after the resolver is
// installed so tests can inject an HTTPClient / Dialer first.
func (r *resolver) setup() {
	if r.http == nil {
		dial := r.dialer
		if dial == nil {
			dial = &net.Dialer{Timeout: upstreamTimeout, KeepAlive: 30 * time.Second}
		}
		tr := &http.Transport{
			Proxy:                 nil,
			DialContext:           r.dialContext(dial),
			ForceAttemptHTTP2:     true,
			MaxIdleConns:          4,
			IdleConnTimeout:       60 * time.Second,
			TLSHandshakeTimeout:   upstreamTimeout,
			ResponseHeaderTimeout: upstreamTimeout,
			TLSClientConfig: &tls.Config{
				MinVersion:         tls.VersionTLS12,
				RootCAs:            r.roots,
				ClientSessionCache: r.tlsSessions,
			},
		}
		r.http = &http.Client{Transport: tr, Timeout: upstreamTimeout}
	}
}

// dialContext resolves a DoH/DoT hostname through the stock resolver so the
// router never depends on /etc/resolv.conf (which may itself point at us).
func (r *resolver) dialContext(dial *net.Dialer) func(context.Context, string, string) (net.Conn, error) {
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(address)
		if err != nil {
			return dial.DialContext(ctx, network, address)
		}
		if net.ParseIP(host) != nil || r.bootstrap == nil {
			return dial.DialContext(ctx, network, address)
		}
		ips, err := r.bootstrap(ctx, host)
		if err != nil || len(ips) == 0 {
			return dial.DialContext(ctx, network, address)
		}
		var lastErr error
		for _, ip := range ips {
			conn, err := dial.DialContext(ctx, network, net.JoinHostPort(ip, port))
			if err == nil {
				return conn, nil
			}
			lastErr = err
		}
		return nil, lastErr
	}
}

// Close releases idle connections (called when the config is replaced).
func (r *resolver) Close() {
	if r != nil && r.http != nil {
		r.http.CloseIdleConnections()
	}
}

func rankLatency(u *upstream) int64 {
	if ewma := u.metrics.ewma.Load(); ewma > 0 {
		return ewma
	}
	// A candidate that has only failed so far must never outrank a healthy
	// measured upstream while waiting to hit failThreshold.
	if u.metrics.errs.Load() > 0 {
		return math.MaxInt64
	}
	return 0
}

// ordered returns the candidates in the order the strategy should try them.
func (r *resolver) ordered() []*upstream {
	now := r.now()
	list := make([]*upstream, len(r.upstreams))
	copy(list, r.upstreams)
	switch r.strategy {
	case "failover":
		// Configuration order wins; only tripped candidates move to the back.
		sort.SliceStable(list, func(i, j int) bool {
			return !list[i].metrics.tripped(now) && list[j].metrics.tripped(now)
		})
	case "race", "fastest":
		sort.SliceStable(list, func(i, j int) bool {
			ti, tj := list[i].metrics.tripped(now), list[j].metrics.tripped(now)
			if ti != tj {
				return !ti
			}
			return rankLatency(list[i]) < rankLatency(list[j])
		})
	default:
		sort.SliceStable(list, func(i, j int) bool {
			ti, tj := list[i].metrics.tripped(now), list[j].metrics.tripped(now)
			if ti != tj {
				return !ti
			}
			return rankLatency(list[i]) < rankLatency(list[j])
		})
	}
	return list
}

func upstreamLabel(u *upstream) string {
	if u == nil {
		return ""
	}
	if u.stock {
		return "stock"
	}
	if u.id != "" {
		return u.id
	}
	if u.address != "" {
		return u.address
	}
	return net.JoinHostPort(u.host, u.port)
}

// exchange runs the configured strategy and falls back to the stock resolver.
func (r *resolver) exchange(ctx context.Context, query []byte, network string) ([]byte, bool, string, error) {
	candidates := r.ordered()
	now := r.now()
	// Skip cooldown candidates entirely. Only when every candidate is tripped
	// do we ignore the breaker (a broken resolver is worse than a slow one).
	healthy := make([]*upstream, 0, len(candidates))
	for _, u := range candidates {
		if !u.metrics.tripped(now) {
			healthy = append(healthy, u)
		}
	}
	if len(healthy) > 0 {
		candidates = healthy
	}
	try := func(ctx context.Context, u *upstream) ([]byte, error) {
		if u == nil {
			return nil, errors.New("dnsguard: no upstream available")
		}
		return r.attempt(ctx, u, query, network)
	}
	sequential := func(list []*upstream) ([]byte, *upstream, error) {
		var lastErr error
		for _, u := range list {
			resp, err := try(ctx, u)
			if err == nil {
				return resp, u, nil
			}
			lastErr = err
		}
		if lastErr == nil {
			lastErr = errors.New("dnsguard: no upstream available")
		}
		return nil, nil, lastErr
	}
	var resp []byte
	var winner *upstream
	var err error
	switch r.strategy {
	case "race":
		if len(candidates) > 0 {
			width := min(2, len(candidates))
			if resp, winner, err = r.raceWinner(ctx, candidates[:width], try); err == nil {
				return resp, false, upstreamLabel(winner), nil
			}
			candidates = candidates[width:]
		}
	case "failover":
		if resp, winner, err = sequential(candidates); err == nil {
			return resp, false, upstreamLabel(winner), nil
		}
		candidates = nil
	default: // fastest
		if len(candidates) > 1 {
			if resp, winner, err = r.hedgeWinner(ctx, candidates[0], candidates[1], try); err == nil {
				return resp, false, upstreamLabel(winner), nil
			}
			candidates = candidates[2:]
		} else if len(candidates) == 1 {
			if resp, err = try(ctx, candidates[0]); err == nil {
				return resp, false, upstreamLabel(candidates[0]), nil
			}
			candidates = nil
		}
	}
	if len(candidates) > 0 {
		if resp, winner, err = sequential(candidates); err == nil {
			return resp, false, upstreamLabel(winner), nil
		}
	}
	// Stock is the last resort. It only counts as a retry when at least one
	// configured upstream was attempted first; a stock-only install must not
	// inflate the "recovered" counter on every query.
	if r.stock != nil {
		attempted := len(candidates) > 0 || len(r.upstreams) > 0
		if dl, ok := ctx.Deadline(); ok && time.Until(dl) < stockGrace {
			var cancel context.CancelFunc
			ctx, cancel = context.WithTimeout(context.WithoutCancel(ctx), stockGrace)
			defer cancel()
		}
		if resp, err = r.attempt(ctx, r.stock, query, network); err == nil {
			return resp, attempted, upstreamLabel(r.stock), nil
		}
	}
	if err == nil {
		err = errors.New("dnsguard: all upstreams failed")
	}
	return nil, false, "", err
}

// race sends the query to the best candidates simultaneously and returns the
// first valid answer, cancelling the loser.
func (r *resolver) race(ctx context.Context, candidates []*upstream, try func(context.Context, *upstream) ([]byte, error)) ([]byte, error) {
	resp, _, err := r.raceWinner(ctx, candidates, try)
	return resp, err
}

func (r *resolver) raceWinner(ctx context.Context, candidates []*upstream, try func(context.Context, *upstream) ([]byte, error)) ([]byte, *upstream, error) {
	if len(candidates) == 0 {
		return nil, nil, errors.New("dnsguard: no candidate")
	}
	raceCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	type result struct {
		resp []byte
		u    *upstream
		err  error
	}
	ch := make(chan result, len(candidates))
	for _, u := range candidates {
		go func(u *upstream) {
			// raceCtx lets the winner cancel every loser immediately.
			resp, err := try(raceCtx, u)
			select {
			case ch <- result{resp, u, err}:
			case <-raceCtx.Done():
			}
		}(u)
	}
	var lastErr error
	for range candidates {
		select {
		case res := <-ch:
			if res.err == nil {
				return res.resp, res.u, nil
			}
			lastErr = res.err
		case <-raceCtx.Done():
			return nil, nil, raceCtx.Err()
		}
	}
	if lastErr == nil {
		lastErr = errors.New("dnsguard: no candidate answered")
	}
	return nil, nil, lastErr
}

// hedge tries the primary and, after hedgeDelay, the runner-up.  The first
// valid answer wins; at most two attempts run concurrently.
func (r *resolver) hedge(ctx context.Context, first, second *upstream, try func(context.Context, *upstream) ([]byte, error)) ([]byte, error) {
	resp, _, err := r.hedgeWinner(ctx, first, second, try)
	return resp, err
}

func (r *resolver) hedgeWinner(ctx context.Context, first, second *upstream, try func(context.Context, *upstream) ([]byte, error)) ([]byte, *upstream, error) {
	hedgeCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	type result struct {
		resp []byte
		u    *upstream
		err  error
	}
	ch := make(chan result, 2)
	launch := func(u *upstream) {
		go func() {
			// hedgeCtx lets the winner cancel the duplicate attempt.
			resp, err := try(hedgeCtx, u)
			select {
			case ch <- result{resp, u, err}:
			case <-hedgeCtx.Done():
			}
		}()
	}
	launch(first)
	timer := time.NewTimer(hedgeDelay)
	defer timer.Stop()
	pending := 1
	secondSent := false
	var lastErr error
	for pending > 0 {
		select {
		case res := <-ch:
			pending--
			if res.err == nil {
				return res.resp, res.u, nil
			}
			lastErr = res.err
			if !secondSent {
				secondSent = true
				launch(second)
				pending++
			}
		case <-timer.C:
			if !secondSent {
				secondSent = true
				launch(second)
				pending++
			}
		case <-hedgeCtx.Done():
			return nil, nil, hedgeCtx.Err()
		}
	}
	if lastErr == nil {
		lastErr = errors.New("dnsguard: no upstream answered")
	}
	return nil, nil, lastErr
}

// attempt dispatches one query to one candidate and records metrics.
func (r *resolver) attempt(ctx context.Context, u *upstream, query []byte, network string) ([]byte, error) {
	start := time.Now()
	attemptCtx, cancel := context.WithTimeout(ctx, upstreamTimeout)
	defer cancel()
	var (
		resp []byte
		err  error
	)
	switch u.kind {
	case kindDoH:
		resp, err = r.exchangeDoH(attemptCtx, u, query)
	case kindDoT:
		resp, err = r.exchangeDoT(attemptCtx, u, query)
	default:
		resp, err = r.exchangePlain(attemptCtx, u, query, network)
	}
	if err != nil {
		// A cancellation that came from the caller (or from a peer winning the
		// race/hedge) must not penalise this upstream: the attempt never had a
		// fair chance to answer.  Only a timeout of attemptCtx on its own is a
		// real failure.
		if ctx.Err() != nil && errors.Is(err, context.Canceled) {
			return nil, err
		}
		u.metrics.recordFailure(err, r.now())
		return nil, err
	}
	if !validAnswer(resp) {
		err = fmt.Errorf("dnsguard: %s returned rcode %d", u.address, ResponseRCode(resp))
		u.metrics.recordFailure(err, r.now())
		return nil, err
	}
	binary.BigEndian.PutUint16(resp[0:2], binary.BigEndian.Uint16(query[0:2]))
	u.metrics.recordSuccess(time.Since(start), r.now())
	return resp, nil
}

// validAnswer accepts NOERROR and NXDOMAIN with the response bit set.
func validAnswer(msg []byte) bool {
	if len(msg) < 12 || msg[2]&0x80 == 0 {
		return false
	}
	rcode := ResponseRCode(msg)
	return rcode == rcodeNoError || rcode == rcodeNXDomain
}

func (r *resolver) exchangePlain(ctx context.Context, u *upstream, query []byte, network string) ([]byte, error) {
	addr := net.JoinHostPort(u.host, u.port)
	resp, err := dialUDP(ctx, addr, query, r.dialer)
	if err == nil && !ResponseTruncated(resp) {
		return resp, nil
	}
	// A truncated answer always needs TCP.  A failed UDP attempt is only worth
	// a second dial when the client itself arrived over TCP: a UDP query must
	// not pay for a pointless TCP dial against a UDP-only stock resolver.
	if err != nil && network != "tcp" {
		return nil, err
	}
	tcpResp, tcpErr := dialTCP(ctx, addr, query, r.dialer)
	if tcpErr == nil {
		return tcpResp, nil
	}
	if err != nil {
		return nil, err
	}
	return nil, tcpErr
}

func dialUDP(ctx context.Context, addr string, query []byte, d *net.Dialer) ([]byte, error) {
	if d == nil {
		d = &net.Dialer{Timeout: upstreamTimeout}
	}
	conn, err := d.DialContext(ctx, "udp", addr)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	// A canceled peer (race/hedge loser) must not sit in Read until the
	// attempt deadline: pull the deadline in and report the real cause.
	stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Now()) })
	defer stop()
	if _, err := conn.Write(query); err != nil {
		return nil, ctxErr(ctx, err)
	}
	buf := udpScratch.Get().(*upstreamBuffer)
	defer udpScratch.Put(buf)
	n, err := conn.Read(buf[:])
	if err != nil {
		return nil, ctxErr(ctx, err)
	}
	if n == len(buf) {
		buf[2] |= 0x02
	}
	if n < 12 || binary.BigEndian.Uint16(buf[0:2]) != binary.BigEndian.Uint16(query[0:2]) || buf[2]&0x80 == 0 {
		return nil, errors.New("dnsguard: invalid upstream response")
	}
	return append([]byte(nil), buf[:n]...), nil
}

func dialTCP(ctx context.Context, addr string, query []byte, d *net.Dialer) ([]byte, error) {
	if d == nil {
		d = &net.Dialer{Timeout: upstreamTimeout}
	}
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Now()) })
	defer stop()
	resp, err := writeFramed(conn, query)
	if err != nil {
		return nil, ctxErr(ctx, err)
	}
	return resp, nil
}

// ctxErr prefers the context's own cause over the socket error it produced, so
// a canceled loser is reported as context.Canceled instead of a bogus timeout.
// A socket deadline that fires from the context deadline is normalised too: the
// ctx timer may lag the kernel deadline by a few microseconds.
func ctxErr(ctx context.Context, err error) error {
	if cerr := ctx.Err(); cerr != nil {
		return cerr
	}
	if dl, ok := ctx.Deadline(); ok && !time.Now().Before(dl) {
		var ne net.Error
		if errors.As(err, &ne) && ne.Timeout() {
			return context.DeadlineExceeded
		}
		if errors.Is(err, os.ErrDeadlineExceeded) {
			return context.DeadlineExceeded
		}
	}
	return err
}

// writeFramed writes a 2-byte length prefix + payload and reads the reply.
func writeFramed(conn net.Conn, query []byte) ([]byte, error) {
	var lb [2]byte
	binary.BigEndian.PutUint16(lb[:], uint16(len(query)))
	if _, err := conn.Write(lb[:]); err != nil {
		return nil, err
	}
	if _, err := conn.Write(query); err != nil {
		return nil, err
	}
	if _, err := io.ReadFull(conn, lb[:]); err != nil {
		return nil, err
	}
	n := int(binary.BigEndian.Uint16(lb[:]))
	if n < 12 || n > 65535 {
		return nil, errors.New("dnsguard: bad upstream TCP length")
	}
	resp := make([]byte, n)
	if _, err := io.ReadFull(conn, resp); err != nil {
		return nil, err
	}
	if binary.BigEndian.Uint16(resp[0:2]) != binary.BigEndian.Uint16(query[0:2]) || resp[2]&0x80 == 0 {
		return nil, errors.New("dnsguard: invalid upstream TCP response")
	}
	return resp, nil
}

func (r *resolver) exchangeDoH(ctx context.Context, u *upstream, query []byte) ([]byte, error) {
	if r.http == nil {
		return nil, errors.New("dnsguard: DoH transport unavailable")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.url.String(), bytes.NewReader(query))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")
	resp, err := r.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("dnsguard: DoH %s returned HTTP %d", u.address, resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxDoHBody+1))
	if err != nil {
		return nil, err
	}
	if len(body) > maxDoHBody {
		return nil, errors.New("dnsguard: DoH response too large")
	}
	if len(body) < 12 || binary.BigEndian.Uint16(body[0:2]) != binary.BigEndian.Uint16(query[0:2]) || body[2]&0x80 == 0 {
		return nil, errors.New("dnsguard: invalid DoH response")
	}
	return body, nil
}

func (r *resolver) exchangeDoT(ctx context.Context, u *upstream, query []byte) ([]byte, error) {
	addr := net.JoinHostPort(u.host, u.port)
	if net.ParseIP(u.host) == nil && r.bootstrap != nil {
		ips, err := r.bootstrap(ctx, u.host)
		if err == nil && len(ips) > 0 {
			addr = net.JoinHostPort(ips[0], u.port)
		}
	}
	dial := r.dialer
	if dial == nil {
		dial = &net.Dialer{Timeout: upstreamTimeout}
	}
	raw, err := dial.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	cfg := &tls.Config{}
	r.applyTLS(cfg, u.host)
	conn := tls.Client(raw, cfg)
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	if err := conn.HandshakeContext(ctx); err != nil {
		_ = raw.Close()
		return nil, err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Now()) })
	defer stop()
	resp, err := writeFramed(conn, query)
	if err != nil {
		return nil, ctxErr(ctx, err)
	}
	return resp, nil
}

// bootstrapQuery builds a single-question A query for the stock resolver.
func bootstrapQuery(host string, id uint16) ([]byte, error) {
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	if host == "" || len(host) > 253 {
		return nil, errors.New("dnsguard: invalid bootstrap host")
	}
	b := make([]byte, 12)
	binary.BigEndian.PutUint16(b[0:2], id)
	b[2] = 0x01
	binary.BigEndian.PutUint16(b[4:6], 1)
	for _, label := range strings.Split(host, ".") {
		if label == "" || len(label) > 63 {
			return nil, errors.New("dnsguard: invalid bootstrap host")
		}
		b = append(b, byte(len(label)))
		b = append(b, label...)
	}
	b = append(b, 0, 0, typeA, 0, classIN)
	return b, nil
}

// BootstrapA resolves a hostname through the stock resolver and returns its
// A records.  It is the default hook used to avoid /etc/resolv.conf loops.
func BootstrapA(stock string, d *net.Dialer) func(context.Context, string) ([]string, error) {
	return func(ctx context.Context, host string) ([]string, error) {
		if net.ParseIP(host) != nil {
			return []string{host}, nil
		}
		var idb [2]byte
		if _, err := rand.Read(idb[:]); err != nil {
			return nil, err
		}
		query, err := bootstrapQuery(host, binary.BigEndian.Uint16(idb[:]))
		if err != nil {
			return nil, err
		}
		ctx, cancel := context.WithTimeout(ctx, upstreamTimeout)
		defer cancel()
		resp, err := dialUDP(ctx, stock, query, d)
		if err != nil {
			return nil, err
		}
		return AnswerIPs(resp), nil
	}
}

// AnswerIPs extracts every A/AAAA answer from a response.
func AnswerIPs(msg []byte) []string {
	if len(msg) < 12 {
		return nil
	}
	qd := int(binary.BigEndian.Uint16(msg[4:6]))
	an := int(binary.BigEndian.Uint16(msg[6:8]))
	off := 12
	for i := 0; i < qd; i++ {
		_, next, err := decodeName(msg, off)
		if err != nil || next+4 > len(msg) {
			return nil
		}
		off = next + 4
	}
	var out []string
	for i := 0; i < an; i++ {
		_, next, err := decodeName(msg, off)
		if err != nil || next+10 > len(msg) {
			return out
		}
		typ := binary.BigEndian.Uint16(msg[next : next+2])
		rdlen := int(binary.BigEndian.Uint16(msg[next+8 : next+10]))
		start := next + 10
		if start+rdlen > len(msg) {
			return out
		}
		switch {
		case typ == typeA && rdlen == 4:
			out = append(out, net.IP(msg[start:start+4]).String())
		case typ == typeAAAA && rdlen == 16:
			out = append(out, net.IP(msg[start:start+16]).String())
		}
		off = start + rdlen
	}
	return out
}
