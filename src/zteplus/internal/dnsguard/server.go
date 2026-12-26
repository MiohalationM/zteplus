package dnsguard

import (
	"context"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"sync"
	"syscall"
	"time"

	"zteplus/internal/model"
	"zteplus/internal/util"
)

// LogEntry is one recent query shown by the UI (in-memory, zero flash writes).
type LogEntry struct {
	Time      time.Time `json:"time"`
	Domain    string    `json:"domain"`
	QType     uint16    `json:"qtype"`
	Client    string    `json:"client"`
	Action    string    `json:"action"` // blocked | allowed | whitelisted | paused | blacklisted | error
	RCode     int       `json:"rcode"`
	Reason    string    `json:"reason,omitempty"`
	ElapsedMS int64     `json:"elapsed_ms,omitempty"`
	Retried   bool      `json:"retried,omitempty"`
	Listener  string    `json:"listener,omitempty"` // "real" (:1054) | "smart" (:1055)
	Upstream  string    `json:"upstream,omitempty"` // winning upstream ID/addr | "cache" | "lan-host" | "stock" | "127.0.0.1:1053"
	Cached    bool      `json:"cached,omitempty"`
	Answers   []string  `json:"answers,omitempty"` // up to 4 A/AAAA IPs
	client    *clientObservation
	policy    QueryPolicy
}

// LogFilter narrows queries against the in-memory log ring.
type LogFilter struct {
	Limit          int
	DomainContains string
	ClientIP       string
	Action         string
	Listener       string // "" | "real" | "smart"
}

// Stats is the adblock counter view.
type Stats struct {
	ErrorsToday    int        `json:"errors_today"`
	RecoveredToday int        `json:"recovered_today"`
	BlockedToday   int        `json:"blocked_today"`
	AllowedToday   int        `json:"allowed_today"`
	Paused         bool       `json:"paused"`
	PausedUntil    *time.Time `json:"paused_until,omitempty"`
	PauseLeft      int        `json:"pause_remaining_seconds"`
	BlockedTotal   int64      `json:"blocked_total"`
	AllowedTotal   int64      `json:"allowed_total"`
}

// HostEntry is one LAN custom-domain override.  Both the :1054 real-IP
// resolver and the :1055 Smart listener answer it locally so a hairpin/NAT
// name never leaks a public AAAA/HTTPS record.
type HostEntry struct {
	Domain string
	IP     netip.Addr
}

// Config wires a Server.
type Config struct {
	PluginHost     func(string) netip.Addr
	Listen         string
	UpstreamListen string
	Upstream       string
	BlockMode      string // nxdomain | refused
	Lists          []string
	Whitelist      []string
	Blacklist      []string
	RingSize       int
	Now            func() time.Time

	// Filtering toggles adblock domain filtering.  A nil value defaults to true
	// for backwards compatibility.
	Filtering *bool

	// Resolver enables the multi-upstream optimiser on the real-IP path only.
	// A nil Resolver keeps the legacy single-upstream forwarder.
	Resolver *ResolverConfig
	// CAFile overrides <configDir>/ca-certificates.crt (tests).
	CAFile string
	// HTTPClient / Dialer / RootCAs / Bootstrap are test seams for DoH/DoT.
	HTTPClient *http.Client
	Dialer     *net.Dialer
	RootCAs    *x509.CertPool
	Bootstrap  func(context.Context, string) ([]string, error)
}

const (
	maxConcurrentUDP = 64
	maxConcurrentTCP = 16
)

// Server is the :1054 resolver.
type Server struct {
	plugins     pluginRoutes
	mu          sync.RWMutex
	cfg         Config
	upstream    string
	blockMode   int
	filtering   bool
	blocklist   *DomainSet
	whitelist   *DomainSet
	blacklist   *DomainSet
	imported    *Import
	version     *ImportVersion
	clients     map[string]*clientObservation
	clientsAt   time.Time
	hosts       map[string]netip.Addr
	policy      *Server
	pausedTo    time.Time
	ring        *util.Ring[LogEntry]
	now         func() time.Time
	day         time.Time
	blocked     int
	allowed     int
	failed      int
	recovered   int
	recent      [16]resolverOutcome
	nextOutcome int
	blockedT    int64
	allowedT    int64
	lastErr     string

	udp               *net.UDPConn
	tcp               net.Listener
	upUDP             *net.UDPConn
	upTCP             net.Listener
	closed            chan struct{}
	lifecycleMu       sync.Mutex
	permanentlyClosed bool
	workerMu          sync.Mutex
	started           bool
	closing           bool
	activeTCP         map[net.Conn]struct{}
	wg                sync.WaitGroup
	sem               chan struct{}
	tcpSem            chan struct{}

	// resolver is nil on the Smart (:1055) path so it can never read or write
	// the real-IP cache or bypass the external upstream.
	resolver    *resolver
	wan2        *resolver
	wan2Clients map[string]struct{}
	resMu       sync.RWMutex
}

// Running reports whether both DNS listeners are bound.
func (s *Server) Running() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.udp != nil && s.tcp != nil
}

// New creates a resolver.  It does not bind sockets until Start.
func New(cfg Config) *Server {
	if cfg.Listen == "" {
		cfg.Listen = "0.0.0.0:1054"
	}
	if cfg.Upstream == "" {
		cfg.Upstream = "127.0.0.1:53"
	}
	if cfg.BlockMode == "" {
		cfg.BlockMode = "nxdomain"
	}
	if cfg.RingSize <= 0 {
		cfg.RingSize = 500
	}
	now := cfg.Now
	if now == nil {
		now = time.Now
	}
	filtering := true
	if cfg.Filtering != nil {
		filtering = *cfg.Filtering
	}
	s := &Server{
		cfg:       cfg,
		upstream:  cfg.Upstream,
		blockMode: rcodeNXDomain,
		filtering: filtering,
		blocklist: NewDomainSet(),
		whitelist: NewDomainSet(),
		blacklist: NewDomainSet(),
		ring:      util.NewRing[LogEntry](cfg.RingSize),
		now:       now,
		closed:    make(chan struct{}),
		activeTCP: make(map[net.Conn]struct{}),
		sem:       make(chan struct{}, maxConcurrentUDP),
		tcpSem:    make(chan struct{}, maxConcurrentTCP),
	}
	if cfg.BlockMode == "refused" {
		s.blockMode = rcodeRefused
	}
	s.day = util.DayFloor(now())
	var loadErrs []string
	for _, l := range cfg.Lists {
		if err := s.blocklist.LoadFile(l); err != nil {
			loadErrs = append(loadErrs, fmt.Sprintf("%s: %v", l, err))
		}
	}
	s.lastErr = strings.Join(loadErrs, "; ")
	for _, w := range cfg.Whitelist {
		_ = s.whitelist.Add(w)
	}
	for _, b := range cfg.Blacklist {
		_ = s.blacklist.Add(b)
	}
	if cfg.Resolver != nil {
		// A resolver config is only ever installed on the real-IP listener.
		if r, err := newResolver(*cfg.Resolver, now); err == nil {
			r.caFile = cfg.CAFile
			r.roots = cfg.RootCAs
			if r.roots == nil {
				r.loadRoots()
			}
			r.http = cfg.HTTPClient
			r.dialer = cfg.Dialer
			if r.bootstrap == nil && cfg.Bootstrap != nil {
				r.bootstrap = cfg.Bootstrap
			}
			if r.bootstrap == nil {
				r.bootstrap = BootstrapA(s.upstream, r.dialer)
			}
			r.setup()
			s.resolver = r
		}
	}
	return s
}

// ValidateUpstream accepts a plain RFC1035 host:port endpoint, not a DoH URL.
func ValidateUpstream(up string) error {
	host, port, err := net.SplitHostPort(up)
	if err != nil {
		return fmt.Errorf("dnsguard: upstream %q must be host:port", up)
	}
	if host == "" || port == "" {
		return fmt.Errorf("dnsguard: upstream %q must be host:port", up)
	}
	if strings.Contains(host, "/") || strings.HasPrefix(up, "http") {
		return errors.New("dnsguard: upstream must be a plain RFC1035 resolver")
	}
	if _, err := net.LookupPort("udp", port); err != nil {
		return fmt.Errorf("dnsguard: bad upstream port: %w", err)
	}
	return nil
}

// Start binds TCP and UDP on the configured address.
func (s *Server) Start() error {
	if err := ValidateUpstream(s.upstream); err != nil {
		return err
	}
	s.lifecycleMu.Lock()
	defer s.lifecycleMu.Unlock()
	if s.permanentlyClosed {
		return errors.New("dnsguard: server is closed")
	}
	s.workerMu.Lock()
	if s.started {
		s.workerMu.Unlock()
		return errors.New("dnsguard: server is already started")
	}
	s.workerMu.Unlock()

	ephemeral := strings.HasSuffix(s.cfg.Listen, ":0")
	tcp, udp := "tcp", "udp"
	if strings.HasPrefix(s.cfg.Listen, "0.0.0.0:") {
		tcp, udp = "tcp4", "udp4"
	}
	t, err := net.Listen(tcp, s.cfg.Listen)
	if err != nil {
		return err
	}
	listen := s.cfg.Listen
	if ephemeral {
		listen = t.Addr().String()
	}
	ua, err := net.ResolveUDPAddr("udp", listen)
	if err != nil {
		_ = t.Close()
		return err
	}
	u, err := net.ListenUDP(udp, ua)
	if err != nil && ephemeral {
		// On Windows with Hyper-V/WSL2, TCP and UDP have disjoint excluded
		// ephemeral ranges; fall back to an independent ephemeral UDP port.
		ua, err = net.ResolveUDPAddr("udp", s.cfg.Listen)
		if err == nil {
			u, err = net.ListenUDP("udp", ua)
		}
	}
	if err != nil {
		_ = t.Close()
		return err
	}
	var (
		upU *net.UDPConn
		upT net.Listener
	)
	if upListen := strings.TrimSpace(s.cfg.UpstreamListen); upListen != "" {
		upT, upU, err = bindLoopbackPair(upListen)
		if err != nil {
			_ = t.Close()
			_ = u.Close()
			return err
		}
	}
	s.mu.Lock()
	s.udp, s.tcp = u, t
	s.upUDP, s.upTCP = upU, upT
	s.mu.Unlock()

	closed := make(chan struct{})
	s.workerMu.Lock()
	s.closed = closed
	s.started = true
	s.closing = false
	workers := 2
	if upU != nil && upT != nil {
		workers += 2
	}
	s.wg.Add(workers)
	s.workerMu.Unlock()

	go s.serveUDP(u, closed)
	go s.serveTCP(t, closed)
	if upU != nil && upT != nil {
		go s.serveUpstreamUDP(upU, closed)
		go s.serveUpstreamTCP(upT, closed)
	}
	return nil
}

func bindLoopbackPair(addr string) (net.Listener, *net.UDPConn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, nil, fmt.Errorf("dnsguard: invalid upstream_listen %q: %w", addr, err)
	}
	if host != "127.0.0.1" && host != "::1" && !strings.EqualFold(host, "localhost") {
		return nil, nil, fmt.Errorf("dnsguard: upstream_listen %q must bind loopback only", addr)
	}
	ephemeral := port == "0"
	attempts := 1
	if ephemeral {
		attempts = 4
	}
	var lastErr error
	for i := 0; i < attempts; i++ {
		t, err := net.Listen("tcp", addr)
		if err != nil {
			lastErr = err
			continue
		}
		bound := t.Addr().String()
		ua, err := net.ResolveUDPAddr("udp", bound)
		if err != nil {
			_ = t.Close()
			return nil, nil, err
		}
		u, err := net.ListenUDP("udp", ua)
		if err == nil {
			return t, u, nil
		}
		_ = t.Close()
		lastErr = err
	}
	return nil, nil, lastErr
}

// UpstreamAddr returns the loopback-only host upstream DNS address (UDP+TCP)
// exposed to plugins via RPKG_UPSTREAM_DNS, or "" when disabled/stopped.
func (s *Server) UpstreamAddr() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.upUDP == nil {
		return ""
	}
	return s.upUDP.LocalAddr().String()
}

// StockUpstream returns the configured fallback upstream address (host:port).
func (s *Server) StockUpstream() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.upstream
}

// UDPAddr returns the bound UDP address (tests).
func (s *Server) UDPAddr() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.udp == nil {
		return ""
	}
	return s.udp.LocalAddr().String()
}

// TCPAddr returns the bound TCP address (tests).
func (s *Server) TCPAddr() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.tcp == nil {
		return ""
	}
	return s.tcp.Addr().String()
}

// Stop stops both listeners and waits for active goroutines to exit while
// keeping loaded lists, LAN hosts, stats, and the optimiser intact so Start
// can rebind later.
func (s *Server) Stop() error {
	s.lifecycleMu.Lock()
	defer s.lifecycleMu.Unlock()
	return s.stopLocked()
}

func (s *Server) stopLocked() error {
	s.workerMu.Lock()
	if !s.started {
		s.workerMu.Unlock()
		return nil
	}
	s.closing = true
	closed := s.closed
	s.closed = nil
	connections := make([]net.Conn, 0, len(s.activeTCP))
	for conn := range s.activeTCP {
		connections = append(connections, conn)
	}
	s.workerMu.Unlock()

	if closed != nil {
		close(closed)
	}
	for _, conn := range connections {
		_ = conn.Close()
	}

	s.mu.Lock()
	u, t := s.udp, s.tcp
	upU, upT := s.upUDP, s.upTCP
	s.udp, s.tcp = nil, nil
	s.upUDP, s.upTCP = nil, nil
	s.mu.Unlock()
	if u != nil {
		_ = u.Close()
	}
	if t != nil {
		_ = t.Close()
	}
	if upU != nil {
		_ = upU.Close()
	}
	if upT != nil {
		_ = upT.Close()
	}

	s.wg.Wait()

	s.workerMu.Lock()
	s.closed = make(chan struct{})
	s.started = false
	s.closing = false
	s.workerMu.Unlock()
	return nil
}

// Close permanently stops both listeners and releases the resolver's idle
// connections.
func (s *Server) Close() error {
	s.lifecycleMu.Lock()
	defer s.lifecycleMu.Unlock()
	s.permanentlyClosed = true
	_ = s.stopLocked()
	// Every in-flight query is done, so no DoH request can start again: drop
	// the transport's idle sockets.  Guarded by resMu because a concurrent
	// ApplyResolverConfig may still be swapping the resolver.
	if r := s.getResolver(); r != nil {
		r.Close()
	}
	if r2 := s.getWAN2Resolver(); r2 != nil {
		r2.Close()
	}
	return nil
}

// startWorker reserves a shutdown-tracked slot for an admitted request or
// connection. Close marks the server as closing under the same lock before it
// waits, so no worker can be added after Wait begins.
func (s *Server) startWorker() bool {
	s.workerMu.Lock()
	defer s.workerMu.Unlock()
	if s.closing {
		return false
	}
	s.wg.Add(1)
	return true
}

func (s *Server) startTCPWorker(conn net.Conn) bool {
	s.workerMu.Lock()
	defer s.workerMu.Unlock()
	if s.closing {
		return false
	}
	s.wg.Add(1)
	s.activeTCP[conn] = struct{}{}
	return true
}

func (s *Server) finishTCPWorker(conn net.Conn) {
	s.workerMu.Lock()
	delete(s.activeTCP, conn)
	s.workerMu.Unlock()
	s.wg.Done()
}

func (s *Server) serveUDP(c *net.UDPConn, closed <-chan struct{}) {
	defer s.wg.Done()
	buf := make([]byte, 4097)
	for {
		n, addr, err := c.ReadFromUDP(buf)
		if err != nil {
			select {
			case <-closed:
				return
			default:
				continue
			}
		}
		if n == len(buf) {
			if resp := ErrorResponse(buf[:n], rcodeFormErr); resp != nil {
				_, _ = c.WriteToUDP(resp, addr)
			}
			continue
		}
		select {
		case s.sem <- struct{}{}:
			if !s.startWorker() {
				<-s.sem
				return
			}
			msg := append([]byte(nil), buf[:n]...)
			go func() {
				defer s.wg.Done()
				defer func() { <-s.sem }()
				resp := s.Process(msg, addr.IP.String(), "udp")
				if resp != nil {
					_, _ = c.WriteToUDP(resp, addr)
				}
			}()
		default:
			// Saturated: answer SERVFAIL immediately rather than dropping.
			if resp := ErrorResponse(buf[:n], rcodeServFail); resp != nil {
				_, _ = c.WriteToUDP(resp, addr)
			}
		}
	}
}

func (s *Server) serveTCP(l net.Listener, closed <-chan struct{}) {
	defer s.wg.Done()
	for {
		conn, err := l.Accept()
		if err != nil {
			select {
			case <-closed:
				return
			default:
				continue
			}
		}
		select {
		case s.tcpSem <- struct{}{}:
			if !s.startTCPWorker(conn) {
				<-s.tcpSem
				_ = conn.Close()
				return
			}
		default:
			// Bound TCP clients separately so idle connections cannot starve UDP.
			_ = conn.Close()
			continue
		}
		go s.handleTCP(conn, closed)
	}
}

func (s *Server) handleTCP(c net.Conn, closed <-chan struct{}) {
	defer s.finishTCPWorker(c)
	defer func() { <-s.tcpSem }()
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(15 * time.Second))
	for {
		select {
		case <-closed:
			return
		default:
		}
		var lb [2]byte
		if _, err := io.ReadFull(c, lb[:]); err != nil {
			return
		}
		n := int(binary.BigEndian.Uint16(lb[:]))
		if n < 12 || n > 4096 {
			return
		}
		msg := make([]byte, n)
		if _, err := io.ReadFull(c, msg); err != nil {
			return
		}
		resp := s.Process(msg, clientIP(c.RemoteAddr()), "tcp")
		if resp == nil {
			return
		}
		var out [2]byte
		binary.BigEndian.PutUint16(out[:], uint16(len(resp)))
		if _, err := c.Write(out[:]); err != nil {
			return
		}
		if _, err := c.Write(resp); err != nil {
			return
		}
	}
}

func clientIP(a net.Addr) string {
	if a == nil {
		return ""
	}
	host, _, err := net.SplitHostPort(a.String())
	if err != nil {
		return a.String()
	}
	return host
}

func (s *Server) serveUpstreamUDP(c *net.UDPConn, closed <-chan struct{}) {
	defer s.wg.Done()
	buf := make([]byte, 4097)
	for {
		n, addr, err := c.ReadFromUDP(buf)
		if err != nil {
			select {
			case <-closed:
				return
			default:
				continue
			}
		}
		if n == len(buf) {
			if resp := ErrorResponse(buf[:n], rcodeFormErr); resp != nil {
				_, _ = c.WriteToUDP(resp, addr)
			}
			continue
		}
		select {
		case s.sem <- struct{}{}:
			if !s.startWorker() {
				<-s.sem
				return
			}
			msg := append([]byte(nil), buf[:n]...)
			go func() {
				defer s.wg.Done()
				defer func() { <-s.sem }()
				resp := s.ProcessUpstream(msg, "udp")
				if resp != nil {
					_, _ = c.WriteToUDP(resp, addr)
				}
			}()
		default:
			if resp := ErrorResponse(buf[:n], rcodeServFail); resp != nil {
				_, _ = c.WriteToUDP(resp, addr)
			}
		}
	}
}

func (s *Server) serveUpstreamTCP(l net.Listener, closed <-chan struct{}) {
	defer s.wg.Done()
	for {
		conn, err := l.Accept()
		if err != nil {
			select {
			case <-closed:
				return
			default:
				continue
			}
		}
		select {
		case s.tcpSem <- struct{}{}:
			if !s.startTCPWorker(conn) {
				<-s.tcpSem
				_ = conn.Close()
				return
			}
		default:
			_ = conn.Close()
			continue
		}
		go s.handleUpstreamTCP(conn, closed)
	}
}

func (s *Server) handleUpstreamTCP(c net.Conn, closed <-chan struct{}) {
	defer s.finishTCPWorker(c)
	defer func() { <-s.tcpSem }()
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(15 * time.Second))
	for {
		select {
		case <-closed:
			return
		default:
		}
		var lb [2]byte
		if _, err := io.ReadFull(c, lb[:]); err != nil {
			return
		}
		n := int(binary.BigEndian.Uint16(lb[:]))
		if n < 12 || n > 4096 {
			return
		}
		msg := make([]byte, n)
		if _, err := io.ReadFull(c, msg); err != nil {
			return
		}
		resp := s.ProcessUpstream(msg, "tcp")
		if resp == nil {
			return
		}
		var out [2]byte
		binary.BigEndian.PutUint16(out[:], uint16(len(resp)))
		if _, err := c.Write(out[:]); err != nil {
			return
		}
		if _, err := c.Write(resp); err != nil {
			return
		}
	}
}

// ProcessUpstream resolves a raw DNS message directly through the host's
// configured optimiser (LRU cache + probed DoT/DoH/UDP/stock upstreams) without
// adblock filtering, LAN-host overrides, or plugin DNS forwarding. Bound only
// to loopback so plugins can share the host resolver without forwarding loops.
func (s *Server) ProcessUpstream(msg []byte, network string) []byte {
	if s.policy != nil {
		s = s.policy
	}
	q, err := parseQueryView(msg)
	if err != nil {
		return ErrorResponse(msg, rcodeFormErr)
	}
	var resp []byte
	var ferr error
	if r := s.getResolver(); r != nil {
		resp, _, _, _, ferr = r.resolve(msg, q, network)
	} else {
		resp, _, ferr = s.forward(msg, network)
	}
	if ferr != nil {
		return BuildResponse(q, rcodeServFail)
	}
	if network == "udp" && len(resp) > q.maxUDPSize() {
		resp = truncateUDPResponse(q, resp)
	}
	return resp
}

// Process answers one raw DNS message.  It is exported so the HTTP layer and
// tests can exercise policy without sockets.
func (s *Server) Process(msg []byte, client, network string) []byte {
	listener := "real"
	resolver := s
	if s.policy != nil {
		listener = "smart"
		s = s.policy
	}
	q, err := parseQueryView(msg)
	if err != nil {
		return ErrorResponse(msg, rcodeFormErr)
	}
	// LAN custom domains answer locally on BOTH listeners, before any block
	// decision or upstream/cache forwarding.  This keeps :1055 away from the
	// plugin upstream for hairpin/NAT names while every other query still
	// follows the Smart path unchanged.
	entry, host := s.queryDecision(q, client, listener)
	if host.IsValid() {
		return s.hostResponse(q, entry, host)
	}
	if entry.RCode != rcodeNoError {
		s.log(entry)
		return BuildResponse(q, entry.RCode)
	}
	start := time.Now()
	var resp []byte
	var retried bool
	var upstreamName string
	var cached bool
	var ferr error
	if resolver == s {
		resp = s.pluginAnswer(client, msg, q)
	}
	if resp != nil {
		upstreamName = "plugin"
	} else if resolver == s && s.isWAN2Client(client) {
		if r2 := s.getWAN2Resolver(); r2 != nil {
			resp, retried, upstreamName, cached, ferr = r2.resolve(msg, q, network)
			if upstreamName != "" {
				upstreamName = "wan2:" + upstreamName
			}
		} else if r := resolver.getResolver(); r != nil {
			resp, retried, upstreamName, cached, ferr = r.resolve(msg, q, network)
		} else {
			resp, retried, ferr = resolver.forward(msg, network)
			upstreamName = resolver.upstream
		}
	} else if r := resolver.getResolver(); r != nil {
		resp, retried, upstreamName, cached, ferr = r.resolve(msg, q, network)
	} else {
		resp, retried, ferr = resolver.forward(msg, network)
		upstreamName = resolver.upstream
	}
	entry.ElapsedMS = time.Since(start).Milliseconds()
	entry.Retried = retried
	entry.Upstream = upstreamName
	entry.Cached = cached
	if ferr != nil {
		resp = BuildResponse(q, rcodeServFail)
	}
	if ferr == nil && network == "udp" && len(resp) > q.maxUDPSize() {
		resp = truncateUDPResponse(q, resp)
	}
	entry.RCode = ResponseRCode(resp)
	if ferr == nil && entry.RCode == rcodeNoError {
		if ips := AnswerIPs(resp); len(ips) > 0 {
			if len(ips) > 4 {
				ips = ips[:4]
			}
			entry.Answers = ips
		}
	}
	if entry.RCode != rcodeNoError && entry.RCode != rcodeNXDomain {
		entry.Action = "error"
		entry.Reason = ""
		if ferr != nil {
			entry.Reason = "上游解析失败"
			if timedOut(ferr) {
				entry.Reason = "上游解析超时"
			}
		}
	}
	if listener == "real" && !entry.Cached {
		s.noteOutcome(entry.Action == "error", entry.Retried)
	}
	s.log(entry)
	return resp
}

// Keep only outcome bits from uncached, forwarded queries. No log or
// observation of client, name, answer or upstream is needed by health.
type resolverOutcome struct {
	at              time.Time
	failed, retried bool
}

func (s *Server) noteOutcome(failed, retried bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.recent[s.nextOutcome] = resolverOutcome{s.now(), failed, retried}
	s.nextOutcome = (s.nextOutcome + 1) % len(s.recent)
}

func (s *Server) RecentOutcomes() (samples, failures, retries int) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	now := s.now()
	for _, q := range s.recent {
		if age := now.Sub(q.at); q.at.IsZero() || age < 0 || age > 2*time.Minute {
			continue
		}
		samples++
		if q.failed {
			failures++
		} else if q.retried {
			retries++
		}
	}
	return
}

// getResolver returns the active optimiser, or nil on the legacy/Smart path.
func (s *Server) getResolver() *resolver {
	s.resMu.RLock()
	defer s.resMu.RUnlock()
	return s.resolver
}

func (s *Server) getWAN2Resolver() *resolver {
	s.resMu.RLock()
	defer s.resMu.RUnlock()
	return s.wan2
}

func (s *Server) isWAN2Client(client string) bool {
	if client == "" {
		return false
	}
	s.resMu.RLock()
	_, ok := s.wan2Clients[client]
	s.resMu.RUnlock()
	return ok
}

// ApplyWAN2ResolverConfig installs or disables the optional secondary-WAN
// resolver (with its own SO_MARK-pinned transport and isolated cache) along
// with the set of LAN client IPv4s routed through WAN2.
func (s *Server) ApplyWAN2ResolverConfig(cfg *ResolverConfig, clients []string) error {
	clientSet := make(map[string]struct{}, len(clients))
	for _, ip := range clients {
		if ip = strings.TrimSpace(ip); ip != "" {
			clientSet[ip] = struct{}{}
		}
	}
	if cfg == nil {
		s.resMu.Lock()
		old := s.wan2
		s.wan2 = nil
		s.wan2Clients = nil
		s.resMu.Unlock()
		if old != nil {
			old.Close()
		}
		return nil
	}
	r, err := newResolver(*cfg, s.now)
	if err != nil {
		return err
	}
	s.resMu.RLock()
	prev := s.wan2
	primary := s.resolver
	s.resMu.RUnlock()
	if prev != nil {
		r.roots = prev.roots
		r.inheritMetrics(prev)
	} else if primary != nil {
		r.roots = primary.roots
	} else {
		r.roots = s.cfg.RootCAs
	}
	if r.roots == nil {
		r.caFile = s.cfg.CAFile
		r.loadRoots()
	}
	if s.cfg.HTTPClient != nil {
		r.http = s.cfg.HTTPClient
	}
	if s.cfg.Dialer != nil {
		r.dialer = s.cfg.Dialer
	} else if cfg.OutboundMark != 0 {
		r.dialer = NewMarkedDialer(cfg.OutboundMark, upstreamTimeout)
	}
	if s.cfg.Bootstrap != nil {
		r.bootstrap = s.cfg.Bootstrap
	} else {
		bootAddr := cfg.StockAddress
		if bootAddr == "" {
			bootAddr = s.upstream
		}
		r.bootstrap = BootstrapA(bootAddr, r.dialer)
	}
	r.setup()
	s.resMu.Lock()
	old := s.wan2
	s.wan2 = r
	s.wan2Clients = clientSet
	s.resMu.Unlock()
	if old != nil && old.http != r.http {
		old.Close()
	}
	return nil
}

// UpdateWAN2Clients refreshes the LAN IPv4 set routed through the WAN2 resolver
// without dropping the WAN2 cache or idle HTTP/2 connections.
func (s *Server) UpdateWAN2Clients(clients []string) {
	clientSet := make(map[string]struct{}, len(clients))
	for _, ip := range clients {
		if ip = strings.TrimSpace(ip); ip != "" {
			clientSet[ip] = struct{}{}
		}
	}
	s.resMu.Lock()
	s.wan2Clients = clientSet
	s.resMu.Unlock()
}

// WAN2CacheStats reports the secondary-WAN LRU cache counters.
func (s *Server) WAN2CacheStats() CacheStats {
	if r := s.getWAN2Resolver(); r != nil && r.cache != nil {
		return r.cache.Stats()
	}
	return CacheStats{}
}

// WAN2UpstreamHealth reports per-upstream health metrics for the WAN2 resolver.
func (s *Server) WAN2UpstreamHealth() []Health {
	if r := s.getWAN2Resolver(); r != nil {
		return r.Health()
	}
	return nil
}

// WAN2ResolverEnabled reports whether a dedicated WAN2 resolver is active.
func (s *Server) WAN2ResolverEnabled() bool { return s.getWAN2Resolver() != nil }

// Smart shares all decisions, counters and the log ring with the real-IP
// listener, but forwards allowed queries to the local Fake-IP resolver.  It
// never receives a resolver config, so :1055 can neither read nor write the
// :1054 real-IP cache and never bypasses the external upstream.
func (s *Server) Smart(listen, upstream string) *Server {
	smart := New(Config{Listen: listen, Upstream: upstream, RingSize: 1})
	smart.policy = s
	return smart
}

// ApplyResolverConfig swaps the optimiser config at runtime without touching
// the listeners.  The old cache is dropped so a policy change takes effect
// immediately.  The new resolver is fully initialised before publishing so
// concurrent queries never observe a half-built transport.
func (s *Server) ApplyResolverConfig(cfg ResolverConfig) error {
	r, err := newResolver(cfg, s.now)
	if err != nil {
		return err
	}
	s.resMu.RLock()
	prev := s.resolver
	s.resMu.RUnlock()
	if prev != nil {
		// Reuse the already-verified CA pool, dialer and bootstrap hook so a
		// runtime edit never re-reads flash.
		r.roots, r.dialer, r.bootstrap = prev.roots, prev.dialer, prev.bootstrap
		if s.cfg.HTTPClient != nil {
			r.http = s.cfg.HTTPClient
		}
		r.inheritMetrics(prev)
	} else {
		r.roots, r.http, r.dialer, r.bootstrap = s.cfg.RootCAs, s.cfg.HTTPClient, s.cfg.Dialer, s.cfg.Bootstrap
	}
	if r.roots == nil {
		r.caFile = s.cfg.CAFile
		r.loadRoots()
	}
	if r.bootstrap == nil {
		r.bootstrap = BootstrapA(s.upstream, r.dialer)
	}
	r.setup()
	s.resMu.Lock()
	old := s.resolver
	s.resolver = r
	s.resMu.Unlock()
	s.mu.Lock()
	clear(s.recent[:])
	s.mu.Unlock()
	if old != nil && old.http != r.http {
		old.Close()
	}
	return nil
}

// inheritMetrics copies per-ID health from a previous resolver generation so a
// config edit does not reset every EWMA to zero.
func (r *resolver) inheritMetrics(old *resolver) {
	prev := make(map[string]*upstream, len(old.upstreams))
	for _, u := range old.upstreams {
		prev[u.id] = u
	}
	for _, u := range r.upstreams {
		if p, ok := prev[u.id]; ok && p.address == u.address {
			u.metrics.ewma.Store(p.metrics.ewma.Load())
			u.metrics.lastRTT.Store(p.metrics.lastRTT.Load())
			u.metrics.queries.Store(p.metrics.queries.Load())
			u.metrics.errs.Store(p.metrics.errs.Load())
			u.metrics.consecutiveFails.Store(p.metrics.consecutiveFails.Load())
		}
	}
}

// CacheStats reports the in-memory LRU counters (zero on the Smart path).
func (s *Server) CacheStats() CacheStats {
	if r := s.getResolver(); r != nil && r.cache != nil {
		return r.cache.Stats()
	}
	return CacheStats{}
}

// ClearCache drops the real-IP cache (both primary and optional WAN2) and
// reports how many entries were freed.
func (s *Server) ClearCache() int {
	cleared := 0
	if r := s.getResolver(); r != nil && r.cache != nil {
		cleared += r.cache.Clear()
	}
	if r2 := s.getWAN2Resolver(); r2 != nil && r2.cache != nil {
		cleared += r2.cache.Clear()
	}
	return cleared
}

// UpstreamHealth reports per-upstream metrics for the DNS panel.
func (s *Server) UpstreamHealth() []Health {
	if r := s.getResolver(); r != nil {
		return r.Health()
	}
	return nil
}

// ResolverEnabled reports whether the multi-upstream optimiser is active.
func (s *Server) ResolverEnabled() bool { return s.getResolver() != nil }

// resolve consults the cache, then the strategy chain, then stores a cacheable
// answer.  It is only reachable from the :1054 listener.
func (r *resolver) resolve(query []byte, q Query, network string) ([]byte, bool, string, bool, error) {
	ctx, cancel := context.WithTimeout(context.Background(), queryBudget)
	defer cancel()
	cacheable := r.cache != nil && q.Opcode == 0 && q.Flags&flagOpcode == 0
	var key string
	now := r.now()
	if cacheable {
		key = cacheKey(q)
		if resp, ok := r.cache.Get(key, q.ID, now); ok {
			return resp, false, "cache", true, nil
		}
	}
	resp, retried, winner, err := r.exchange(ctx, query, network)
	if err != nil {
		return nil, retried, "", false, err
	}
	if cacheable {
		r.cache.Put(key, resp, now)
	}
	return resp, retried, winner, false, nil
}

func (s *Server) SetImport(rules *Import) {
	s.SetImportVersion(rules, ImportVersion{})
}

// SetImportVersion publishes the matcher and its descriptor in one step.
func (s *Server) SetImportVersion(rules *Import, version ImportVersion) {
	s.mu.Lock()
	version.Generation = 1
	if s.version != nil {
		version.Generation = s.version.Generation + 1
	}
	if version.Sources != 1 {
		version.Slot = 0
	}
	s.version = &version
	s.imported = rules
	s.mu.Unlock()
	s.ClearCache()
}

// SetHosts replaces the LAN custom-domain override table atomically.  The
// :1055 Smart listener shares this policy parent, so both listeners answer the
// same names locally.  The real-IP cache is dropped so a stale public answer
// can never outlive an edit.
func (s *Server) SetHosts(entries []HostEntry) {
	if s.policy != nil {
		s.policy.SetHosts(entries)
		return
	}
	next := make(map[string]netip.Addr, len(entries))
	for _, e := range entries {
		if e.Domain == "" || !e.IP.IsValid() {
			continue
		}
		next[e.Domain] = e.IP
	}
	s.mu.Lock()
	s.hosts = next
	s.mu.Unlock()
	s.ClearCache()
}

// HostCount reports the number of active LAN overrides (diagnostics).
func (s *Server) HostCount() int {
	if s.policy != nil {
		return s.policy.HostCount()
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.hosts)
}

// Resolve ownership, policy and the active list version under the same lock,
// before any upstream work. Both listeners use their common policy parent.
func (s *Server) queryDecision(q Query, client, listener string) (LogEntry, netip.Addr) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	entry := LogEntry{Domain: q.Name, QType: q.QType, Client: client, Listener: listener, client: s.clients[client]}
	name := strings.TrimSuffix(q.Name, ".")
	ip := s.hosts[name]
	// Separate host-only browser cookies across independently managed services.
	if id, ok := strings.CutSuffix(name, ".rpkg.home.arpa"); ok && s.cfg.PluginHost != nil {
		ip = s.cfg.PluginHost(id)
		if !ip.Is4() || !ip.IsPrivate() {
			entry.RCode, entry.Action, entry.Reason = rcodeNXDomain, "blocked", "inactive plugin"
			entry.policy = QueryPolicy{Filtering: s.filtering, Action: entry.Action, Reason: entry.Reason}
			return entry, netip.Addr{}
		}
	}
	if ip.IsValid() {
		entry.Action, entry.Reason = "allowed", "lan host"
	} else {
		entry.RCode, entry.Action, entry.Reason = s.decide(q.Name)
	}
	entry.policy = QueryPolicy{Filtering: s.filtering, Action: entry.Action, Reason: entry.Reason}
	if entry.Reason == "imported list" || entry.Reason == "list exception" {
		entry.policy.List = s.version
	}
	return entry, ip
}

// hostResponse answers the matching A/AAAA record or NOERROR/NODATA for every
// other QType so a hairpin domain never leaks a public AAAA/HTTPS record.
func (s *Server) hostResponse(q Query, entry LogEntry, ip netip.Addr) []byte {
	var resp []byte
	var answers []string
	switch {
	case ip.Is4() && q.QType == typeA:
		resp = BuildAnswer(q, typeA, ip.AsSlice(), hostTTL)
		answers = []string{ip.String()}
	case ip.Is6() && q.QType == typeAAAA:
		resp = BuildAnswer(q, typeAAAA, ip.AsSlice(), hostTTL)
		answers = []string{ip.String()}
	default:
		// NODATA: authoritative NOERROR with an empty answer section.
		resp = BuildResponse(q, rcodeNoError)
	}
	entry.Upstream, entry.Answers = "lan-host", answers
	s.log(entry)
	return resp
}

// SetFiltering toggles adblock domain filtering without affecting LAN host
// overrides or the multi-upstream DNS optimiser.  Smart listeners delegate to
// their shared policy parent.
func (s *Server) SetFiltering(enabled bool) {
	if s.policy != nil {
		s.policy.SetFiltering(enabled)
		return
	}
	s.mu.Lock()
	changed := s.filtering != enabled
	s.filtering = enabled
	s.mu.Unlock()
	if changed {
		s.ClearCache()
	}
}

// Filtering reports whether adblock domain filtering is enabled.
func (s *Server) Filtering() bool {
	if s.policy != nil {
		return s.policy.Filtering()
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.filtering
}

func (s *Server) decide(name string) (int, string, string) {
	if !s.filtering {
		return rcodeNoError, "allowed", ""
	}
	if !s.pausedTo.IsZero() && s.now().Before(s.pausedTo) {
		return rcodeNoError, "paused", "global adblock pause"
	}
	// ParseQuery has already lowercased the question.
	name = strings.TrimSuffix(name, ".")
	if s.whitelist.hasNormalized(name) {
		return rcodeNoError, "whitelisted", "user whitelist"
	}
	if s.blacklist.hasNormalized(name) {
		return s.blockMode, "blacklisted", "user blacklist"
	}
	if r := s.imported; r != nil {
		if r.Allow.hasNormalized(name) {
			return rcodeNoError, "whitelisted", "list exception"
		}
		if r.Block.hasNormalized(name) {
			return s.blockMode, "blocked", "imported list"
		}
	}
	if s.blocklist.hasNormalized(name) {
		return s.blockMode, "blocked", "list match"
	}
	return rcodeNoError, "allowed", ""
}

func timedOut(err error) bool {
	return errors.Is(err, os.ErrDeadlineExceeded) || errors.Is(err, context.DeadlineExceeded)
}

// One deadline covers retries and truncated UDP replies. Always use the same
// upstream so a smart client never crosses over to the real-IP resolver.
func (s *Server) forward(query []byte, network string) ([]byte, bool, error) {
	deadline := time.Now().Add(3 * time.Second)
	if network == "tcp" {
		resp, err := s.forwardTCP(query, deadline)
		// The stock resolver only listens on UDP.
		if !errors.Is(err, syscall.ECONNREFUSED) {
			return resp, false, err
		}
		resp, err = s.forwardUDP(query, deadline)
		if err == nil && ResponseTruncated(resp) {
			return nil, false, errors.New("dnsguard: truncated UDP response without TCP upstream")
		}
		return resp, false, err
	}
	resp, err := s.forwardUDP(query, deadline.Add(-1800*time.Millisecond))
	retry := timedOut(err) || ResponseRCode(resp) == rcodeServFail
	if retry {
		if err == nil && time.Until(deadline) > 50*time.Millisecond {
			time.Sleep(50 * time.Millisecond)
		}
		resp, err = s.forwardUDP(query, deadline)
	}
	if err == nil && ResponseTruncated(resp) {
		resp, err = s.forwardTCP(query, deadline)
	}
	return resp, retry, err
}

// Only scratch space is shared. Each query owns its socket and response.
type upstreamBuffer [4096 + 1]byte // Extra byte distinguishes oversize replies.

var udpScratch = sync.Pool{New: func() any { return new(upstreamBuffer) }}

func (s *Server) forwardUDP(query []byte, deadline time.Time) ([]byte, error) {
	ctx, cancel := context.WithDeadline(context.Background(), deadline)
	defer cancel()
	var d net.Dialer
	conn, err := d.DialContext(ctx, "udp", s.upstream)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(deadline)
	if _, err := conn.Write(query); err != nil {
		return nil, err
	}
	buf := udpScratch.Get().(*upstreamBuffer)
	defer udpScratch.Put(buf)
	n, err := conn.Read(buf[:])
	if err != nil {
		return nil, err
	}
	if n == len(buf) {
		// A larger datagram may have been shortened by Read.
		buf[2] |= 0x02
	}
	if n < 12 || binary.BigEndian.Uint16(buf[0:2]) != binary.BigEndian.Uint16(query[0:2]) || buf[2]&0x80 == 0 {
		return nil, errors.New("dnsguard: invalid upstream response")
	}
	return append([]byte(nil), buf[:n]...), nil
}

func (s *Server) forwardTCP(query []byte, deadline time.Time) ([]byte, error) {
	ctx, cancel := context.WithDeadline(context.Background(), deadline)
	defer cancel()
	var d net.Dialer
	conn, err := d.DialContext(ctx, "tcp", s.upstream)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(deadline)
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
	if binary.BigEndian.Uint16(resp[0:2]) != binary.BigEndian.Uint16(query[0:2]) || resp[2]&0x80 == 0 || ResponseTruncated(resp) {
		return nil, errors.New("dnsguard: invalid upstream TCP response")
	}
	return resp, nil
}

func (s *Server) rollDayLocked(now time.Time) {
	day := util.DayFloor(now)
	if !day.Equal(s.day) {
		s.day = day
		s.blocked = 0
		s.allowed = 0
		s.failed, s.recovered = 0, 0
	}
}

// Count completed queries in the same day as their log timestamp.
func (s *Server) log(e LogEntry) {
	s.mu.Lock()
	e.Time = s.now()
	s.rollDayLocked(e.Time)
	switch e.Action {
	case "blocked", "blacklisted":
		s.blocked++
		s.blockedT++
	case "error":
		s.failed++
	default:
		s.allowed++
		s.allowedT++
		if e.Retried {
			s.recovered++
		}
	}
	s.mu.Unlock()
	s.ring.Add(e)
}

// Pause stops blocking for d (the UI uses 5 minutes).
func (s *Server) Pause(d time.Duration) time.Time {
	if d <= 0 {
		d = 5 * time.Minute
	}
	until := s.now().Add(d)
	s.mu.Lock()
	s.pausedTo = until
	s.mu.Unlock()
	s.ClearCache()
	return until
}

// Resume clears the pause immediately.
func (s *Server) Resume() {
	s.mu.Lock()
	s.pausedTo = time.Time{}
	s.mu.Unlock()
	s.ClearCache()
}

// Paused returns the pause state and remaining seconds.
func (s *Server) Paused() (bool, *time.Time, int) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.pausedTo.IsZero() || !s.now().Before(s.pausedTo) {
		return false, nil, 0
	}
	u := s.pausedTo
	return true, &u, int(u.Sub(s.now()).Seconds() + 0.999)
}

// Stats returns counters and pause state.
func (s *Server) Stats() Stats {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	s.rollDayLocked(now)
	st := Stats{
		BlockedToday:   s.blocked,
		AllowedToday:   s.allowed,
		ErrorsToday:    s.failed,
		RecoveredToday: s.recovered,
		BlockedTotal:   s.blockedT,
		AllowedTotal:   s.allowedT,
	}
	if !s.pausedTo.IsZero() && now.Before(s.pausedTo) {
		u := s.pausedTo
		st.Paused = true
		st.PausedUntil = &u
		st.PauseLeft = int(u.Sub(now).Seconds() + 0.999)
	}
	return st
}

// Entries returns the newest n log entries.
func (s *Server) Entries(n int) []LogEntry {
	if n <= 0 {
		n = 100
	}
	return s.ring.Tail(n)
}

// FilterEntries returns up to f.Limit (default 100) newest matching log entries
// in chronological (oldest-first) order.
func (s *Server) FilterEntries(f LogFilter) []LogEntry {
	if s.policy != nil {
		return s.policy.FilterEntries(f)
	}
	limit := f.Limit
	if limit <= 0 {
		limit = 100
	}
	domainNeedle := strings.ToLower(strings.TrimSpace(f.DomainContains))
	clientIP := strings.TrimSpace(f.ClientIP)
	action := strings.TrimSpace(f.Action)
	listener := strings.TrimSpace(f.Listener)

	all := s.ring.Snapshot()
	matched := make([]LogEntry, 0, min(len(all), limit))
	for _, e := range all {
		if domainNeedle != "" && !strings.Contains(strings.ToLower(e.Domain), domainNeedle) {
			continue
		}
		if clientIP != "" && e.Client != clientIP {
			continue
		}
		if action != "" && !strings.EqualFold(e.Action, action) {
			continue
		}
		if listener != "" && !strings.EqualFold(e.Listener, listener) {
			continue
		}
		matched = append(matched, e)
	}
	if len(matched) > limit {
		matched = matched[len(matched)-limit:]
	}
	return matched
}

// ClearLogs empties the in-memory ring.
func (s *Server) ClearLogs() { s.ring.Reset() }

// SetBlockMode selects nxdomain or refused.
func (s *Server) SetBlockMode(mode string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	switch mode {
	case "nxdomain":
		s.blockMode = rcodeNXDomain
	case "refused":
		s.blockMode = rcodeRefused
	default:
		return fmt.Errorf("dnsguard: unsupported block mode %q", mode)
	}
	s.cfg.BlockMode = mode
	return nil
}

// BlockMode returns the active block response.
func (s *Server) BlockMode() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.blockMode == rcodeRefused {
		return "refused"
	}
	return "nxdomain"
}

// AddWhitelist adds and persists (caller persists config).
func (s *Server) AddWhitelist(d string) error {
	n, err := NormalizeDomain(d)
	if err != nil {
		return err
	}
	s.mu.Lock()
	s.whitelist.Add(n)
	s.blacklist.Remove(n)
	s.mu.Unlock()
	s.ClearCache()
	return nil
}

// RemoveWhitelist removes d from the whitelist.
func (s *Server) RemoveWhitelist(d string) error {
	n, err := NormalizeDomain(d)
	if err != nil {
		return err
	}
	s.mu.Lock()
	s.whitelist.Remove(n)
	s.mu.Unlock()
	s.ClearCache()
	return nil
}

// AddBlacklist adds d to the user block list.
func (s *Server) AddBlacklist(d string) error {
	n, err := NormalizeDomain(d)
	if err != nil {
		return err
	}
	s.mu.Lock()
	s.blacklist.Add(n)
	s.whitelist.Remove(n)
	s.mu.Unlock()
	s.ClearCache()
	return nil
}

// RemoveBlacklist removes d.
func (s *Server) RemoveBlacklist(d string) error {
	n, err := NormalizeDomain(d)
	if err != nil {
		return err
	}
	s.mu.Lock()
	s.blacklist.Remove(n)
	s.mu.Unlock()
	s.ClearCache()
	return nil
}

// SetManualRules atomically replaces both manual whitelist and blacklist sets
// (used during in-process configuration snapshot hot-reloads).
func (s *Server) SetManualRules(whitelist, blacklist []string) {
	wl := NewDomainSet()
	for _, d := range whitelist {
		if n, err := NormalizeDomain(d); err == nil {
			wl.Add(n)
		}
	}
	bl := NewDomainSet()
	for _, d := range blacklist {
		if n, err := NormalizeDomain(d); err == nil {
			bl.Add(n)
		}
	}
	s.mu.Lock()
	s.whitelist = wl
	s.blacklist = bl
	s.cfg.Whitelist = append([]string(nil), whitelist...)
	s.cfg.Blacklist = append([]string(nil), blacklist...)
	s.mu.Unlock()
	s.ClearCache()
}

// ReloadLists rebuilds the list set atomically.
func (s *Server) ReloadLists(paths []string) (int, []string) {
	set := NewDomainSet()
	errs := []string{}
	for _, p := range paths {
		if err := set.LoadFile(p); err != nil {
			errs = append(errs, fmt.Sprintf("%s: %v", p, err))
		}
	}
	s.mu.Lock()
	s.blocklist = set
	s.cfg.Lists = append([]string(nil), paths...)
	if len(errs) > 0 {
		s.lastErr = strings.Join(errs, "; ")
	} else {
		s.lastErr = ""
	}
	s.mu.Unlock()
	s.ClearCache()
	return set.Len(), errs
}

// WhitelistDomains returns a copy of the whitelist entries (for persistence).
func (s *Server) WhitelistDomains() []string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]string, 0, s.whitelist.Len())
	for d := range s.whitelist.exact {
		out = append(out, d)
	}
	for d := range s.whitelist.suffix {
		out = append(out, d)
	}
	return out
}

// BlacklistDomains returns a copy of the user blacklist entries.
func (s *Server) BlacklistDomains() []string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]string, 0, s.blacklist.Len())
	for d := range s.blacklist.exact {
		out = append(out, d)
	}
	for d := range s.blacklist.suffix {
		out = append(out, d)
	}
	return out
}

// Status is a convenience aggregate for the HTTP layer.
func (s *Server) Status(enabled bool) model.AdblockStatus {
	st := s.Stats()
	s.mu.RLock()
	mode := "nxdomain"
	if s.blockMode == rcodeRefused {
		mode = "refused"
	}
	out := model.AdblockStatus{
		Enabled:          enabled,
		Paused:           st.Paused,
		PausedUntil:      st.PausedUntil,
		PauseRemainingS:  st.PauseLeft,
		BlockMode:        mode,
		BlockedToday:     st.BlockedToday,
		AllowedToday:     st.AllowedToday,
		ErrorsToday:      st.ErrorsToday,
		RecoveredToday:   st.RecoveredToday,
		BlocklistDomains: s.blocklist.Len(),
		WhitelistDomains: s.whitelist.Len(),
		BlacklistDomains: s.blacklist.Len(),
		Lists:            append([]string(nil), s.cfg.Lists...),
		LastError:        s.lastErr,
	}
	if s.imported != nil {
		out.BlocklistDomains += s.imported.Block.Len()
	}
	s.mu.RUnlock()
	return out
}
