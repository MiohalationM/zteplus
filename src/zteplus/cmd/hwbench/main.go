// Command hwbench is a standalone, pure-stdlib, zero-flash-wear hardware and
// production dnsguard stress benchmark CLI for ZTEPlus routers.
//
// It operates strictly in RAM (0 B writes to /Plugin or any flash path) and
// emits either Markdown tables ready for docs/devices/<BOARD>.md §4 or
// structured JSON via -json.
package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"math/big"
	"net"
	"net/http"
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
	"time"

	"zteplus/internal/core"
	"zteplus/internal/dnsguard"
)

const (
	defaultRulesCSV      = "400000,600000,800000,1000000"
	defaultMemLimitMB    = 64
	defaultMemDur        = 250 * time.Millisecond
	quickMemDur          = 25 * time.Millisecond
	defaultTLSDur        = 500 * time.Millisecond
	quickTLSDur          = 40 * time.Millisecond
	defaultDNSLookups    = 20000
	quickDNSLookups      = 2000
	defaultDNSDomain     = "router.lan"
	defaultDNSConc       = 32
	defaultDNSDur        = 3 * time.Second
	defaultHTTPConc      = 20
	defaultHTTPDur       = 3 * time.Second
	maxLatencySamples    = 200000
	tlsChunkSize         = 32 * 1024
	hotReloadCapHintPad  = 64 * 1024
	synthRevFormatHeader = "# zteplus-rev-v1\n"
)

// sinkByte prevents the compiler from eliminating memory benchmark copies.
var sinkByte byte

type config struct {
	jsonOut         bool
	quick           bool
	skipMem         bool
	skipTLS         bool
	skipDNSGuard    bool
	memDur          time.Duration
	tlsDur          time.Duration
	tlsThreads      int
	rulesCSV        string
	memLimitMB      int
	dnsGuardLookups int
	dnsTarget       string
	dnsDomain       string
	dnsConc         int
	dnsDur          time.Duration
	httpURL         string
	httpConc        int
	httpDur         time.Duration
}

// Report captures all benchmark suites and host/thermal metadata.
type Report struct {
	Timestamp     string          `json:"timestamp"`
	Host          HostInfo        `json:"host"`
	ThermalBefore ThermalSnapshot `json:"thermal_before"`
	Memory        []MemResult     `json:"memory,omitempty"`
	TLS           []TLSResult     `json:"tls,omitempty"`
	DNSGuard      []DNSGuardRow   `json:"dnsguard,omitempty"`
	DNS           *DNSResult      `json:"dns,omitempty"`
	HTTP          *HTTPResult     `json:"http,omitempty"`
	ThermalAfter  ThermalSnapshot `json:"thermal_after"`
}

// HostInfo captures read-only runtime and board metadata.
type HostInfo struct {
	GOOS       string `json:"goos"`
	GOARCH     string `json:"goarch"`
	GoVersion  string `json:"go_version"`
	NumCPU     int    `json:"num_cpu"`
	GOMAXPROCS int    `json:"gomaxprocs"`
	BoardType  string `json:"board_type,omitempty"`
	CPUName    string `json:"cpu_name,omitempty"`
}

// ThermalSensor represents a single read-only SoC/thermal_zone reading.
type ThermalSensor struct {
	Name      string  `json:"name"`
	Source    string  `json:"source"`
	TempC     float64 `json:"temp_c"`
	VoltageMV int     `json:"voltage_mv,omitempty"`
}

// ThermalSnapshot holds all readable thermal sensors at a point in time.
type ThermalSnapshot struct {
	Sensors []ThermalSensor `json:"sensors"`
}

// MemResult holds slice copy bandwidth results for one cache/DRAM working set.
type MemResult struct {
	Label      string  `json:"label"`
	SizeBytes  int     `json:"size_bytes"`
	Iterations int64   `json:"iterations"`
	ElapsedMS  float64 `json:"elapsed_ms"`
	CopyGiBs   float64 `json:"copy_gib_s"`
	RWGiBs     float64 `json:"rw_gib_s"`
}

// TLSResult holds TLS 1.2 loopback stream throughput for one cipher and thread count.
type TLSResult struct {
	CipherSuite string  `json:"cipher_suite"`
	Label       string  `json:"label"`
	Threads     int     `json:"threads"`
	Bytes       int64   `json:"bytes"`
	ElapsedMS   float64 `json:"elapsed_ms"`
	Mbps        float64 `json:"mbps"`
}

// DNSGuardRow holds production CompactSet rule sweep measurements.
type DNSGuardRow struct {
	Rules          int     `json:"rules"`
	LoadedRules    int     `json:"loaded_rules"`
	MemLimitMB     int     `json:"memlimit_mb"`
	CompactBytes   int64   `json:"compact_bytes"`
	BytesPerRule   float64 `json:"bytes_per_rule"`
	ColdLoadMS     float64 `json:"cold_load_ms"`
	HotReloadMS    float64 `json:"hot_reload_ms"`
	RSSBytes       uint64  `json:"rss_bytes"`
	PeakRSSBytes   uint64  `json:"peak_rss_bytes"`
	RSSSource      string  `json:"rss_source"`
	LookupQueries  int     `json:"lookup_queries"`
	LookupHits     int     `json:"lookup_hits"`
	LookupP50US    float64 `json:"lookup_p50_us"`
	LookupP99US    float64 `json:"lookup_p99_us"`
	GCCount        int64   `json:"gc_count"`
	GCMaxPauseUS   float64 `json:"gc_max_pause_us"`
	GCPauseTotalUS float64 `json:"gc_pause_total_us"`
}

// DNSResult holds live local UDP DNS QPS benchmark metrics.
type DNSResult struct {
	Target         string  `json:"target"`
	Domain         string  `json:"domain"`
	Concurrency    int     `json:"concurrency"`
	ElapsedMS      float64 `json:"elapsed_ms"`
	TotalQueries   int64   `json:"total_queries"`
	SuccessQueries int64   `json:"success_queries"`
	Errors         int64   `json:"errors"`
	QPS            float64 `json:"qps"`
	P50MS          float64 `json:"p50_ms"`
	P99MS          float64 `json:"p99_ms"`
}

// HTTPResult holds live local HTTP API QPS benchmark metrics.
type HTTPResult struct {
	URL             string  `json:"url"`
	Concurrency     int     `json:"concurrency"`
	ElapsedMS       float64 `json:"elapsed_ms"`
	TotalRequests   int64   `json:"total_requests"`
	SuccessRequests int64   `json:"success_requests"`
	Errors          int64   `json:"errors"`
	QPS             float64 `json:"qps"`
	P50MS           float64 `json:"p50_ms"`
	P99MS           float64 `json:"p99_ms"`
}

func main() {
	// Dropbear launched under stock PluginInfo inherits single-core CPU affinity.
	// Unlock all online cores unless the caller explicitly pinned GOMAXPROCS.
	_ = core.UnlockAllCPUs()
	if os.Getenv("GOMAXPROCS") == "" {
		if n := core.OnlineCPUs(); n > runtime.GOMAXPROCS(0) {
			runtime.GOMAXPROCS(n)
		}
	}
	if err := run(os.Args[1:], os.Stdout, os.Stderr); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return
		}
		fmt.Fprintf(os.Stderr, "hwbench: %v\n", err)
		os.Exit(1)
	}
}

func parseConfig(args []string, errOut io.Writer) (config, error) {
	var cfg config
	fs := flag.NewFlagSet("hwbench", flag.ContinueOnError)
	fs.SetOutput(errOut)
	fs.BoolVar(&cfg.jsonOut, "json", false, "emit structured JSON report instead of Markdown")
	fs.BoolVar(&cfg.quick, "quick", false, "use shorter suite durations for quick smoke tests")
	fs.BoolVar(&cfg.skipMem, "skip-mem", false, "skip memory copy bandwidth benchmark")
	fs.BoolVar(&cfg.skipTLS, "skip-tls", false, "skip Go stdlib TLS 1.2 loopback crypto benchmark")
	fs.BoolVar(&cfg.skipDNSGuard, "skip-dnsguard", false, "skip production dnsguard rule sweep")
	fs.DurationVar(&cfg.memDur, "mem-dur", defaultMemDur, "minimum duration per memory copy size")
	fs.DurationVar(&cfg.tlsDur, "tls-dur", defaultTLSDur, "duration per TLS cipher and thread count")
	fs.IntVar(&cfg.tlsThreads, "tls-threads", 0, "multi-thread TLS stream count (0 = GOMAXPROCS)")
	fs.StringVar(&cfg.rulesCSV, "rules", defaultRulesCSV, "comma-separated rule counts for dnsguard sweep")
	fs.IntVar(&cfg.memLimitMB, "memlimit-mb", defaultMemLimitMB, "GOMEMLIMIT in MiB during dnsguard sweep (0 = unchanged)")
	fs.IntVar(&cfg.dnsGuardLookups, "dnsguard-lookups", defaultDNSLookups, "mixed hit+miss lookup count per dnsguard rule count")
	fs.StringVar(&cfg.dnsTarget, "dns", "", "optional local DNS UDP host:port to benchmark (e.g. 127.0.0.1:1054)")
	fs.StringVar(&cfg.dnsDomain, "dns-domain", defaultDNSDomain, "domain name for live DNS UDP QPS queries")
	fs.IntVar(&cfg.dnsConc, "dns-conc", defaultDNSConc, "concurrent workers for live DNS UDP QPS")
	fs.DurationVar(&cfg.dnsDur, "dns-dur", defaultDNSDur, "duration for live DNS UDP QPS")
	fs.StringVar(&cfg.httpURL, "http", "", "optional local HTTP API URL to benchmark (e.g. http://127.0.0.1:9099/api/v1/auth/state)")
	fs.IntVar(&cfg.httpConc, "http-conc", defaultHTTPConc, "concurrent workers for live HTTP API QPS")
	fs.DurationVar(&cfg.httpDur, "http-dur", defaultHTTPDur, "duration for live HTTP API QPS")

	if err := fs.Parse(args); err != nil {
		return cfg, err
	}
	if fs.NArg() > 0 {
		return cfg, fmt.Errorf("unexpected positional arguments: %v", fs.Args())
	}

	explicit := map[string]bool{}
	fs.Visit(func(f *flag.Flag) {
		explicit[f.Name] = true
	})

	if cfg.quick {
		if !explicit["mem-dur"] {
			cfg.memDur = quickMemDur
		}
		if !explicit["tls-dur"] {
			cfg.tlsDur = quickTLSDur
		}
		if !explicit["dnsguard-lookups"] {
			cfg.dnsGuardLookups = quickDNSLookups
		}
	}

	if cfg.memDur <= 0 {
		return cfg, errors.New("-mem-dur must be positive")
	}
	if cfg.tlsDur <= 0 {
		return cfg, errors.New("-tls-dur must be positive")
	}
	if cfg.tlsThreads < 0 {
		return cfg, errors.New("-tls-threads must be >= 0")
	}
	if cfg.memLimitMB < 0 {
		return cfg, errors.New("-memlimit-mb must be >= 0")
	}
	if !cfg.skipDNSGuard && cfg.dnsGuardLookups <= 0 {
		return cfg, errors.New("-dnsguard-lookups must be positive")
	}
	if cfg.dnsTarget != "" {
		if cfg.dnsConc <= 0 {
			return cfg, errors.New("-dns-conc must be positive")
		}
		if cfg.dnsDur <= 0 {
			return cfg, errors.New("-dns-dur must be positive")
		}
		if _, _, err := net.SplitHostPort(cfg.dnsTarget); err != nil {
			return cfg, fmt.Errorf("invalid -dns address %q: %w", cfg.dnsTarget, err)
		}
		if _, err := buildDNSQueryA(1, cfg.dnsDomain); err != nil {
			return cfg, fmt.Errorf("invalid -dns-domain %q: %w", cfg.dnsDomain, err)
		}
	}
	if cfg.httpURL != "" {
		if cfg.httpConc <= 0 {
			return cfg, errors.New("-http-conc must be positive")
		}
		if cfg.httpDur <= 0 {
			return cfg, errors.New("-http-dur must be positive")
		}
		u, err := url.Parse(cfg.httpURL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return cfg, fmt.Errorf("invalid -http URL %q", cfg.httpURL)
		}
	}
	return cfg, nil
}

func run(args []string, stdout, stderr io.Writer) error {
	cfg, err := parseConfig(args, stderr)
	if err != nil {
		return err
	}

	var ruleCounts []int
	if !cfg.skipDNSGuard {
		ruleCounts, err = parseRuleCounts(cfg.rulesCSV)
		if err != nil {
			return err
		}
	}

	report := Report{
		Timestamp:     time.Now().UTC().Format(time.RFC3339),
		Host:          readHostInfo("/proc/capability/boardtype"),
		ThermalBefore: readThermalSnapshot(),
	}

	if !cfg.skipMem {
		report.Memory = runMemoryBench(cfg.memDur)
	}

	if !cfg.skipTLS {
		maxThreads := cfg.tlsThreads
		if maxThreads <= 0 {
			maxThreads = runtime.GOMAXPROCS(0)
		}
		tlsRes, err := runTLSBench(cfg.tlsDur, maxThreads)
		if err != nil {
			return err
		}
		report.TLS = tlsRes
	}

	if !cfg.skipDNSGuard {
		rows, err := runDNSGuardSweep(ruleCounts, cfg.memLimitMB, cfg.dnsGuardLookups)
		if err != nil {
			return err
		}
		report.DNSGuard = rows
	}

	if cfg.dnsTarget != "" {
		dnsRes, err := runDNSBench(cfg.dnsTarget, cfg.dnsDomain, cfg.dnsConc, cfg.dnsDur)
		if err != nil {
			return err
		}
		report.DNS = &dnsRes
	}

	if cfg.httpURL != "" {
		httpRes, err := runHTTPBench(cfg.httpURL, cfg.httpConc, cfg.httpDur)
		if err != nil {
			return err
		}
		report.HTTP = &httpRes
	}

	report.ThermalAfter = readThermalSnapshot()

	if cfg.jsonOut {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(report)
	}
	_, err = io.WriteString(stdout, formatMarkdown(report))
	return err
}

func parseRuleCounts(csv string) ([]int, error) {
	parts := strings.Split(csv, ",")
	out := make([]int, 0, len(parts))
	for _, raw := range parts {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		n, err := strconv.Atoi(s)
		if err != nil || n <= 0 {
			return nil, fmt.Errorf("invalid rule count %q in -rules", s)
		}
		out = append(out, n)
	}
	if len(out) == 0 {
		return nil, errors.New("-rules must contain at least one positive integer")
	}
	return out, nil
}

// --- Suite 1: Memory Copy Bandwidth ---

func runMemoryBench(minDur time.Duration) []MemResult {
	tiers := []struct {
		label string
		size  int
	}{
		{label: "L1D", size: 32 * 1024},
		{label: "L2", size: 256 * 1024},
		{label: "DRAM", size: 8 * 1024 * 1024},
	}
	results := make([]MemResult, 0, len(tiers))
	for _, t := range tiers {
		results = append(results, benchMemCopy(t.label, t.size, minDur))
	}
	return results
}

func benchMemCopy(label string, size int, minDur time.Duration) MemResult {
	src := make([]byte, size)
	dst := make([]byte, size)
	// Fault every page and warm caches before starting the timer.
	for i := 0; i < size; i += 64 {
		src[i] = byte(i*31 + 17)
		dst[i] = byte(i + 1)
	}
	src[size-1] = 0x5a
	copy(dst, src)
	copy(dst, src)

	batch := max(1, (1<<20)/size)
	var iters int64
	start := time.Now()
	for {
		for i := 0; i < batch; i++ {
			copy(dst, src)
		}
		iters += int64(batch)
		elapsed := time.Since(start)
		if elapsed >= minDur {
			sinkByte ^= dst[size-1]
			secs := elapsed.Seconds()
			copyGiBs := (float64(iters*int64(size)) / secs) / float64(1<<30)
			return MemResult{
				Label:      label,
				SizeBytes:  size,
				Iterations: iters,
				ElapsedMS:  float64(elapsed.Nanoseconds()) / 1e6,
				CopyGiBs:   copyGiBs,
				RWGiBs:     copyGiBs * 2.0,
			}
		}
		// Scale batch modestly when a batch took well under 1/16th of minDur.
		if elapsed > 0 && elapsed < minDur/16 && batch < 4096 {
			batch *= 2
		}
	}
}

// --- Suite 2: Go Stdlib TLS 1.2 Loopback Crypto ---

type tlsCipherSpec struct {
	id    uint16
	name  string
	label string
}

var tlsBenchCiphers = []tlsCipherSpec{
	{
		id:    tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
		name:  tls.CipherSuiteName(tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256),
		label: "ChaCha20-Poly1305",
	},
	{
		id:    tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
		name:  tls.CipherSuiteName(tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256),
		label: "AES-128-GCM",
	},
	{
		id:    tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
		name:  tls.CipherSuiteName(tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384),
		label: "AES-256-GCM",
	},
}

func generateEphemeralECDSACert() (tls.Certificate, *x509.CertPool, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, nil, fmt.Errorf("generate ECDSA P-256 key: %w", err)
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "hwbench.localhost"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return tls.Certificate{}, nil, fmt.Errorf("create ephemeral cert: %w", err)
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		return tls.Certificate{}, nil, fmt.Errorf("parse ephemeral cert: %w", err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(parsed)
	cert := tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  priv,
		Leaf:        parsed,
	}
	return cert, pool, nil
}

func runTLSBench(dur time.Duration, maxThreads int) ([]TLSResult, error) {
	if maxThreads < 1 {
		maxThreads = 1
	}
	cert, pool, err := generateEphemeralECDSACert()
	if err != nil {
		return nil, err
	}
	threadCounts := []int{1}
	if maxThreads > 1 {
		threadCounts = append(threadCounts, maxThreads)
	}
	results := make([]TLSResult, 0, len(tlsBenchCiphers)*len(threadCounts))
	for _, spec := range tlsBenchCiphers {
		for _, threads := range threadCounts {
			res, err := benchTLSCipher(cert, pool, spec, threads, dur)
			if err != nil {
				return nil, err
			}
			results = append(results, res)
		}
	}
	return results, nil
}

func benchTLSCipher(cert tls.Certificate, rootPool *x509.CertPool, spec tlsCipherSpec, threads int, dur time.Duration) (TLSResult, error) {
	origProcs := runtime.GOMAXPROCS(threads)
	defer runtime.GOMAXPROCS(origProcs)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return TLSResult{}, fmt.Errorf("tls bench listen: %w", err)
	}
	defer ln.Close()

	serverCfg := &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
		MaxVersion:   tls.VersionTLS12,
		CipherSuites: []uint16{spec.id},
	}
	clientCfg := &tls.Config{
		RootCAs:      rootPool,
		ServerName:   "localhost",
		MinVersion:   tls.VersionTLS12,
		MaxVersion:   tls.VersionTLS12,
		CipherSuites: []uint16{spec.id},
	}

	type acceptedConn struct {
		conn *tls.Conn
		err  error
	}
	acceptedCh := make(chan acceptedConn, threads)
	go func() {
		var hwg sync.WaitGroup
		for i := 0; i < threads; i++ {
			raw, aerr := ln.Accept()
			if aerr != nil {
				acceptedCh <- acceptedConn{err: aerr}
				continue
			}
			hwg.Add(1)
			go func(c net.Conn) {
				defer hwg.Done()
				sc := tls.Server(c, serverCfg)
				_ = sc.SetDeadline(time.Now().Add(10 * time.Second))
				if herr := sc.Handshake(); herr != nil {
					_ = sc.Close()
					acceptedCh <- acceptedConn{err: herr}
					return
				}
				acceptedCh <- acceptedConn{conn: sc}
			}(raw)
		}
		hwg.Wait()
	}()

	clients := make([]*tls.Conn, 0, threads)
	servers := make([]*tls.Conn, 0, threads)
	defer func() {
		for _, c := range clients {
			_ = c.Close()
		}
		for _, s := range servers {
			_ = s.Close()
		}
	}()

	addr := ln.Addr().String()
	for i := 0; i < threads; i++ {
		raw, derr := net.DialTimeout("tcp", addr, 5*time.Second)
		if derr != nil {
			return TLSResult{}, fmt.Errorf("tls bench dial (%s %dT): %w", spec.label, threads, derr)
		}
		cc := tls.Client(raw, clientCfg)
		_ = cc.SetDeadline(time.Now().Add(10 * time.Second))
		if herr := cc.Handshake(); herr != nil {
			_ = cc.Close()
			return TLSResult{}, fmt.Errorf("tls bench handshake (%s %dT): %w", spec.label, threads, herr)
		}
		cs := cc.ConnectionState()
		if cs.Version != tls.VersionTLS12 || cs.CipherSuite != spec.id {
			_ = cc.Close()
			return TLSResult{}, fmt.Errorf("tls bench unexpected state: version=%#x cipher=%#x want=%#x", cs.Version, cs.CipherSuite, spec.id)
		}
		clients = append(clients, cc)
	}

	for i := 0; i < threads; i++ {
		ac := <-acceptedCh
		if ac.err != nil {
			return TLSResult{}, fmt.Errorf("tls bench server handshake (%s %dT): %w", spec.label, threads, ac.err)
		}
		servers = append(servers, ac.conn)
	}

	payload := make([]byte, tlsChunkSize)
	for i := range payload {
		payload[i] = byte(i*13 + 7)
	}

	safetyDeadline := time.Now().Add(dur + 10*time.Second)
	for i := 0; i < threads; i++ {
		_ = clients[i].SetDeadline(safetyDeadline)
		_ = servers[i].SetDeadline(safetyDeadline)
	}

	var totalBytes atomic.Int64
	var stop atomic.Bool
	errCh := make(chan error, threads*2)
	startCh := make(chan struct{})
	var wg sync.WaitGroup

	for i := 0; i < threads; i++ {
		sc := servers[i]
		cc := clients[i]

		wg.Add(2)
		go func(conn *tls.Conn) {
			defer wg.Done()
			rbuf := make([]byte, tlsChunkSize)
			<-startCh
			for {
				n, rerr := conn.Read(rbuf)
				if n > 0 {
					totalBytes.Add(int64(n))
				}
				if rerr != nil {
					if !errors.Is(rerr, io.EOF) && !stop.Load() {
						errCh <- rerr
					}
					return
				}
			}
		}(sc)

		go func(conn *tls.Conn) {
			defer wg.Done()
			<-startCh
			for !stop.Load() {
				if _, werr := conn.Write(payload); werr != nil {
					if !stop.Load() {
						errCh <- werr
					}
					break
				}
			}
			_ = conn.Close()
		}(cc)
	}

	start := time.Now()
	close(startCh)
	timer := time.NewTimer(dur)
	<-timer.C
	stop.Store(true)
	wg.Wait()
	elapsed := time.Since(start)

	select {
	case err := <-errCh:
		return TLSResult{}, fmt.Errorf("tls bench transfer (%s %dT): %w", spec.label, threads, err)
	default:
	}

	nBytes := totalBytes.Load()
	mbps := (float64(nBytes) * 8.0 / elapsed.Seconds()) / 1e6
	return TLSResult{
		CipherSuite: spec.name,
		Label:       spec.label,
		Threads:     threads,
		Bytes:       nBytes,
		ElapsedMS:   float64(elapsed.Nanoseconds()) / 1e6,
		Mbps:        mbps,
	}, nil
}

// --- Suite 3: Production dnsguard Rule Sweep ---

const hexDigits = "0123456789abcdef"

func mix32(x uint32) uint32 {
	x ^= x >> 16
	x *= 0x7feb352d
	x ^= x >> 15
	x *= 0x846ca68b
	x ^= x >> 16
	return x
}

func synthDigitWidth(count int) int {
	w := len(strconv.Itoa(count))
	if w < 7 {
		return 7
	}
	return w
}

func writeZeroPadded(dst []byte, v int, width int) {
	for i := width - 1; i >= 0; i-- {
		dst[i] = byte('0' + v%10)
		v /= 10
	}
}

// formatSynthForward writes "ad<zero-padded idx+1>-<2-hex>.bench.invalid\n"
// into dst without heap allocations.
func formatSynthForward(dst []byte, idx, width int, withNewline bool) int {
	pos := copy(dst, "ad")
	writeZeroPadded(dst[pos:pos+width], idx+1, width)
	pos += width
	tag := mix32(uint32(idx + 1))
	dst[pos] = '-'
	dst[pos+1] = hexDigits[(tag>>4)&0x0f]
	dst[pos+2] = hexDigits[tag&0x0f]
	pos += 3
	pos += copy(dst[pos:], ".bench.invalid")
	if withNewline {
		dst[pos] = '\n'
		pos++
	}
	return pos
}

// formatSynthRev writes "invalid.bench.ad<zero-padded idx+1>-<2-hex>\n" into
// dst without heap allocations. Because <zero-padded idx+1> has fixed width,
// lines are strictly ascending in # zteplus-rev-v1 byte order for idx=0..n-1.
func formatSynthRev(dst []byte, idx, width int) int {
	pos := copy(dst, "invalid.bench.ad")
	writeZeroPadded(dst[pos:pos+width], idx+1, width)
	pos += width
	tag := mix32(uint32(idx + 1))
	dst[pos] = '-'
	dst[pos+1] = hexDigits[(tag>>4)&0x0f]
	dst[pos+2] = hexDigits[tag&0x0f]
	dst[pos+3] = '\n'
	return pos + 4
}

func synthDomainString(idx, width int) string {
	var buf [64]byte
	n := formatSynthForward(buf[:], idx, width, false)
	return string(buf[:n])
}

func synthNearMissString(idx, width int) string {
	var buf [64]byte
	pos := copy(buf[:], "ad")
	writeZeroPadded(buf[pos:pos+width], idx+1, width)
	pos += width
	// 'z' is never emitted by hexDigits, guaranteeing a miss inside the exact
	// same front-coded block as synthDomainString(idx, width).
	pos += copy(buf[pos:], "-zz.bench.invalid")
	return string(buf[:pos])
}

func gcdInt(a, b int) int {
	for b != 0 {
		a, b = b, a%b
	}
	return a
}

func coprimeStride(n int) int {
	if n <= 2 {
		return 1
	}
	stride := n/3 + 1
	if stride%2 == 0 {
		stride++
	}
	for stride < n && gcdInt(stride, n) != 1 {
		stride += 2
	}
	if stride >= n {
		return 1
	}
	return stride
}

// syntheticRawReader streams n deterministic synthetic domains in a bijective
// pseudo-shuffled order with O(1) memory and zero heap allocations per line.
type syntheticRawReader struct {
	count  int
	width  int
	stride int
	step   int
	buf    [64]byte
	off    int
	end    int
}

func newSyntheticRawReader(count int) *syntheticRawReader {
	return &syntheticRawReader{
		count:  count,
		width:  synthDigitWidth(count),
		stride: coprimeStride(count),
	}
}

func (r *syntheticRawReader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	written := 0
	for written < len(p) {
		if r.off < r.end {
			n := copy(p[written:], r.buf[r.off:r.end])
			r.off += n
			written += n
			continue
		}
		if r.step >= r.count {
			if written == 0 {
				return 0, io.EOF
			}
			return written, nil
		}
		idx := int((int64(r.step) * int64(r.stride)) % int64(r.count))
		r.step++
		r.end = formatSynthForward(r.buf[:], idx, r.width, true)
		r.off = 0
	}
	return written, nil
}

// syntheticRevReader streams the exact same n domains in pre-sorted
// "# zteplus-rev-v1" format with O(1) memory, mirroring production hot reload.
type syntheticRevReader struct {
	count      int
	width      int
	idx        int
	headerSent bool
	buf        [64]byte
	off        int
	end        int
}

func newSyntheticRevReader(count int) *syntheticRevReader {
	return &syntheticRevReader{
		count: count,
		width: synthDigitWidth(count),
	}
}

func (r *syntheticRevReader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	written := 0
	for written < len(p) {
		if r.off < r.end {
			n := copy(p[written:], r.buf[r.off:r.end])
			r.off += n
			written += n
			continue
		}
		if !r.headerSent {
			r.headerSent = true
			r.end = copy(r.buf[:], synthRevFormatHeader)
			r.off = 0
			continue
		}
		if r.idx >= r.count {
			if written == 0 {
				return 0, io.EOF
			}
			return written, nil
		}
		r.end = formatSynthRev(r.buf[:], r.idx, r.width)
		r.idx++
		r.off = 0
	}
	return written, nil
}

func runDNSGuardSweep(ruleCounts []int, memLimitMB int, lookupQueries int) ([]DNSGuardRow, error) {
	if memLimitMB > 0 {
		prev := debug.SetMemoryLimit(int64(memLimitMB) << 20)
		defer debug.SetMemoryLimit(prev)
	}
	rows := make([]DNSGuardRow, 0, len(ruleCounts))
	for _, count := range ruleCounts {
		row, err := runDNSGuardStep(count, memLimitMB, lookupQueries)
		if err != nil {
			return nil, err
		}
		rows = append(rows, row)
	}
	return rows, nil
}

func runDNSGuardStep(count int, memLimitMB int, lookupQueries int) (DNSGuardRow, error) {
	// Start each sweep step from a clean heap baseline.
	runtime.GC()
	debug.FreeOSMemory()

	var gcBefore, gcAfter debug.GCStats
	debug.ReadGCStats(&gcBefore)

	var active atomic.Pointer[dnsguard.Import]
	peakRSS, rssSource := readProcessRSS()

	// 1. Cold build/load via exact production streaming raw importer.
	coldStart := time.Now()
	coldImp, err := dnsguard.ParseImportReaderLimit(newSyntheticRawReader(count), count)
	coldDur := time.Since(coldStart)
	if err != nil {
		return DNSGuardRow{}, fmt.Errorf("dnsguard cold load (%d rules): %w", count, err)
	}
	if coldImp.BlockLen() != count {
		return DNSGuardRow{}, fmt.Errorf("dnsguard cold load (%d rules): got %d loaded", count, coldImp.BlockLen())
	}
	active.Store(coldImp)
	if rss, src := readProcessRSS(); rss > peakRSS {
		peakRSS, rssSource = rss, src
	}

	// 2. Hot reload: build fresh compact set while coldImp remains live, then atomically swap.
	capHint := coldImp.DataBytes() + hotReloadCapHintPad
	reloadStart := time.Now()
	reloadedImp, err := dnsguard.MergeNormalizedReaders(
		[]io.Reader{newSyntheticRevReader(count)},
		count,
		capHint,
	)
	if err != nil {
		return DNSGuardRow{}, fmt.Errorf("dnsguard hot reload (%d rules): %w", count, err)
	}
	if reloadedImp.BlockLen() != count {
		return DNSGuardRow{}, fmt.Errorf("dnsguard hot reload (%d rules): got %d loaded", count, reloadedImp.BlockLen())
	}
	// Ensure coldImp stays live across the entire reload allocation before swap.
	runtime.KeepAlive(coldImp)
	if rss, src := readProcessRSS(); rss > peakRSS {
		peakRSS, rssSource = rss, src
	}
	active.Store(reloadedImp)
	reloadDur := time.Since(reloadStart)
	coldImp = nil

	// 3. Prepare mixed hit + miss lookup queries outside the lookup timing loop.
	width := synthDigitWidth(count)
	queries := make([]string, lookupQueries)
	expectedHits := 0
	for i := 0; i < lookupQueries; i++ {
		idx := int(mix32(uint32(i+1)) % uint32(count))
		switch i % 4 {
		case 0:
			queries[i] = synthDomainString(idx, width)
			expectedHits++
		case 1:
			queries[i] = "sub." + synthDomainString(idx, width)
			expectedHits++
		case 2:
			queries[i] = synthNearMissString(idx, width)
		default:
			queries[i] = fmt.Sprintf("host%07d.clean.invalid", i+1)
		}
	}

	set := active.Load().Block
	latenciesNS := make([]int64, lookupQueries)
	hits := 0
	for i, q := range queries {
		t0 := time.Now()
		matched := set.Has(q)
		latenciesNS[i] = time.Since(t0).Nanoseconds()
		if matched {
			hits++
		}
	}
	if hits != expectedHits {
		return DNSGuardRow{}, fmt.Errorf("dnsguard lookup (%d rules): hits=%d want=%d", count, hits, expectedHits)
	}

	steadyRSS, src := readProcessRSS()
	if steadyRSS > peakRSS {
		peakRSS = steadyRSS
	}
	if src != "" {
		rssSource = src
	}

	debug.ReadGCStats(&gcAfter)
	gcDelta, gcMaxPause, gcTotalPause := diffGCStats(gcBefore, gcAfter)

	compactBytes := int64(reloadedImp.DataBytes())
	p50NS, p99NS := percentilesInt64(latenciesNS)

	active.Store(nil)
	runtime.KeepAlive(reloadedImp)

	return DNSGuardRow{
		Rules:          count,
		LoadedRules:    reloadedImp.BlockLen(),
		MemLimitMB:     memLimitMB,
		CompactBytes:   compactBytes,
		BytesPerRule:   float64(compactBytes) / float64(count),
		ColdLoadMS:     float64(coldDur.Nanoseconds()) / 1e6,
		HotReloadMS:    float64(reloadDur.Nanoseconds()) / 1e6,
		RSSBytes:       steadyRSS,
		PeakRSSBytes:   peakRSS,
		RSSSource:      rssSource,
		LookupQueries:  lookupQueries,
		LookupHits:     hits,
		LookupP50US:    float64(p50NS) / 1000.0,
		LookupP99US:    float64(p99NS) / 1000.0,
		GCCount:        gcDelta,
		GCMaxPauseUS:   float64(gcMaxPause.Nanoseconds()) / 1000.0,
		GCPauseTotalUS: float64(gcTotalPause.Nanoseconds()) / 1000.0,
	}, nil
}

func diffGCStats(before, after debug.GCStats) (deltaCount int64, maxPause time.Duration, totalPause time.Duration) {
	deltaCount = after.NumGC - before.NumGC
	if deltaCount <= 0 {
		return 0, 0, 0
	}
	if after.PauseTotal >= before.PauseTotal {
		totalPause = after.PauseTotal - before.PauseTotal
	}
	n := int(deltaCount)
	if n > len(after.Pause) {
		n = len(after.Pause)
	}
	for i := 0; i < n; i++ {
		if after.Pause[i] > maxPause {
			maxPause = after.Pause[i]
		}
	}
	return deltaCount, maxPause, totalPause
}

func readProcessRSS() (uint64, string) {
	if data, err := os.ReadFile("/proc/self/status"); err == nil {
		if rss, ok := parseProcStatusVmRSS(data); ok {
			return rss, "proc_vmrss"
		}
	}
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	return ms.Sys, "memstats_sys"
}

func parseProcStatusVmRSS(data []byte) (uint64, bool) {
	for line := range strings.SplitSeq(string(data), "\n") {
		if !strings.HasPrefix(line, "VmRSS:") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		val, err := strconv.ParseUint(fields[1], 10, 64)
		if err != nil {
			return 0, false
		}
		unit := "kb"
		if len(fields) >= 3 {
			unit = strings.ToLower(fields[2])
		}
		switch unit {
		case "kb", "kib":
			return val * 1024, true
		case "mb", "mib":
			return val * 1024 * 1024, true
		case "b":
			return val, true
		default:
			return val * 1024, true
		}
	}
	return 0, false
}

// --- Suite 4: Live Local DNS UDP QPS ---

func buildDNSQueryA(id uint16, domain string) ([]byte, error) {
	name := strings.TrimSuffix(strings.TrimSpace(domain), ".")
	if name == "" || len(name) > 253 {
		return nil, fmt.Errorf("invalid DNS domain %q", domain)
	}
	labels := strings.Split(name, ".")
	qLen := 12 + 1 + 4
	for _, lbl := range labels {
		if len(lbl) == 0 || len(lbl) > 63 {
			return nil, fmt.Errorf("invalid DNS label %q in %q", lbl, domain)
		}
		qLen += 1 + len(lbl)
	}
	pkt := make([]byte, 0, qLen)
	var hdr [12]byte
	binary.BigEndian.PutUint16(hdr[0:2], id)
	binary.BigEndian.PutUint16(hdr[2:4], 0x0100) // standard query, RD=1
	binary.BigEndian.PutUint16(hdr[4:6], 1)      // QDCOUNT=1
	pkt = append(pkt, hdr[:]...)
	for _, lbl := range labels {
		pkt = append(pkt, byte(len(lbl)))
		pkt = append(pkt, lbl...)
	}
	pkt = append(pkt, 0x00)       // root label
	pkt = append(pkt, 0x00, 0x01) // QTYPE=A
	pkt = append(pkt, 0x00, 0x01) // QCLASS=IN
	return pkt, nil
}

func runDNSBench(target, domain string, conc int, dur time.Duration) (DNSResult, error) {
	templatePkt, err := buildDNSQueryA(0, domain)
	if err != nil {
		return DNSResult{}, err
	}
	reqTimeout := min(2*time.Second, max(200*time.Millisecond, dur))
	sampleCap := max(2048, maxLatencySamples/max(1, conc))

	type workerStats struct {
		total   int64
		success int64
		errs    int64
		latsNS  []int64
	}
	stats := make([]workerStats, conc)
	start := time.Now()
	deadline := start.Add(dur)

	var wg sync.WaitGroup
	for w := 0; w < conc; w++ {
		wg.Add(1)
		go func(workerID int) {
			defer wg.Done()
			ws := &stats[workerID]
			ws.latsNS = make([]int64, 0, min(sampleCap, 4096))

			conn, derr := net.DialTimeout("udp", target, reqTimeout)
			if derr != nil {
				ws.total++
				ws.errs++
				return
			}
			defer conn.Close()

			pkt := bytes.Clone(templatePkt)
			resp := make([]byte, 512)
			var seq uint16 = uint16(workerID*997 + 1)
			var sampleSeen int64

			for time.Now().Before(deadline) {
				seq++
				if seq == 0 {
					seq = 1
				}
				binary.BigEndian.PutUint16(pkt[0:2], seq)

				qStart := time.Now()
				qDeadline := qStart.Add(reqTimeout)
				if maxEnd := deadline.Add(200 * time.Millisecond); qDeadline.After(maxEnd) {
					qDeadline = maxEnd
				}
				_ = conn.SetDeadline(qDeadline)
				if _, werr := conn.Write(pkt); werr != nil {
					ws.total++
					ws.errs++
					continue
				}

				ok := false
				for {
					n, rerr := conn.Read(resp)
					if rerr != nil {
						break
					}
					if n < 12 {
						continue
					}
					if resp[2]&0x80 == 0 {
						continue
					}
					if binary.BigEndian.Uint16(resp[0:2]) != seq {
						continue
					}
					rcode := resp[3] & 0x0f
					if rcode == 0 || rcode == 3 { // NOERROR or NXDOMAIN
						ok = true
					}
					break
				}

				ws.total++
				if ok {
					ws.success++
					recordBoundedSample(&ws.latsNS, time.Since(qStart).Nanoseconds(), sampleCap, &sampleSeen, uint32(workerID+1))
				} else {
					ws.errs++
				}
			}
		}(w)
	}
	wg.Wait()
	elapsed := time.Since(start)

	var total, success, errCount int64
	var allLats []int64
	for i := range stats {
		total += stats[i].total
		success += stats[i].success
		errCount += stats[i].errs
		allLats = append(allLats, stats[i].latsNS...)
	}
	p50NS, p99NS := percentilesInt64(allLats)
	qps := 0.0
	if secs := elapsed.Seconds(); secs > 0 {
		qps = float64(success) / secs
	}
	return DNSResult{
		Target:         target,
		Domain:         domain,
		Concurrency:    conc,
		ElapsedMS:      float64(elapsed.Nanoseconds()) / 1e6,
		TotalQueries:   total,
		SuccessQueries: success,
		Errors:         errCount,
		QPS:            qps,
		P50MS:          float64(p50NS) / 1e6,
		P99MS:          float64(p99NS) / 1e6,
	}, nil
}

// --- Suite 5: Live Local HTTP API QPS ---

func runHTTPBench(targetURL string, conc int, dur time.Duration) (HTTPResult, error) {
	reqTimeout := min(5*time.Second, max(500*time.Millisecond, dur))
	tr := &http.Transport{
		Proxy:               nil,
		MaxIdleConns:        conc * 2,
		MaxIdleConnsPerHost: conc * 2,
		MaxConnsPerHost:     conc * 2,
		IdleConnTimeout:     30 * time.Second,
		DialContext: (&net.Dialer{
			Timeout:   2 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
	}
	defer tr.CloseIdleConnections()

	client := &http.Client{
		Transport: tr,
		Timeout:   reqTimeout,
	}
	sampleCap := max(2048, maxLatencySamples/max(1, conc))

	type workerStats struct {
		total   int64
		success int64
		errs    int64
		latsNS  []int64
	}
	stats := make([]workerStats, conc)
	start := time.Now()
	deadline := start.Add(dur)

	var wg sync.WaitGroup
	for w := 0; w < conc; w++ {
		wg.Add(1)
		go func(workerID int) {
			defer wg.Done()
			ws := &stats[workerID]
			ws.latsNS = make([]int64, 0, min(sampleCap, 4096))
			var sampleSeen int64

			for time.Now().Before(deadline) {
				req, rerr := http.NewRequest(http.MethodGet, targetURL, nil)
				if rerr != nil {
					ws.total++
					ws.errs++
					return
				}
				t0 := time.Now()
				resp, derr := client.Do(req)
				if derr != nil {
					ws.total++
					ws.errs++
					continue
				}
				_, copyErr := io.Copy(io.Discard, resp.Body)
				closeErr := resp.Body.Close()
				lat := time.Since(t0).Nanoseconds()

				ws.total++
				if copyErr == nil && closeErr == nil && resp.StatusCode >= 200 && resp.StatusCode < 300 {
					ws.success++
					recordBoundedSample(&ws.latsNS, lat, sampleCap, &sampleSeen, uint32(workerID+1))
				} else {
					ws.errs++
				}
			}
		}(w)
	}
	wg.Wait()
	elapsed := time.Since(start)

	var total, success, errCount int64
	var allLats []int64
	for i := range stats {
		total += stats[i].total
		success += stats[i].success
		errCount += stats[i].errs
		allLats = append(allLats, stats[i].latsNS...)
	}
	p50NS, p99NS := percentilesInt64(allLats)
	qps := 0.0
	if secs := elapsed.Seconds(); secs > 0 {
		qps = float64(success) / secs
	}
	return HTTPResult{
		URL:             targetURL,
		Concurrency:     conc,
		ElapsedMS:       float64(elapsed.Nanoseconds()) / 1e6,
		TotalRequests:   total,
		SuccessRequests: success,
		Errors:          errCount,
		QPS:             qps,
		P50MS:           float64(p50NS) / 1e6,
		P99MS:           float64(p99NS) / 1e6,
	}, nil
}

// recordBoundedSample appends latNS until capLimit is reached, then uses
// deterministic reservoir replacement to keep RAM strictly bounded.
func recordBoundedSample(dst *[]int64, latNS int64, capLimit int, seen *int64, seed uint32) {
	*seen++
	if len(*dst) < capLimit {
		*dst = append(*dst, latNS)
		return
	}
	idx := int(mix32(uint32(*seen)^seed) % uint32(*seen))
	if idx < capLimit {
		(*dst)[idx] = latNS
	}
}

// --- Suite 6: SoC Thermal Snapshot & Host Info (Read-Only) ---

func readHostInfo(boardTypePath string) HostInfo {
	info := HostInfo{
		GOOS:       runtime.GOOS,
		GOARCH:     runtime.GOARCH,
		GoVersion:  runtime.Version(),
		NumCPU:     runtime.NumCPU(),
		GOMAXPROCS: runtime.GOMAXPROCS(0),
	}
	if data, err := os.ReadFile(boardTypePath); err == nil {
		for line := range strings.SplitSeq(string(data), "\n") {
			k, v, ok := strings.Cut(line, ":")
			if !ok {
				continue
			}
			key := strings.ToLower(strings.TrimSpace(k))
			val := strings.TrimSpace(v)
			switch key {
			case "type":
				info.BoardType = val
			case "cpuname":
				info.CPUName = val
			}
		}
	}
	return info
}

func readThermalSnapshot() ThermalSnapshot {
	return readThermalSnapshotFrom("/proc/tempsensor", "/sys/class/thermal")
}

func readThermalSnapshotFrom(procTempSensorPath, sysThermalDir string) ThermalSnapshot {
	snap := ThermalSnapshot{Sensors: []ThermalSensor{}}

	if data, err := os.ReadFile(procTempSensorPath); err == nil {
		if s, ok := parseProcTempSensor(data); ok {
			snap.Sensors = append(snap.Sensors, s)
		}
	}

	entries, err := os.ReadDir(sysThermalDir)
	if err != nil {
		return snap
	}
	zoneNames := make([]string, 0, len(entries))
	for _, ent := range entries {
		if strings.HasPrefix(ent.Name(), "thermal_zone") {
			zoneNames = append(zoneNames, ent.Name())
		}
	}
	slices.Sort(zoneNames)

	for _, zone := range zoneNames {
		tempPath := filepath.Join(sysThermalDir, zone, "temp")
		raw, rerr := os.ReadFile(tempPath)
		if rerr != nil {
			continue
		}
		milli, perr := strconv.ParseFloat(strings.TrimSpace(string(raw)), 64)
		if perr != nil || milli <= 0 || milli >= 200000 {
			continue
		}
		tempC := milli / 1000.0
		label := zone
		if tb, terr := os.ReadFile(filepath.Join(sysThermalDir, zone, "type")); terr == nil {
			if zt := strings.TrimSpace(string(tb)); zt != "" {
				label = fmt.Sprintf("%s (%s)", zone, zt)
			}
		}
		snap.Sensors = append(snap.Sensors, ThermalSensor{
			Name:   label,
			Source: tempPath,
			TempC:  tempC,
		})
	}
	return snap
}

func splitTokenValue(tok string) string {
	if idx := strings.LastIndexAny(tok, ":="); idx >= 0 {
		tok = tok[idx+1:]
	}
	return tok
}

// parseProcTempSensor parses ZTE /proc/tempsensor outputs, including:
//   - "power:on\nvoltage:882 (mV)\ntemper value: 43\n"
//   - "temp: 51 C  volt: 865 mV\n"
//   - "temp: 56 C  vol: 883 mV\n"
//   - "52\n"
func parseProcTempSensor(data []byte) (ThermalSensor, bool) {
	text := strings.TrimSpace(string(data))
	if text == "" {
		return ThermalSensor{}, false
	}
	sensor := ThermalSensor{
		Name:   "soc",
		Source: "/proc/tempsensor",
	}
	foundTemp := false

	for line := range strings.SplitSeq(text, "\n") {
		low := strings.ToLower(line)
		if strings.Contains(low, "temp") {
			for _, tok := range strings.Fields(line) {
				clean := strings.TrimRight(strings.TrimLeft(splitTokenValue(tok), ":="), "cC°,;()")
				if v, err := strconv.ParseFloat(clean, 64); err == nil {
					if v > 0 && v < 150 {
						sensor.TempC = v
						foundTemp = true
						break
					}
					if v >= 1000 && v < 150000 {
						sensor.TempC = v / 1000.0
						foundTemp = true
						break
					}
				}
			}
		}
		if strings.Contains(low, "vol") || strings.Contains(low, "mv") {
			for _, tok := range strings.Fields(line) {
				clean := strings.TrimRight(strings.TrimLeft(splitTokenValue(tok), ":="), "mMvV,;()")
				if v, err := strconv.Atoi(clean); err == nil && v >= 500 && v <= 2000 {
					sensor.VoltageMV = v
					break
				}
			}
		}
	}

	if !foundTemp {
		clean := strings.TrimRight(text, "cC°")
		if v, err := strconv.ParseFloat(strings.TrimSpace(clean), 64); err == nil {
			if v > 0 && v < 150 {
				sensor.TempC = v
				foundTemp = true
			} else if v >= 1000 && v < 150000 {
				sensor.TempC = v / 1000.0
				foundTemp = true
			}
		}
	}
	return sensor, foundTemp
}

// --- Statistics & Markdown Formatting ---

func percentilesInt64(samples []int64) (p50, p99 int64) {
	if len(samples) == 0 {
		return 0, 0
	}
	sorted := slices.Clone(samples)
	slices.Sort(sorted)
	p50 = nearestRankInt64(sorted, 50)
	p99 = nearestRankInt64(sorted, 99)
	return p50, p99
}

func nearestRankInt64(sorted []int64, p float64) int64 {
	n := len(sorted)
	if n == 0 {
		return 0
	}
	idx := int(math.Ceil((p/100.0)*float64(n))) - 1
	if idx < 0 {
		idx = 0
	}
	if idx >= n {
		idx = n - 1
	}
	return sorted[idx]
}

func formatIntCommas(n int64) string {
	neg := n < 0
	if neg {
		n = -n
	}
	s := strconv.FormatInt(n, 10)
	if len(s) <= 3 {
		if neg {
			return "-" + s
		}
		return s
	}
	var b strings.Builder
	if neg {
		b.WriteByte('-')
	}
	rem := len(s) % 3
	if rem > 0 {
		b.WriteString(s[:rem])
		b.WriteByte(',')
	}
	for i := rem; i < len(s); i += 3 {
		if i > rem {
			b.WriteByte(',')
		}
		b.WriteString(s[i : i+3])
	}
	return b.String()
}

func formatMiB(b float64) string {
	return fmt.Sprintf("%.2f MiB", b/float64(1<<20))
}

func formatDurationMS(ms float64) string {
	if ms >= 1000 {
		return fmt.Sprintf("%.2f s", ms/1000.0)
	}
	return fmt.Sprintf("%.1f ms", ms)
}

func formatMarkdown(rep Report) string {
	var b strings.Builder
	b.WriteString("## ZTEPlus Hardware & `dnsguard` Benchmark (`hwbench`)\n\n")
	boardMeta := ""
	if rep.Host.BoardType != "" {
		boardMeta = fmt.Sprintf(" | Board `%s`", rep.Host.BoardType)
		if rep.Host.CPUName != "" {
			boardMeta += fmt.Sprintf(" (`%s`)", rep.Host.CPUName)
		}
	}
	fmt.Fprintf(&b, "> **Host**: `%s/%s` | `%s` | `GOMAXPROCS=%d/%d`%s | **Flash Writes**: `0 B` (RAM-only) | **UTC**: `%s`\n\n",
		rep.Host.GOOS, rep.Host.GOARCH, rep.Host.GoVersion, rep.Host.GOMAXPROCS, rep.Host.NumCPU, boardMeta, rep.Timestamp)

	// Thermal snapshot summary
	b.WriteString("### SoC Thermal Snapshot\n\n")
	if len(rep.ThermalBefore.Sensors) == 0 && len(rep.ThermalAfter.Sensors) == 0 {
		b.WriteString("- No hardware thermal sensors exposed on this host (`/proc/tempsensor` and `/sys/class/thermal/thermal_zone*/temp` unavailable).\n\n")
	} else {
		b.WriteString("| Sensor | Before | After | Delta |\n")
		b.WriteString("|---|---:|---:|---:|\n")
		afterByName := make(map[string]ThermalSensor, len(rep.ThermalAfter.Sensors))
		seen := make(map[string]bool, len(rep.ThermalBefore.Sensors))
		for _, s := range rep.ThermalAfter.Sensors {
			afterByName[s.Name] = s
		}
		for _, pre := range rep.ThermalBefore.Sensors {
			seen[pre.Name] = true
			if post, ok := afterByName[pre.Name]; ok {
				fmt.Fprintf(&b, "| `%s` | %s | %s | `%+.1f °C` |\n",
					pre.Name, formatSensorReading(pre), formatSensorReading(post), post.TempC-pre.TempC)
			} else {
				fmt.Fprintf(&b, "| `%s` | %s | — | — |\n", pre.Name, formatSensorReading(pre))
			}
		}
		for _, post := range rep.ThermalAfter.Sensors {
			if seen[post.Name] {
				continue
			}
			fmt.Fprintf(&b, "| `%s` | — | %s | — |\n", post.Name, formatSensorReading(post))
		}
		b.WriteByte('\n')
	}

	if len(rep.Memory) > 0 {
		b.WriteString("### Memory Copy Bandwidth\n\n")
		b.WriteString("| Tier | Working Set | Copy (GiB/s) | R+W (GiB/s) | Elapsed |\n")
		b.WriteString("|---|---:|---:|---:|---:|\n")
		for _, m := range rep.Memory {
			sizeStr := fmt.Sprintf("%d KiB", m.SizeBytes/1024)
			if m.SizeBytes >= 1<<20 {
				sizeStr = fmt.Sprintf("%d MiB", m.SizeBytes/(1<<20))
			}
			fmt.Fprintf(&b, "| **%s** | `%s` | `%.2f` | `%.2f` | `%s` |\n",
				m.Label, sizeStr, m.CopyGiBs, m.RWGiBs, formatDurationMS(m.ElapsedMS))
		}
		b.WriteByte('\n')
	}

	if len(rep.TLS) > 0 {
		b.WriteString("### Go Stdlib TLS 1.2 Loopback Crypto\n\n")
		b.WriteString("| Cipher Suite | Threads | Throughput (Mbps) | Transferred | Elapsed |\n")
		b.WriteString("|---|---:|---:|---:|---:|\n")
		for _, r := range rep.TLS {
			fmt.Fprintf(&b, "| `%s` (%s) | `%dT` | `%.1f Mbps` | `%s` | `%s` |\n",
				r.Label, r.CipherSuite, r.Threads, r.Mbps, formatMiB(float64(r.Bytes)), formatDurationMS(r.ElapsedMS))
		}
		b.WriteByte('\n')
	}

	if len(rep.DNSGuard) > 0 {
		b.WriteString("### Production `dnsguard` Rule Sweep\n\n")
		b.WriteString("| Rules | `GOMEMLIMIT` | Compact Size | Cold Load | Hot Reload | RSS (Steady / Peak) | Lookup (P50 / P99) | GC Max Pause |\n")
		b.WriteString("|---:|---:|---:|---:|---:|---:|---:|---:|\n")
		for _, r := range rep.DNSGuard {
			memLim := "off"
			if r.MemLimitMB > 0 {
				memLim = fmt.Sprintf("%d MiB", r.MemLimitMB)
			}
			fmt.Fprintf(&b, "| `%s` | `%s` | `%s` (`%.1f B/r`) | `%s` | `%s` | `%s` / `%s` | `%.2f µs` / `%.2f µs` | `%.0f µs` (`%d` GC) |\n",
				formatIntCommas(int64(r.Rules)),
				memLim,
				formatMiB(float64(r.CompactBytes)),
				r.BytesPerRule,
				formatDurationMS(r.ColdLoadMS),
				formatDurationMS(r.HotReloadMS),
				formatMiB(float64(r.RSSBytes)),
				formatMiB(float64(r.PeakRSSBytes)),
				r.LookupP50US,
				r.LookupP99US,
				r.GCMaxPauseUS,
				r.GCCount,
			)
		}
		b.WriteByte('\n')
	}

	if rep.DNS != nil {
		b.WriteString("### Live Local DNS UDP QPS\n\n")
		b.WriteString("| Target | Domain | Concurrency | QPS | Latency (P50 / P99) | Total | Errors |\n")
		b.WriteString("|---|---|---:|---:|---:|---:|---:|\n")
		fmt.Fprintf(&b, "| `%s` | `%s` | `%d` | `%.1f` | `%.2f ms` / `%.2f ms` | `%s` | `%s` |\n\n",
			rep.DNS.Target, rep.DNS.Domain, rep.DNS.Concurrency, rep.DNS.QPS,
			rep.DNS.P50MS, rep.DNS.P99MS,
			formatIntCommas(rep.DNS.TotalQueries), formatIntCommas(rep.DNS.Errors))
	}

	if rep.HTTP != nil {
		b.WriteString("### Live Local HTTP API QPS\n\n")
		b.WriteString("| URL | Concurrency | QPS | Latency (P50 / P99) | Total | Errors |\n")
		b.WriteString("|---|---:|---:|---:|---:|---:|\n")
		fmt.Fprintf(&b, "| `%s` | `%d` | `%.1f` | `%.2f ms` / `%.2f ms` | `%s` | `%s` |\n\n",
			rep.HTTP.URL, rep.HTTP.Concurrency, rep.HTTP.QPS,
			rep.HTTP.P50MS, rep.HTTP.P99MS,
			formatIntCommas(rep.HTTP.TotalRequests), formatIntCommas(rep.HTTP.Errors))
	}

	return b.String()
}

func formatSensorReading(s ThermalSensor) string {
	if s.VoltageMV > 0 {
		return fmt.Sprintf("`%.1f °C` / `%d mV`", s.TempC, s.VoltageMV)
	}
	return fmt.Sprintf("`%.1f °C`", s.TempC)
}
