package main

import (
	"bufio"
	"context"
	_ "embed"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

//go:embed ui.html
var uiHTML []byte

//go:embed app.js
var appJS []byte

//go:embed app.css
var appCSS []byte

const (
	maxHTTPBodyBytes  = 256 << 10 // 256 KiB
	maxHTTPHeaderCnt  = 64
	maxHTTPConns      = 16
	sessionCookieName = "zteplus_lite_sid"
)

var httpWriteTimeout = 10 * time.Second

type App struct {
	slot       slotHost
	configPath string
	dataDir    string
	runDir     string

	cfgWriteMu sync.Mutex
	cfgMu      sync.RWMutex
	cfg        Config
	auth       *AuthManager
	adblock    *Adblock
	dns        *DNSServer
	dataplane  *Dataplane
	sys        *SysInspector
	traffic    *TrafficMonitor

	httpLn net.Listener
	wg     sync.WaitGroup
	stopCh chan struct{}
	closed sync.Once

	refreshWakeCh      chan struct{}
	adblockRefreshUnit time.Duration
	adblockRefreshFn   func(ctx context.Context, url string, cfg Config) (int, int, error)
	wolFn              func(mac, iface string) (string, []string, error)
}

func (a *App) wakeAdblockScheduler() {
	if a.refreshWakeCh == nil {
		return
	}
	select {
	case a.refreshWakeCh <- struct{}{}:
	default:
	}
}

func (a *App) StartAdblockScheduler() {
	if a.stopCh == nil || a.refreshWakeCh == nil {
		return
	}
	a.wg.Add(1)
	go a.adblockSchedulerLoop()
}

func (a *App) adblockSchedulerLoop() {
	defer a.wg.Done()
	unit := a.adblockRefreshUnit
	if unit <= 0 {
		unit = time.Hour
	}
	lastRun := time.Now()
	var timer *time.Timer
	stopTimer := func() {
		if timer == nil {
			return
		}
		if !timer.Stop() {
			select {
			case <-timer.C:
			default:
			}
		}
		timer = nil
	}
	defer stopTimer()

	for {
		cfg := a.getConfig()
		wantAdblock := cfg.AdblockEnabled && cfg.AdblockURL != ""
		var timerCh <-chan time.Time
		if cfg.AdblockRefreshHours > 0 && wantAdblock {
			interval := time.Duration(cfg.AdblockRefreshHours) * unit
			wait := interval - time.Since(lastRun)
			if wait < 0 {
				wait = 0
			}
			stopTimer()
			timer = time.NewTimer(wait)
			timerCh = timer.C
		} else {
			stopTimer()
		}

		select {
		case <-a.stopCh:
			return
		case <-a.refreshWakeCh:
			continue
		case <-timerCh:
			timer = nil
			cur := a.getConfig()
			doAdblock := cur.AdblockEnabled && cur.AdblockURL != ""
			if a.isStopping() || cur.AdblockRefreshHours <= 0 || !doAdblock {
				continue
			}
			rctx, rcancel := a.stopContext(feedTimeout)
			var (
				rules  int
				nbytes int
				err    error
			)
			if a.adblockRefreshFn != nil {
				rules, nbytes, err = a.adblockRefreshFn(rctx, cur.AdblockURL, cur)
			} else if a.adblock != nil && a.dns != nil {
				rules, nbytes, err = a.adblock.RefreshFromURL(rctx, cur.AdblockURL, cur, a.runDir, a.dns.CAPool())
			}
			rcancel()
			if err != nil {
				if !a.isStopping() {
					logMsg("adblock auto-refresh failed: %v (keeping previous rules)", err)
				}
			} else {
				logMsg("adblock auto-refresh ok: %d rules (%d bytes)", rules, nbytes)
			}
			lastRun = time.Now()
		}
	}
}

func (a *App) getConfig() Config {
	a.cfgMu.RLock()
	c := a.cfg.Clone()
	a.cfgMu.RUnlock()
	return c
}

func (a *App) setConfig(c Config) {
	a.cfgMu.Lock()
	a.cfg = c.Clone()
	a.cfgMu.Unlock()
}

type httpReq struct {
	slotBody   func() ([]byte, error)
	slotSize   int
	method     string
	path       string
	query      string
	headers    map[string]string
	body       []byte
	remoteHost string
}

func (a *App) StartHTTP(addr string) error {
	ln, err := net.Listen("tcp4", addr)
	if err != nil {
		return fmt.Errorf("listen http %s: %w", addr, err)
	}
	a.httpLn = ln
	a.wg.Add(1)
	go a.serveHTTP(ln)
	return nil
}

func (a *App) CloseHTTP() {
	a.closed.Do(func() { close(a.stopCh) })
	if a.httpLn != nil {
		_ = a.httpLn.Close()
	}
	waitWithTimeout(&a.wg, 5*time.Second)
}

func (a *App) isStopping() bool {
	if a.stopCh == nil {
		return false
	}
	select {
	case <-a.stopCh:
		return true
	default:
		return false
	}
}

func (a *App) stopContext(timeout time.Duration) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	if a.stopCh == nil {
		return ctx, cancel
	}
	done := make(chan struct{})
	go func() {
		select {
		case <-a.stopCh:
			cancel()
		case <-ctx.Done():
		case <-done:
		}
	}()
	return ctx, func() {
		close(done)
		cancel()
	}
}

func waitWithTimeout(wg *sync.WaitGroup, timeout time.Duration) bool {
	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-done:
		return true
	case <-timer.C:
		return false
	}
}

func (a *App) serveHTTP(ln net.Listener) {
	defer a.wg.Done()
	sem := make(chan struct{}, maxHTTPConns)
	for {
		conn, err := ln.Accept()
		if err != nil {
			select {
			case <-a.stopCh:
				return
			default:
				continue
			}
		}
		select {
		case sem <- struct{}{}:
			a.wg.Add(1)
			go func() {
				defer func() {
					if r := recover(); r != nil {
						logMsg("panic in http worker: %v", r)
					}
					_ = conn.Close()
					<-sem
					a.wg.Done()
				}()
				a.handleHTTPConn(conn)
			}()
		default:
			_ = conn.Close()
		}
	}
}

func (a *App) handleHTTPConn(conn net.Conn) {
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	br := bufio.NewReaderSize(conn, 4096)
	req, err := parseHTTPRequest(br, conn)
	if err != nil {
		if err == io.EOF {
			return
		}
		writeErrJSON(conn, 400, "Bad Request", err.Error())
		return
	}
	a.routeHTTP(conn, req)
}

func parseHTTPRequest(br *bufio.Reader, conn net.Conn) (httpReq, error) {
	var r httpReq
	if ra, ok := conn.RemoteAddr().(*net.TCPAddr); ok {
		r.remoteHost = ra.IP.String()
	}
	reqLine, err := readLimitedLine(br, 2048)
	if err != nil {
		return r, err
	}
	parts := strings.SplitN(reqLine, " ", 3)
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" || (parts[2] != "HTTP/1.0" && parts[2] != "HTTP/1.1") {
		return r, errors.New("malformed request line")
	}
	r.method = parts[0]
	target := parts[1]
	if q := strings.IndexByte(target, '?'); q >= 0 {
		r.path = target[:q]
		r.query = target[q+1:]
	} else {
		r.path = target
	}
	r.headers = make(map[string]string, 8)
	totalHdrBytes := 0
	endOfHeaders := false
	for i := 0; i <= maxHTTPHeaderCnt; i++ {
		line, err := readLimitedLine(br, 4096)
		if err != nil {
			return r, err
		}
		if line == "" {
			endOfHeaders = true
			break
		}
		if i == maxHTTPHeaderCnt {
			return r, errors.New("too many headers")
		}
		totalHdrBytes += len(line)
		if totalHdrBytes > 8192 {
			return r, errors.New("headers too large")
		}
		col := strings.IndexByte(line, ':')
		if col <= 0 {
			return r, errors.New("malformed header")
		}
		k := strings.ToLower(strings.TrimSpace(line[:col]))
		v := strings.TrimSpace(line[col+1:])
		if k == "content-length" {
			if _, exists := r.headers[k]; exists {
				return r, errors.New("duplicate content-length")
			}
		}
		if k == "transfer-encoding" && v != "" {
			return r, errors.New("transfer-encoding not supported")
		}
		r.headers[k] = v
	}
	if !endOfHeaders {
		return r, errors.New("too many headers")
	}
	if clStr := r.headers["content-length"]; clStr != "" {
		if strings.HasPrefix(clStr, "+") {
			return r, errors.New("invalid content-length")
		}
		cl, err := strconv.Atoi(clStr)
		if err != nil || cl < 0 {
			return r, errors.New("invalid content-length")
		}
		if cl > maxHTTPBodyBytes {
			// Defer allocation and reading for single-slot .rpkg uploads (up to 4 MiB).
			if r.method == "POST" && r.path == "/api/slot/install" && cl <= slotMaxPackage {
				r.slotSize = cl
				r.slotBody = func() ([]byte, error) {
					_ = conn.SetReadDeadline(time.Now().Add(30 * time.Second))
					data := make([]byte, cl)
					_, err := io.ReadFull(br, data)
					return data, err
				}
				return r, nil
			}
			return r, errors.New("request body exceeds 256 KiB limit")
		}
		if cl > 0 {
			_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
			r.body = make([]byte, cl)
			if _, err := io.ReadFull(br, r.body); err != nil {
				return r, err
			}
		}
	}
	return r, nil
}

func (a *App) routeHTTP(w io.Writer, req httpReq) {
	if req.path != "/api/health" && !bootCommitted(a.configPath) {
		writeErrJSON(w, 503, "Service Unavailable", "更新待确认，请稍后重试")
		return
	}
	if req.method == "GET" && (req.path == "/" || req.path == "/index.html") {
		writeResponse(w, 200, "OK", "text/html; charset=utf-8", uiHTML, "")
		return
	}
	if req.method == "GET" && req.path == "/app.js" {
		writeResponse(w, 200, "OK", "text/javascript; charset=utf-8", appJS, "")
		return
	}
	if req.method == "GET" && req.path == "/app.css" {
		writeResponse(w, 200, "OK", "text/css; charset=utf-8", appCSS, "")
		return
	}
	if req.method == "GET" && req.path == "/api/health" {
		var j jsonW
		j.o()
		j.bv("ok", true)
		j.sv("version", Version)
		j.bv("dns_running", a.dns != nil && a.dns.running.Load())
		j.e()
		writeResponse(w, 200, "OK", "application/json; charset=utf-8", j.b.Bytes(), "")
		return
	}
	if req.method == "GET" && req.path == "/api/auth/status" {
		cfg := a.getConfig()
		_, authed := a.authenticate(req)
		var j jsonW
		j.o()
		j.bv("password_set", cfg.PasswordHash != "" && cfg.PasswordSalt != "")
		j.bv("authenticated", authed)
		j.sv("version", Version)
		j.e()
		writeResponse(w, 200, "OK", "application/json; charset=utf-8", j.b.Bytes(), "")
		return
	}

	if req.method == "POST" && !checkSameOrigin(req) {
		writeErrJSON(w, 403, "Forbidden", "cross-origin request blocked")
		return
	}

	switch req.method + " " + req.path {
	case "POST /api/auth/setup":
		a.handleSetup(w, req)
		return
	case "POST /api/auth/login":
		a.handleLogin(w, req)
		return
	case "POST /api/auth/logout":
		if tok, ok := a.authenticate(req); ok {
			a.auth.Revoke(tok)
		}
		writeResponse(w, 200, "OK", "application/json; charset=utf-8", []byte(`{"ok":true}`), clearSessionCookie())
		return
	}

	tok, authed := a.authenticate(req)
	if !authed {
		writeErrJSON(w, 401, "Unauthorized", "unauthorized")
		return
	}
	if req.path == "/api/slot" || strings.HasPrefix(req.path, "/api/slot/") {
		a.slotHTTP(w, req, tok)
		return
	}

	switch req.method + " " + req.path {
	case "GET /api/status":
		a.handleStatus(w)
	case "GET /api/config/export":
		a.handleConfigExport(w)
	case "POST /api/config":
		a.handleSaveConfig(w, req)
	case "POST /api/adblock/refresh":
		a.handleAdblockRefresh(w, req)
	case "POST /api/wol":
		a.handleWOL(w, req)
	case "POST /api/uu":
		a.handleUU(w, req)
	case "POST /api/auth/password":
		a.handleChangePassword(w, req, tok)
	default:
		writeErrJSON(w, 404, "Not Found", "not found")
	}
}

func checkSameOrigin(req httpReq) bool {
	raw := req.headers["origin"]
	if raw == "" {
		raw = req.headers["referer"]
	}
	if raw == "" {
		return true
	}
	u, err := parseHTTPURL(raw)
	if err != nil || (u.scheme != "http" && u.scheme != "https") {
		return false
	}
	defaultPort := "80"
	if u.scheme == "https" {
		defaultPort = "443"
	}
	reqHost, reqPort, ok := splitHostAndEffectivePort(req.headers["host"], defaultPort)
	if !ok {
		return false
	}
	op := extractPort(":"+u.port, 0)
	rp := extractPort(":"+reqPort, 0)
	return op > 0 && op == rp && strings.EqualFold(u.host, reqHost)
}

func splitHostAndEffectivePort(hostHdr, defaultPort string) (string, string, bool) {
	h := strings.TrimSpace(hostHdr)
	if h == "" {
		return "", "", false
	}
	if host, port, err := net.SplitHostPort(h); err == nil {
		if host == "" || extractPort(":"+port, 0) == 0 {
			return "", "", false
		}
		return host, port, true
	}
	if strings.HasPrefix(h, "[") && strings.HasSuffix(h, "]") && len(h) > 2 {
		return h[1 : len(h)-1], defaultPort, true
	}
	if strings.ContainsAny(h, ":[]") {
		return "", "", false
	}
	return h, defaultPort, true
}

func (a *App) authenticate(req httpReq) (string, bool) {
	if auth := req.headers["authorization"]; strings.HasPrefix(auth, "Bearer ") {
		tok := strings.TrimSpace(auth[7:])
		if a.auth.Valid(tok) {
			return tok, true
		}
		return "", false
	}
	cookieHdr := req.headers["cookie"]
	if cookieHdr == "" {
		return "", false
	}
	for _, part := range strings.Split(cookieHdr, ";") {
		kv := strings.SplitN(strings.TrimSpace(part), "=", 2)
		if len(kv) == 2 && kv[0] == sessionCookieName {
			if a.auth.Valid(kv[1]) {
				return kv[1], true
			}
		}
	}
	return "", false
}

func badReq(w io.Writer, msg string) { writeErrJSON(w, 400, "Bad Request", msg) }

func parseReqObj(w io.Writer, body []byte) (map[string]jVal, bool) {
	obj, err := parseJSONObject(body)
	if err != nil {
		badReq(w, "invalid JSON")
		return nil, false
	}
	return obj, true
}

func (a *App) handleSetup(w io.Writer, req httpReq) {
	key, ok := a.checkRateLimit(w, req)
	if !ok {
		return
	}
	cfg := a.getConfig()
	if cfg.PasswordHash != "" {
		writeErrJSON(w, 409, "Conflict", "password already configured")
		return
	}
	obj, ok := parseReqObj(w, req.body)
	if !ok {
		a.auth.RecordFail(key)
		return
	}
	pwd, _, err := jStr(obj, "password")
	if err != nil {
		a.auth.RecordFail(key)
		badReq(w, err.Error())
		return
	}
	salt, hash, err := HashPassword(pwd)
	if err != nil {
		a.auth.RecordFail(key)
		badReq(w, err.Error())
		return
	}
	a.cfgWriteMu.Lock()
	cfg = a.getConfig()
	if cfg.PasswordHash != "" {
		a.cfgWriteMu.Unlock()
		writeErrJSON(w, 409, "Conflict", "password already configured")
		return
	}
	cfg.PasswordSalt = salt
	cfg.PasswordHash = hash
	if err := writeConfigAtomic(a.configPath, cfg); err != nil {
		a.cfgWriteMu.Unlock()
		writeErrJSON(w, 500, "Internal Server Error", err.Error())
		return
	}
	a.setConfig(cfg)
	a.cfgWriteMu.Unlock()
	a.auth.ResetFails(key)
	a.writeNewSessionOK(w)
}

func (a *App) checkRateLimit(w io.Writer, req httpReq) (string, bool) {
	key := req.remoteHost
	if key == "" {
		key = "local"
	}
	if a.auth.IsLocked(key) {
		writeErrJSON(w, 429, "Too Many Requests", "too many failed attempts, retry in 60s")
		return key, false
	}
	return key, true
}

func writeSessionOK(w io.Writer, tok string) {
	writeResponse(w, 200, "OK", "application/json; charset=utf-8", []byte(`{"ok":true}`), makeSessionCookie(tok))
}

func (a *App) writeNewSessionOK(w io.Writer) {
	tok, err := a.auth.NewSession()
	if err != nil {
		writeErrJSON(w, 500, "Internal Server Error", err.Error())
		return
	}
	writeSessionOK(w, tok)
}

func (a *App) handleLogin(w io.Writer, req httpReq) {
	key, ok := a.checkRateLimit(w, req)
	if !ok {
		return
	}
	obj, ok := parseReqObj(w, req.body)
	if !ok {
		return
	}
	pwd, _, err := jStr(obj, "password")
	if err != nil {
		badReq(w, err.Error())
		return
	}
	cfg := a.getConfig()
	if !VerifyPassword(cfg.PasswordSalt, cfg.PasswordHash, pwd) {
		a.auth.RecordFail(key)
		writeErrJSON(w, 401, "Unauthorized", "invalid password")
		return
	}
	a.auth.ResetFails(key)
	a.writeNewSessionOK(w)
}

func (a *App) handleChangePassword(w io.Writer, req httpReq, _ string) {
	key, ok := a.checkRateLimit(w, req)
	if !ok {
		return
	}
	obj, ok := parseReqObj(w, req.body)
	if !ok {
		return
	}
	oldPwd, _, err := jStr(obj, "old_password")
	if err != nil {
		badReq(w, err.Error())
		return
	}
	newPwd, _, err := jStr(obj, "new_password")
	if err != nil {
		badReq(w, err.Error())
		return
	}
	a.cfgWriteMu.Lock()
	cfg := a.getConfig()
	if !VerifyPassword(cfg.PasswordSalt, cfg.PasswordHash, oldPwd) {
		a.cfgWriteMu.Unlock()
		a.auth.RecordFail(key)
		writeErrJSON(w, 401, "Unauthorized", "current password incorrect")
		return
	}
	a.auth.ResetFails(key)
	salt, hash, err := HashPassword(newPwd)
	if err != nil {
		a.cfgWriteMu.Unlock()
		badReq(w, err.Error())
		return
	}
	cfg.PasswordSalt = salt
	cfg.PasswordHash = hash
	if err := writeConfigAtomic(a.configPath, cfg); err != nil {
		a.cfgWriteMu.Unlock()
		writeErrJSON(w, 500, "Internal Server Error", err.Error())
		return
	}
	a.setConfig(cfg)
	a.auth.ClearAll()
	tok, err := a.auth.NewSession()
	a.cfgWriteMu.Unlock()
	if err != nil {
		writeErrJSON(w, 500, "Internal Server Error", err.Error())
		return
	}
	writeSessionOK(w, tok)
}

func (a *App) handleStatus(w io.Writer) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	cfg := a.getConfig()
	rules, source, loadedAt := a.adblock.Stats()
	dnsStats := a.dns.Stats()
	sys := a.sys.Collect(ctx)
	uu := a.sys.UUStatus(ctx)
	dp := a.dataplane.Status()
	blocked := a.adblock.RecentBlocked()
	clients := a.sys.ListClients(cfg.LANInterface, cfg.BypassMACs, cfg.PausedMACs)
	var traffic TrafficSnapshot
	if a.traffic != nil {
		traffic = a.traffic.Snapshot()
	}

	var j jsonW
	j.o()
	j.bv("ok", true)
	j.sv("version", Version)

	j.k("system")
	j.o()
	j.sv("model", sys.Model)
	j.sv("firmware", sys.Firmware)
	j.sv("arch", sys.Arch)
	j.sv("cpus_allowed", sys.CPUsAllowed)
	j.iv("cpu_online", int64(sys.CPUOnline))
	j.uv("uptime_sec", sys.UptimeSec)
	j.uv("mem_total_kb", sys.MemTotalKB)
	j.uv("mem_used_kb", sys.MemUsedKB)
	j.uv("mem_avail_kb", sys.MemAvailKB)
	j.uv("go_heap_alloc_kb", sys.GoHeapAllocKB)
	j.uv("go_sys_kb", sys.GoSysKB)
	j.sv("flash_path", sys.FlashPath)
	j.fv2("flash_free_mib", sys.FlashFreeX100)
	j.fv2("flash_total_mib", sys.FlashTotalX100)
	j.iv("temp_c", int64(sys.TempC))
	j.bv("temp_valid", sys.TempValid)
	j.iv("max_rules_cap", int64(HardMaxRulesCap))
	j.iv("cache_size_cap", int64(HardCacheSizeCap))
	j.e()

	j.k("traffic")
	j.writeTraffic(traffic)

	j.k("dns")
	j.o()
	j.uv("queries", dnsStats.Queries)
	j.uv("blocked", dnsStats.Blocked)
	j.uv("cache_hits", dnsStats.CacheHits)
	j.uv("hosts_hits", dnsStats.HostsHits)
	j.uv("split_dns_hits", dnsStats.SplitDNSHits)
	j.uv("dot_queries", dnsStats.DoTQueries)
	j.uv("doh_queries", dnsStats.DoHQueries)
	j.uv("udp_queries", dnsStats.UDPQueries)
	j.uv("udp_fallbacks", dnsStats.UDPFallbacks)
	j.uv("upstream_errors", dnsStats.UpstreamErrors)
	j.iv("cache_entries", int64(dnsStats.CacheEntries))
	j.bv("ca_loaded", dnsStats.CALoaded)
	j.bv("dot_backoff", dnsStats.DoTBackoff)
	j.bv("running", dnsStats.Running)
	j.e()

	j.k("dataplane")
	j.writeDP(dp)
	j.k("uu")
	j.writeUU(uu)
	j.iv("adblock_rules", int64(rules))
	j.sv("adblock_source", source)
	j.sv("adblock_loaded", loadedAt)

	j.k("clients")
	j.a()
	for _, cl := range clients {
		j.o()
		j.sv("ip", cl.IP)
		j.sv("mac", cl.MAC)
		j.sv("hostname", cl.Hostname)
		j.bv("bypassed", cl.Bypassed)
		j.bv("paused", cl.Paused)
		j.e()
	}
	j.z()

	j.k("recent_blocked")
	j.a()
	for _, b := range blocked {
		j.o()
		j.sv("domain", b.Domain)
		j.sv("qtype", b.QType)
		j.sv("client", b.Client)
		j.sv("reason", b.Reason)
		j.sv("time", b.Time)
		j.e()
	}
	j.z()

	j.k("presets")
	j.a()
	for _, p := range BuiltinUpstreamPresets {
		j.o()
		j.sv("id", p.ID)
		j.sv("label", p.Label)
		j.sv("primary", p.Primary)
		j.e()
	}
	j.z()

	j.k("config")
	j.writeCfg(cfg, false)
	j.e()

	writeResponse(w, 200, "OK", "application/json; charset=utf-8", j.b.Bytes(), "")
}

func (a *App) handleSaveConfig(w io.Writer, req httpReq) {
	obj, ok := parseReqObj(w, req.body)
	if !ok {
		return
	}
	a.cfgWriteMu.Lock()
	cfg := a.getConfig()
	prevAdblockEnabled := cfg.AdblockEnabled
	prevMaxRules := cfg.MaxRules
	prevRefreshHours := cfg.AdblockRefreshHours
	prevAdblockURL := cfg.AdblockURL
	if err := applyConfigObj(&cfg, obj, false); err != nil {
		a.cfgWriteMu.Unlock()
		badReq(w, err.Error())
		return
	}
	if err := cfg.Normalize(); err != nil {
		a.cfgWriteMu.Unlock()
		badReq(w, err.Error())
		return
	}
	if _, touchedPaused := obj["paused_macs"]; touchedPaused && len(cfg.PausedMACs) > 0 && req.remoteHost != "" && a.sys != nil {
		if callerMAC := a.sys.LookupMACByIP(cfg.LANInterface, req.remoteHost); callerMAC != "" {
			if slices.Contains(cfg.PausedMACs, callerMAC) {
				a.cfgWriteMu.Unlock()
				badReq(w, "cannot pause your own device")
				return
			}
		}
	}
	if err := writeConfigAtomic(a.configPath, cfg); err != nil {
		a.cfgWriteMu.Unlock()
		writeErrJSON(w, 500, "Internal Server Error", err.Error())
		return
	}
	a.setConfig(cfg)
	a.dns.ApplyConfig(cfg)
	var applyErrs []string
	if prevAdblockEnabled != cfg.AdblockEnabled || prevMaxRules != cfg.MaxRules {
		if _, _, err := a.adblock.Reload(cfg, a.dataDir, a.runDir); err != nil {
			logMsg("adblock reload error: %v", err)
			applyErrs = append(applyErrs, "adblock reload failed: "+err.Error())
		}
	} else {
		a.adblock.SetListsOnly(cfg.AdblockEnabled, cfg.Whitelist, cfg.Blacklist)
	}
	if prevAdblockEnabled != cfg.AdblockEnabled || prevRefreshHours != cfg.AdblockRefreshHours || prevAdblockURL != cfg.AdblockURL {
		a.wakeAdblockScheduler()
	}
	var dp DataplaneStatus
	if !a.isStopping() {
		rctx, rcancel := context.WithTimeout(context.Background(), 10*time.Second)
		dp = a.dataplane.Reconcile(rctx, cfg)
		rcancel()
		if dp.LiteGuardError != "" {
			applyErrs = append(applyErrs, "lite guard failed: "+dp.LiteGuardError)
		}
		if len(cfg.PausedMACs) > 0 && (!dp.PausedActive || dp.PausedError != "") {
			msg := dp.PausedError
			if msg == "" {
				msg = "paused chain inactive"
			}
			applyErrs = append(applyErrs, "device pause apply failed: "+msg)
		}
		if cfg.DNSHijack && (!dp.IPv4HijackActive || dp.IPv4Error != "") {
			msg := dp.IPv4Error
			if msg == "" {
				msg = "ipv4 dns redirect inactive"
			}
			applyErrs = append(applyErrs, "dns hijack apply failed: "+msg)
		}
		if cfg.DNSHijack && cfg.IPv6DNSGuard && (!dp.IPv6GuardActive || dp.IPv6Error != "") {
			msg := dp.IPv6Error
			if msg == "" {
				msg = "ipv6 dns guard inactive"
			}
			applyErrs = append(applyErrs, "ipv6 dns guard failed: "+msg)
		}
	} else {
		dp = a.dataplane.Status()
	}
	a.cfgWriteMu.Unlock()
	rules, source, _ := a.adblock.Stats()

	var j jsonW
	j.o()
	if len(applyErrs) > 0 {
		j.bv("ok", false)
		j.sv("error", strings.Join(applyErrs, "; "))
	} else {
		j.bv("ok", true)
	}
	j.k("config")
	j.writeCfg(cfg, false)
	j.k("dataplane")
	j.writeDP(dp)
	j.iv("adblock_rules", int64(rules))
	j.sv("adblock_source", source)
	j.e()
	if len(applyErrs) > 0 {
		writeResponse(w, 500, "Internal Server Error", "application/json; charset=utf-8", j.b.Bytes(), "")
		return
	}
	writeResponse(w, 200, "OK", "application/json; charset=utf-8", j.b.Bytes(), "")
}

func (a *App) handleAdblockRefresh(w io.Writer, req httpReq) {
	cfg := a.getConfig()
	targetURL := cfg.AdblockURL
	if len(req.body) > 0 {
		obj, ok := parseReqObj(w, req.body)
		if !ok {
			return
		}
		if u, ok, err := jStr(obj, "url"); err != nil {
			badReq(w, err.Error())
			return
		} else if ok && strings.TrimSpace(u) != "" {
			targetURL = strings.TrimSpace(u)
		}
	}
	if targetURL == "" {
		badReq(w, "adblock_url not set")
		return
	}
	if len(targetURL) > maxAdblockURL {
		badReq(w, "adblock_url too long")
		return
	}
	if _, err := parseHTTPURL(targetURL); err != nil {
		badReq(w, err.Error())
		return
	}
	start := time.Now()
	pool := a.dns.CAPool()
	rctx, rcancel := a.stopContext(feedTimeout)
	defer rcancel()
	rules, nbytes, err := a.adblock.refreshFromURLWith(rctx, targetURL, cfg, a.runDir, pool, a.safeRealResolver(), nil)
	if err != nil {
		if errors.Is(err, errRefreshInProgress) {
			writeErrJSON(w, 409, "Conflict", err.Error())
			return
		}
		writeErrJSON(w, 502, "Bad Gateway", err.Error())
		return
	}
	var j jsonW
	j.o()
	j.bv("ok", true)
	j.iv("rules", int64(rules))
	j.iv("bytes", int64(nbytes))
	j.sv("source", "ram:ads-live.txt")
	j.iv("elapsed_ms", time.Since(start).Milliseconds())
	j.e()
	writeResponse(w, 200, "OK", "application/json; charset=utf-8", j.b.Bytes(), "")
}

func (a *App) handleWOL(w io.Writer, req httpReq) {
	obj, ok := parseReqObj(w, req.body)
	if !ok {
		return
	}
	mac, _, err := jStr(obj, "mac")
	if err != nil {
		badReq(w, err.Error())
		return
	}
	name, _, err := jStr(obj, "name")
	if err != nil {
		badReq(w, err.Error())
		return
	}
	save, _, err := jBool(obj, "save")
	if err != nil {
		badReq(w, err.Error())
		return
	}
	cfg := a.getConfig()
	fn := a.wolFn
	if fn == nil {
		fn = SendWOL
	}
	normMAC, targets, err := fn(mac, cfg.LANInterface)
	if err != nil {
		badReq(w, err.Error())
		return
	}
	if save {
		a.cfgWriteMu.Lock()
		cfg = a.getConfig()
		exists := false
		for _, p := range cfg.WOLPresets {
			if p.MAC == normMAC {
				exists = true
				break
			}
		}
		if !exists && len(cfg.WOLPresets) < maxWOLPresets {
			nm := truncateRunes(strings.TrimSpace(name), 48)
			if nm == "" {
				nm = normMAC
			}
			cfg.WOLPresets = append(cfg.WOLPresets, WOLPreset{Name: nm, MAC: normMAC})
			if err := SaveConfigAtomic(a.configPath, cfg); err != nil {
				a.cfgWriteMu.Unlock()
				writeErrJSON(w, 500, "Internal Server Error", err.Error())
				return
			}
			a.setConfig(cfg)
		}
		a.cfgWriteMu.Unlock()
	}
	var j jsonW
	j.o()
	j.bv("ok", true)
	j.sv("mac", normMAC)
	j.sl("targets", targets)
	j.wol("wol_presets", cfg.WOLPresets)
	j.e()
	writeResponse(w, 200, "OK", "application/json; charset=utf-8", j.b.Bytes(), "")
}

func (a *App) handleUU(w io.Writer, req httpReq) {
	obj, ok := parseReqObj(w, req.body)
	if !ok {
		return
	}
	enabled, _, err := jBool(obj, "enabled")
	if err != nil {
		badReq(w, err.Error())
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	st, err := a.sys.SetUUEnabled(ctx, enabled)
	if err != nil {
		var j jsonW
		j.o()
		j.bv("ok", false)
		j.sv("error", err.Error())
		j.k("uu")
		j.writeUU(st)
		j.e()
		writeResponse(w, 400, "Bad Request", "application/json; charset=utf-8", j.b.Bytes(), "")
		return
	}
	var j jsonW
	j.o()
	j.bv("ok", true)
	j.k("uu")
	j.writeUU(st)
	j.e()
	writeResponse(w, 200, "OK", "application/json; charset=utf-8", j.b.Bytes(), "")
}

func redactSecretURL(raw string, redactPath bool) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	schemeEnd := strings.Index(s, "://")
	if schemeEnd <= 0 {
		return ""
	}
	scheme := strings.ToLower(s[:schemeEnd])
	if scheme != "http" && scheme != "https" {
		return ""
	}
	rest := s[schemeEnd+3:]
	auth := rest
	path := ""
	if idx := strings.IndexAny(rest, "/?#"); idx >= 0 {
		auth = rest[:idx]
		tail := rest[idx:]
		if q := strings.IndexAny(tail, "?#"); q >= 0 {
			tail = tail[:q]
		}
		path = tail
	}
	// Strip userinfo@ from authority only (preserving '@' in paths such as @meta).
	if at := strings.LastIndexByte(auth, '@'); at >= 0 {
		auth = auth[at+1:]
	}
	if auth == "" {
		return ""
	}
	if redactPath {
		return scheme + "://" + auth + "/[redacted]"
	}
	return scheme + "://" + auth + path
}

func redactUpstream(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	if strings.HasPrefix(s, "https://") || strings.HasPrefix(s, "http://") {
		return redactSecretURL(raw, true)
	}
	return raw
}

func (a *App) handleConfigExport(w io.Writer) {
	cfg := a.getConfig()
	cfg.AdblockURL = redactSecretURL(cfg.AdblockURL, false)
	upstreams := strings.Split(cfg.CustomUpstream, ",")
	for i, upstream := range upstreams {
		upstreams[i] = redactUpstream(upstream)
	}
	cfg.CustomUpstream = strings.Join(upstreams, ",")
	for i, rule := range cfg.SplitDNS {
		cfg.SplitDNS[i].Upstream = redactUpstream(rule.Upstream)
	}
	var j jsonW
	j.writeCfg(cfg, false)
	j.b.WriteByte('\n')
	writeResponseHdr(w, 200, "OK", "application/json; charset=utf-8", j.b.Bytes(),
		"Content-Disposition: attachment; filename=\"zteplus-lite-config.json\"\r\n")
}

func (a *App) localDNSAddr() string {
	if a.dns == nil {
		return ""
	}
	return net.JoinHostPort("127.0.0.1", strconv.Itoa(extractPort(a.getConfig().ListenDNS, DefaultDNSPort)))
}

func (a *App) realIPResolver() func(context.Context, string) (netip.Addr, error) {
	if a.dns == nil {
		return nil
	}
	return a.dns.ResolveRealIPv4
}

func (a *App) safeRealResolver() func(context.Context, string) (netip.Addr, error) {
	realFn := a.realIPResolver()
	localDNS := a.localDNSAddr()
	return func(ctx context.Context, host string) (netip.Addr, error) {
		return resolveSafeIPWithReal(ctx, host, realFn, localDNS)
	}
}

func makeSessionCookie(tok string) string {
	return sessionCookieName + "=" + tok + "; Path=/; HttpOnly; SameSite=Strict; Max-Age=86400"
}

func clearSessionCookie() string {
	return sessionCookieName + "=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0"
}

func writeErrJSON(w io.Writer, status int, reason, msg string) {
	var j jsonW
	j.o()
	j.bv("ok", false)
	j.sv("error", msg)
	j.e()
	writeResponse(w, status, reason, "application/json; charset=utf-8", j.b.Bytes(), "")
}

func writeResponse(w io.Writer, status int, reason, contentType string, body []byte, setCookie string) {
	hdr := ""
	if setCookie != "" {
		hdr = "Set-Cookie: " + setCookie + "\r\n"
	}
	writeResponseHdr(w, status, reason, contentType, body, hdr)
}

func writeResponseHdr(w io.Writer, status int, reason, contentType string, body []byte, extraHdr string) {
	if conn, ok := w.(net.Conn); ok {
		_ = conn.SetWriteDeadline(time.Now().Add(httpWriteTimeout))
	}
	var b [512]byte
	p := append(b[:0], "HTTP/1.1 "...)
	p = strconv.AppendInt(p, int64(status), 10)
	p = append(p, ' ')
	p = append(p, reason...)
	p = append(p, "\r\nContent-Type: "...)
	p = append(p, contentType...)
	p = append(p, "\r\nContent-Length: "...)
	p = strconv.AppendInt(p, int64(len(body)), 10)
	p = append(p, "\r\nConnection: close\r\nX-Content-Type-Options: nosniff\r\nX-Frame-Options: DENY\r\nReferrer-Policy: no-referrer\r\nCache-Control: no-store\r\nContent-Security-Policy: default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'\r\n"...)
	if extraHdr != "" {
		p = append(p, extraHdr...)
	}
	p = append(p, "\r\n"...)
	_, _ = w.Write(p)
	_, _ = w.Write(body)
}
