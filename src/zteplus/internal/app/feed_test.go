package app

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"zteplus/internal/config"
	"zteplus/internal/core"
	"zteplus/internal/dnsguard"
	"zteplus/internal/model"
	"zteplus/internal/server"
)

func TestQuotaHeader(t *testing.T) {
	q := feedQuota("upload=101; download=203; Total=8192; expire=1800000000; token=private")
	if q == nil || q.Used != 304 || q.Total != 8192 || q.Expires != 1800000000 {
		t.Fatal(q)
	}
	if feedQuota("download=-1; total=bogus; expire=9000000000000000; private=123") != nil {
		t.Fatal("accepted invalid quota")
	}
}

func TestFeedRestoreSchedule(t *testing.T) {
	a := newTestApp(t)
	// Unified adblock refresh cadence governs online adblock slots globally.
	if err := a.Store().Update(func(c *config.Config) error {
		c.Adblock.RefreshHours = 12
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	for _, tc := range []struct {
		name, updated string
		deferRefresh  bool
	}{
		{"fresh", now.Add(-time.Hour).Format(time.RFC3339), true},
		{"expired", now.Add(-13 * time.Hour).Format(time.RFC3339), false},
		{"future", now.Add(time.Hour).Format(time.RFC3339), false},
		{"undated", "", false},
		{"invalid", "unknown", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, kind := range []string{"proxy", "adblock"} {
				saved := snapshot{URL: "https://example.org/list", Text: "ads.example.org",
					Status: server.FeedStatus{Count: 1, Hours: 12, Updated: tc.updated}}
				data, err := json.Marshal(saved)
				if err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(a.feedPath(kind), data, 0600); err != nil {
					t.Fatal(err)
				}
			}
			a.restoreFeeds(a.store.Get())
			for i := range a.feeds {
				f := &a.feeds[i]
				if f.status.Error != "" || f.next.After(now) != tc.deferRefresh || (tc.deferRefresh && !f.next.Equal(now.Add(11*time.Hour))) {
					t.Fatalf("feed %d: next=%v error=%s", i, f.next, f.status.Error)
				}
			}
		})
	}
}

func TestFeedRetryKeepsSnapshotAndReportsStage(t *testing.T) {
	a := newTestApp(t)
	cfg := a.store.Get()
	cfg.Core.SubscriptionURL = "http://example.org/private-test-value"
	a.restoreFeeds(cfg)
	f := &a.feeds[0]
	if !f.next.IsZero() || f.url != cfg.Core.SubscriptionURL {
		t.Fatal("legacy URL-only subscription should refresh immediately")
	}
	// HTTP is rejected before dialing. Simulate a last good in-memory refresh.
	path := filepath.Join(cfg.RuntimeDir, "rules", "sub.yaml")
	const previous = "proxies: [{name: private-test-value}]\n"
	if err := os.WriteFile(path, []byte(previous), 0600); err != nil {
		t.Fatal(err)
	}
	f.status.Count = 1
	updated := time.Now().UTC().Add(-time.Hour).Format(time.RFC3339)
	f.status.Updated = updated
	before := time.Now()
	st, err := a.Feed(t.Context(), "proxy", server.FeedRequest{Action: "refresh"})
	if err == nil || st.Count != 1 || st.Updated != updated || f.next.Before(before.Add(15*time.Minute)) || f.next.After(time.Now().Add(15*time.Minute)) {
		t.Fatal("unexpected retry schedule or previous status lost", st, f.next)
	}
	if got, err := os.ReadFile(path); err != nil || string(got) != previous {
		t.Fatal("failed refresh replaced the active list", err)
	}
	w := httptest.NewRecorder()
	a.control(w, httptest.NewRequest("GET", "/doctor", nil))
	var report struct {
		Feed map[string]any `json:"proxy_feed"`
	}
	if json.Unmarshal(w.Body.Bytes(), &report) != nil || bytes.Contains(w.Body.Bytes(), []byte("private-test-value")) || report.Feed["failure_stage"] != "download" || report.Feed["next_refresh"] != f.next.UTC().Format(time.RFC3339) {
		t.Fatal("missing or unsafe feed diagnostics")
	}
}

// newMockConnectProxy starts an HTTP CONNECT proxy forwarding tunnels to
// targetAddr (ignoring the requested authority) and counting CONNECT calls.
func newMockConnectProxy(t *testing.T, targetAddr string, hits *atomic.Int32) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect {
			http.Error(w, "connect only", http.StatusMethodNotAllowed)
			return
		}
		if hits != nil {
			hits.Add(1)
		}
		up, err := net.DialTimeout("tcp", targetAddr, 2*time.Second)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		hj, ok := w.(http.Hijacker)
		if !ok {
			_ = up.Close()
			http.Error(w, "no hijack", http.StatusInternalServerError)
			return
		}
		clientConn, _, err := hj.Hijack()
		if err != nil {
			_ = up.Close()
			return
		}
		_, _ = clientConn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
		go func() {
			_, _ = io.Copy(up, clientConn)
			_ = up.Close()
		}()
		go func() {
			_, _ = io.Copy(clientConn, up)
			_ = clientConn.Close()
		}()
	}))
	t.Cleanup(srv.Close)
	return srv
}

func testServerTLSConfig(srv *httptest.Server, serverName string) *tls.Config {
	base := srv.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
	base.ServerName = serverName
	return base
}

func TestValidatePublicFeedURLSSRF(t *testing.T) {
	good := []string{
		"https://cdn.jsdelivr.net/gh/217heidai/adblockfilters@main/rules/adblockdnslite.txt",
		"https://example.com:443/sub.yaml",
		"https://1.1.1.1/list.txt",
		"https://[2606:4700:4700::1111]/list.txt",
	}
	for _, u := range good {
		if err := validatePublicFeedURL(u); err != nil {
			t.Fatalf("validatePublicFeedURL(%q) = %v, want nil", u, err)
		}
	}
	bad := []string{
		"http://example.com/list",
		"https://example.com:8443/list",
		"https://user:pass@example.com/list",
		"https://example.com/list#frag",
		"https://127.0.0.1/admin",
		"https://192.168.5.1/api",
		"https://10.0.0.1/api",
		"https://172.16.0.1/api",
		"https://169.254.169.254/latest",
		"https://100.64.0.1/cgnat",
		"https://0.0.0.0/x",
		"https://[::1]/x",
		"https://[::ffff:127.0.0.1]/x",
		"https://[::ffff:192.168.5.1]/x",
		"https://[fe80::1]/x",
		"https://[fc00::1]/x",
		"https://localhost/x",
		"https://localhost./x",
		"https://api.localhost/x",
		"https://router.local/x",
		"https://router.local./x",
		"https://nas.lan/x",
		"https://box.home.arpa/x",
		"https://host.localdomain/x",
		"https://svc.internal/x",
		"https://router/x",
		"https://127.1/x",
		"https://0177.0.0.1/x",
		"https://0x7f.0.0.1/x",
		"https://2130706433/x",
	}
	for _, u := range bad {
		err := validatePublicFeedURL(u)
		if err == nil || !errors.Is(err, errFeedPolicy) {
			t.Fatalf("validatePublicFeedURL(%q) = %v, want errFeedPolicy", u, err)
		}
	}
}

func TestFeedRedirectsAndSSRF(t *testing.T) {
	var seenAuth, seenCookie atomic.Value
	seenAuth.Store("")
	seenCookie.Store("")

	var cdnSrv *httptest.Server
	cdnSrv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenAuth.Store(r.Header.Get("Authorization"))
		seenCookie.Store(r.Header.Get("Cookie"))
		switch r.URL.Path {
		case "/final":
			w.Header().Set("Subscription-Userinfo", "upload=10; download=20; total=100")
			_, _ = w.Write([]byte("||ads.example.org^\n"))
		case "/hop3":
			http.Redirect(w, r, "https://cdn.example.com/final", http.StatusFound)
		default:
			http.NotFound(w, r)
		}
	}))
	defer cdnSrv.Close()

	originSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/redir-ok":
			http.Redirect(w, r, "https://cdn.example.com/final", http.StatusFound)
		case "/hop1":
			http.Redirect(w, r, "https://origin.example.com/hop2", http.StatusMovedPermanently)
		case "/hop2":
			http.Redirect(w, r, "https://cdn.example.com/hop3", http.StatusFound)
		case "/too-many":
			http.Redirect(w, r, "https://origin.example.com/hop1", http.StatusFound)
		case "/to-http":
			http.Redirect(w, r, "http://cdn.example.com/final", http.StatusFound)
		case "/to-loopback":
			http.Redirect(w, r, "https://127.0.0.1/final", http.StatusFound)
		case "/to-lan":
			http.Redirect(w, r, "https://192.168.5.1/final", http.StatusFound)
		case "/to-local":
			http.Redirect(w, r, "https://router.local/final", http.StatusFound)
		default:
			http.NotFound(w, r)
		}
	}))
	defer originSrv.Close()

	// Both httptest TLS servers issue leaf certs for example.com / 127.0.0.1;
	// combine their roots and route origin/cdn hosts to their respective listeners.
	pool := originSrv.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs.Clone()
	pool.AddCert(cdnSrv.Certificate())
	tlsCfg := &tls.Config{RootCAs: pool, ServerName: "example.com", MinVersion: tls.VersionTLS12}
	routeDial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, _, _ := net.SplitHostPort(addr)
		target := originSrv.Listener.Addr().String()
		if strings.HasPrefix(host, "cdn.") {
			target = cdnSrv.Listener.Addr().String()
		}
		return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, network, target)
	}
	opts := feedTransportOpts{
		directDial: routeDial,
		directTLS:  tlsCfg,
	}

	// 1. Single HTTPS 302 redirect succeeds and preserves quota header.
	var st server.FeedStatus
	body, err := downloadFeedWithOpts(t.Context(), "https://origin.example.com/redir-ok", feedLimit, &st, opts)
	if err != nil || body != "||ads.example.org^\n" || st.Quota == nil || st.Quota.Used != 30 {
		t.Fatalf("1-hop redirect failed: body=%q st=%+v err=%v", body, st, err)
	}

	// 2. Exact 3-hop HTTPS redirect (hop1 -> hop2 -> hop3 -> final) succeeds.
	st = server.FeedStatus{}
	body, err = downloadFeedWithOpts(t.Context(), "https://origin.example.com/hop1", feedLimit, &st, opts)
	if err != nil || body != "||ads.example.org^\n" {
		t.Fatalf("3-hop redirect failed: body=%q err=%v", body, err)
	}

	// 3. Cross-host redirect strips Authorization and Cookie headers.
	req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://origin.example.com/redir-ok", nil)
	req.Header.Set("Authorization", "Bearer secret-token")
	req.Header.Set("Cookie", "sid=secret")
	c := &http.Client{
		Transport: &http.Transport{DialContext: routeDial, TLSClientConfig: tlsCfg, DisableKeepAlives: true},
		CheckRedirect: feedCheckRedirect(func(_ context.Context, next string) error {
			return validatePublicFeedURL(next)
		}),
	}
	resp, err := c.Do(req)
	if err != nil {
		t.Fatalf("cross-host check failed: %v", err)
	}
	_ = resp.Body.Close()
	if seenAuth.Load().(string) != "" || seenCookie.Load().(string) != "" {
		t.Fatalf("cross-host redirect leaked credentials: auth=%q cookie=%q", seenAuth.Load(), seenCookie.Load())
	}

	// 4. >3 hops (4 redirects), HTTP downgrade, loopback, LAN IP, and .local are blocked.
	for _, path := range []string{"/too-many", "/to-http", "/to-loopback", "/to-lan", "/to-local"} {
		if _, err := downloadFeedWithOpts(t.Context(), "https://origin.example.com"+path, feedLimit, &st, opts); err == nil || !errors.Is(err, errFeedPolicy) {
			t.Fatalf("redirect %s should be blocked by policy, got err=%v", path, err)
		}
	}
}

func TestFeedLocalProxyFallbackAndSSRFInvariant(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/ok":
			w.Header().Set("Subscription-Userinfo", "upload=5; download=7; total=50")
			_, _ = w.Write([]byte("||ad.overseas.example^\n"))
		case "/redir-private":
			http.Redirect(w, r, "https://192.168.5.1/admin", http.StatusFound)
		case "/redir-rebind":
			http.Redirect(w, r, "https://rebind.example.com/secret", http.StatusFound)
		case "/redir-http":
			http.Redirect(w, r, "http://overseas.example.com/ok", http.StatusFound)
		case "/not-found":
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	var proxyHits atomic.Int32
	proxySrv := newMockConnectProxy(t, srv.Listener.Addr().String(), &proxyHits)
	tlsCfg := testServerTLSConfig(srv, "example.com")

	failDial := func(context.Context, string, string) (net.Conn, error) {
		return nil, errors.New("simulated GFW TCP timeout")
	}
	publicLookup := func(_ context.Context, _, host string) ([]netip.Addr, error) {
		switch host {
		case "rebind.example.com":
			return []netip.Addr{netip.MustParseAddr("192.168.5.1")}, nil
		case "mixed.example.com":
			return []netip.Addr{netip.MustParseAddr("93.184.216.34"), netip.MustParseAddr("127.0.0.1")}, nil
		case "timeout.example.com":
			return nil, errors.New("i/o timeout")
		default:
			return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, nil
		}
	}

	// 1. Direct failure on public HTTPS host cleanly falls back to local proxy.
	var st server.FeedStatus
	opts := feedTransportOpts{
		directDial: failDial,
		lookupIP:   publicLookup,
		proxyURL:   func(context.Context) string { return proxySrv.URL },
		directTLS:  tlsCfg,
		proxyTLS:   tlsCfg,
	}
	body, err := downloadFeedWithOpts(t.Context(), "https://overseas.example.com/ok", feedLimit, &st, opts)
	if err != nil || body != "||ad.overseas.example^\n" || proxyHits.Load() != 1 || st.Quota == nil || st.Quota.Used != 12 {
		t.Fatalf("proxy fallback failed: body=%q hits=%d st=%+v err=%v", body, proxyHits.Load(), st, err)
	}

	// 2. DNS timeout on public domain still falls back cleanly via proxy.
	proxyHits.Store(0)
	body, err = downloadFeedWithOpts(t.Context(), "https://timeout.example.com/ok", feedLimit, &st, opts)
	if err != nil || body != "||ad.overseas.example^\n" || proxyHits.Load() != 1 {
		t.Fatalf("dns-timeout proxy fallback failed: body=%q hits=%d err=%v", body, proxyHits.Load(), err)
	}

	// 3. Domain resolving to private IP via dialFeedWithLookup NEVER hits proxy.
	proxyHits.Store(0)
	optsPrivateDial := opts
	optsPrivateDial.directDial = func(ctx context.Context, network, addr string) (net.Conn, error) {
		return dialFeedWithLookup(ctx, network, addr, publicLookup)
	}
	if _, err := downloadFeedWithOpts(t.Context(), "https://rebind.example.com/ok", feedLimit, &st, optsPrivateDial); err == nil || !errors.Is(err, errFeedPolicy) || proxyHits.Load() != 0 {
		t.Fatalf("private DNS bypassed SSRF to proxy: hits=%d err=%v", proxyHits.Load(), err)
	}

	// 4. Even if direct fails with generic dial error, mixed public+loopback DNS is blocked before proxy.
	proxyHits.Store(0)
	if _, err := downloadFeedWithOpts(t.Context(), "https://mixed.example.com/ok", feedLimit, &st, opts); err == nil || !errors.Is(err, errFeedPolicy) || proxyHits.Load() != 0 {
		t.Fatalf("mixed private DNS bypassed SSRF to proxy: hits=%d err=%v", proxyHits.Load(), err)
	}

	// 5. Redirect during proxy fallback to LAN IP, rebinding domain, or HTTP is blocked.
	for _, path := range []string{"/redir-private", "/redir-rebind", "/redir-http"} {
		if _, err := downloadFeedWithOpts(t.Context(), "https://overseas.example.com"+path, feedLimit, &st, opts); err == nil || !errors.Is(err, errFeedPolicy) {
			t.Fatalf("proxy redirect %s should be rejected by policy, got err=%v", path, err)
		}
	}

	// 6. Clean HTTP 404 on direct does NOT fall back to proxy.
	proxyHits.Store(0)
	optsDirectOK := opts
	optsDirectOK.directDial = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, network, srv.Listener.Addr().String())
	}
	if _, err := downloadFeedWithOpts(t.Context(), "https://overseas.example.com/not-found", feedLimit, &st, optsDirectOK); err == nil || proxyHits.Load() != 0 {
		t.Fatalf("HTTP 404 should not trigger proxy fallback: hits=%d err=%v", proxyHits.Load(), err)
	}
}

func TestLocalProxyURLConditions(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	port := ln.Addr().(*net.TCPAddr).Port

	cfg := config.Default()
	cfg.Proxy.Mode = model.ModeHybrid
	cfg.Proxy.MixedPort = port
	cfg.Proxy.AllowLAN = false
	cfg.Proxy.BindAddress = "127.0.0.1"

	realSel := func(context.Context) (core.Selector, error) {
		return core.Selector{Now: "[S1] HK-01"}, nil
	}
	if got := localProxyURLFrom(t.Context(), cfg, true, realSel); got != fmt.Sprintf("http://127.0.0.1:%d", port) {
		t.Fatalf("localProxyURLFrom(real) = %q, want http://127.0.0.1:%d", got, port)
	}
	// Bypass mode -> empty
	bypassCfg := cfg
	bypassCfg.Proxy.Mode = model.ModeBypass
	if got := localProxyURLFrom(t.Context(), bypassCfg, true, realSel); got != "" {
		t.Fatalf("bypass mode returned %q", got)
	}
	// Core dead -> empty
	if got := localProxyURLFrom(t.Context(), cfg, false, realSel); got != "" {
		t.Fatalf("dead core returned %q", got)
	}
	// Empty / DIRECT / REJECT / error selector -> empty
	for _, now := range []string{"", "DIRECT", "REJECT"} {
		sel := func(context.Context) (core.Selector, error) { return core.Selector{Now: now}, nil }
		if got := localProxyURLFrom(t.Context(), cfg, true, sel); got != "" {
			t.Fatalf("selector %q returned %q", now, got)
		}
	}
	errSel := func(context.Context) (core.Selector, error) { return core.Selector{}, errors.New("offline") }
	if got := localProxyURLFrom(t.Context(), cfg, true, errSel); got != "" {
		t.Fatalf("error selector returned %q", got)
	}
}

func TestAdPresetsAndOneClickInstall(t *testing.T) {
	for _, id := range []string{"adblockdnslite", "awavenue", "easylistchina", "easyprivacy", "peterlowe", "hagezi_xiaomi", "hagezi_winoffice", "hagezi_apple"} {
		req, ok := server.AdPresetRequest(id)
		if !ok || !strings.HasPrefix(req.URL, "https://") || req.Hours < 1 {
			t.Fatalf("AdPresetRequest(%q) = %+v, %v", id, req, ok)
		}
		if got := server.AdPresetID(req.URL); got != id {
			t.Fatalf("AdPresetID(%q) = %q, want %q", req.URL, got, id)
		}
	}

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/list1.txt":
			_, _ = w.Write([]byte("||ad1.example.cn^\n||ad2.example.cn^\n@@||safe.ad1.example.cn^\n"))
		case "/list2.txt":
			_, _ = w.Write([]byte("||ad3.example.cn^\n"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	free := &atomic.Int64{}
	free.Store(1 << 30)
	a := newFeatureApp(t, free, func(o *Options) {
		o.UpdateHTTPClient = srv.Client()
		o.UpdateURLValidator = func(raw string) error {
			if strings.HasPrefix(raw, srv.URL) {
				return nil
			}
			return errors.New("test url rejected")
		}
	})

	// Reject proxy slot and unknown preset.
	if _, err := a.Feed(t.Context(), "proxy", server.FeedRequest{Action: "install", URL: srv.URL + "/list1.txt", Hours: 24}); err == nil {
		t.Fatal("proxy install should be rejected")
	}
	if _, err := a.Feed(t.Context(), "adblock", server.FeedRequest{Action: "install", Preset: "nonexistent"}); err == nil {
		t.Fatal("unknown preset should be rejected")
	}
	if _, err := a.Feed(t.Context(), "adblock", server.FeedRequest{Action: "install", Text: "||ads.example^"}); err == nil {
		t.Fatal("text install should be rejected")
	}

	// 1-click install via URL+hours downloads, parses, merges, persists and activates.
	// First add into an empty slot must NOT produce a stale Undo snapshot.
	st, err := a.Feed(t.Context(), "adblock", server.FeedRequest{Action: "install", URL: srv.URL + "/list1.txt", Hours: 24})
	if err != nil || st.Count != 2 || st.Exceptions != 1 || st.Merged != 2 || st.Updated == "" || st.Undo {
		t.Fatalf("1-click install failed: st=%+v err=%v", st, err)
	}
	if lookup, err := a.Feed(t.Context(), "adblock", server.FeedRequest{Action: "lookup", Domain: "sub.ad1.example.cn"}); err != nil || lookup.Decision != "blocked" {
		t.Fatalf("installed domain not active in DNS: lookup=%+v err=%v", lookup, err)
	}
	if lookup, err := a.Feed(t.Context(), "adblock", server.FeedRequest{Action: "lookup", Domain: "safe.ad1.example.cn"}); err != nil || lookup.Decision != "whitelisted" || lookup.Reason != "list exception" {
		t.Fatalf("installed exception not active in DNS: lookup=%+v err=%v", lookup, err)
	}

	// Flash floor check is enforced on 1-click install.
	free.Store(config.DefaultFlashFloorBytes - 1)
	if _, err := a.Feed(t.Context(), "adblock2", server.FeedRequest{Action: "install", URL: srv.URL + "/list2.txt", Hours: 24}); err == nil {
		t.Fatal("install accepted below flash floor")
	}
	free.Store(1 << 30)

	// Install second slot merges both lists cleanly.
	st2, err := a.Feed(t.Context(), "adblock2", server.FeedRequest{Action: "install", URL: srv.URL + "/list2.txt", Hours: 24})
	if err != nil || st2.Count != 1 || st2.Merged != 3 {
		t.Fatalf("second slot install failed: st=%+v err=%v", st2, err)
	}

	// 1-click install via {preset: "adblockdnslite"} resolves preset URL & hours server-side.
	presetReq, _ := server.AdPresetRequest("adblockdnslite")
	var seenPresetURL string
	b := newFeatureApp(t, free, func(o *Options) {
		o.UpdateHTTPClient = &http.Client{
			Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				seenPresetURL = r.URL.String()
				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     make(http.Header),
					Body:       io.NopCloser(strings.NewReader("||cn-ad.example.cn^\n")),
				}, nil
			}),
		}
	})
	st3, err := b.Feed(t.Context(), "adblock", server.FeedRequest{Action: "install", Preset: "adblockdnslite"})
	if err != nil || seenPresetURL != presetReq.URL || st3.Preset != "adblockdnslite" || st3.Hours != 24 || st3.Count != 1 || st3.Merged != 1 {
		t.Fatalf("preset install failed: url=%q st=%+v err=%v", seenPresetURL, st3, err)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestSpeedDualSourceFallbackAnd206Validation(t *testing.T) {
	const testSize = 64 << 10
	payload := bytes.Repeat([]byte("Z"), testSize)

	var primaryCode atomic.Int32
	var secondaryMode atomic.Value
	var primaryHits, secondaryHits atomic.Int32
	var gotRange atomic.Value
	gotRange.Store("")

	primarySrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		primaryHits.Add(1)
		code := int(primaryCode.Load())
		if code == 200 {
			w.Header().Set("Content-Length", fmt.Sprintf("%d", testSize))
			_, _ = w.Write(payload)
			return
		}
		if code == -1 {
			// Mid-stream abrupt truncation after partial write.
			hj, ok := w.(http.Hijacker)
			if !ok {
				http.Error(w, "err", 500)
				return
			}
			conn, buf, err := hj.Hijack()
			if err != nil {
				return
			}
			_, _ = buf.WriteString(fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n", testSize))
			_, _ = buf.Write(payload[:1024])
			_ = buf.Flush()
			_ = conn.Close()
			return
		}
		http.Error(w, "blocked", code)
	}))
	defer primarySrv.Close()

	secondarySrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		secondaryHits.Add(1)
		gotRange.Store(r.Header.Get("Range"))
		mode := secondaryMode.Load().(string)
		switch mode {
		case "ok-206":
			w.Header().Set("Content-Range", fmt.Sprintf("bytes 0-%d/%d", testSize-1, testSize*4))
			w.Header().Set("Content-Length", fmt.Sprintf("%d", testSize))
			w.WriteHeader(http.StatusPartialContent)
			_, _ = w.Write(payload)
		case "bad-200":
			w.Header().Set("Content-Length", fmt.Sprintf("%d", testSize))
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(payload)
		case "bad-range":
			w.Header().Set("Content-Range", fmt.Sprintf("bytes 10-%d/%d", testSize+9, testSize*4))
			w.Header().Set("Content-Length", fmt.Sprintf("%d", testSize))
			w.WriteHeader(http.StatusPartialContent)
			_, _ = w.Write(payload)
		}
	}))
	defer secondarySrv.Close()

	pool := primarySrv.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs.Clone()
	pool.AddCert(secondarySrv.Certificate())
	client := &http.Client{
		Transport:     &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}, DisableKeepAlives: true, DisableCompression: true},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	endpoints := []speedEndpoint{
		{name: "primary", url: func(int64) string { return primarySrv.URL + "/__down" }, useRange: false},
		{name: "secondary", url: func(int64) string { return secondarySrv.URL + "/file.gz" }, useRange: true},
	}

	// 1. Primary 200 succeeds without calling secondary.
	primaryCode.Store(200)
	secondaryMode.Store("ok-206")
	var res server.SpeedResult
	if err := measureSpeedWithEndpoints(t.Context(), client, endpoints, &res, testSize, nil); err != nil {
		t.Fatalf("primary 200 failed: %v", err)
	}
	if res.Bytes != testSize || res.BPS <= 0 || secondaryHits.Load() != 0 {
		t.Fatalf("unexpected primary result: res=%+v secHits=%d", res, secondaryHits.Load())
	}

	// 2. Primary 403 and 429 cleanly fall back to secondary Range 206.
	for _, code := range []int32{http.StatusForbidden, http.StatusTooManyRequests} {
		primaryCode.Store(code)
		secondaryHits.Store(0)
		res = server.SpeedResult{}
		if err := measureSpeedWithEndpoints(t.Context(), client, endpoints, &res, testSize, nil); err != nil {
			t.Fatalf("fallback on primary %d failed: %v", code, err)
		}
		if res.Bytes != testSize || res.BPS <= 0 || secondaryHits.Load() != 1 {
			t.Fatalf("fallback on %d mismatch: res=%+v secHits=%d", code, res, secondaryHits.Load())
		}
		wantRange := fmt.Sprintf("bytes=0-%d", testSize-1)
		if gotRange.Load().(string) != wantRange {
			t.Fatalf("Range header = %q, want %q", gotRange.Load(), wantRange)
		}
	}

	// 3. Primary mid-stream truncation resets Bytes and succeeds cleanly on secondary.
	primaryCode.Store(-1)
	secondaryHits.Store(0)
	res = server.SpeedResult{}
	if err := measureSpeedWithEndpoints(t.Context(), client, endpoints, &res, testSize, nil); err != nil {
		t.Fatalf("mid-stream fallback failed: %v", err)
	}
	if res.Bytes != testSize || secondaryHits.Load() != 1 {
		t.Fatalf("mid-stream fallback leaked partial bytes: res=%+v", res)
	}

	// 4. Secondary ignoring Range (200) or returning mismatched Content-Range is rejected.
	primaryCode.Store(http.StatusForbidden)
	for _, mode := range []string{"bad-200", "bad-range"} {
		secondaryMode.Store(mode)
		res = server.SpeedResult{}
		if err := measureSpeedWithEndpoints(t.Context(), client, endpoints, &res, testSize, nil); err == nil {
			t.Fatalf("secondary mode %s should be rejected", mode)
		}
	}
}

func TestFeedSettingsUpdatesHoursInPlace(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("||ad-interval.example.cn^\n"))
	}))
	defer srv.Close()

	free := &atomic.Int64{}
	free.Store(1 << 30)
	a := newFeatureApp(t, free, func(o *Options) {
		o.UpdateHTTPClient = srv.Client()
		o.UpdateURLValidator = func(raw string) error {
			if strings.HasPrefix(raw, srv.URL) {
				return nil
			}
			return errors.New("rejected")
		}
	})

	// 1. Online adblock feed: update hours in-place without re-pasting URL.
	if _, err := a.Feed(t.Context(), "adblock", server.FeedRequest{Action: "install", URL: srv.URL + "/ads.txt", Hours: 24}); err != nil {
		t.Fatalf("install adblock: %v", err)
	}
	st, err := a.Feed(t.Context(), "adblock", server.FeedRequest{Action: "settings", Hours: 6})
	if err != nil || st.Hours != 6 || st.Count != 1 || st.NextRefresh == "" {
		t.Fatalf("adblock settings update failed: st=%+v err=%v", st, err)
	}
	// No-op update skips flash write (mtime preserved).
	adPath := a.feedPath("adblock")
	past := time.Now().Add(-2 * time.Hour).Truncate(time.Second)
	if err := os.Chtimes(adPath, past, past); err != nil {
		t.Fatal(err)
	}
	if st2, err := a.Feed(t.Context(), "adblock", server.FeedRequest{Action: "interval", Hours: 6}); err != nil || st2.Hours != 6 {
		t.Fatalf("adblock no-op failed: st=%+v err=%v", st2, err)
	}
	if fi, err := os.Stat(adPath); err != nil || !fi.ModTime().Equal(past) {
		t.Fatalf("no-op rewrote adblock flash: err=%v mtime=%v want=%v", err, fi.ModTime(), past)
	}

	// Out-of-range hours rejected.
	for _, bad := range []int{0, -1, 169} {
		if _, err := a.Feed(t.Context(), "adblock", server.FeedRequest{Action: "settings", Hours: bad}); err == nil {
			t.Fatalf("accepted invalid hours %d", bad)
		}
	}

	// Local text import (no URL) cannot change refresh interval.
	p, err := a.Feed(t.Context(), "adblock2", server.FeedRequest{Action: "preview", Text: "||local.example.cn^\n"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.Feed(t.Context(), "adblock2", server.FeedRequest{Action: "apply", Preview: p.Preview}); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Feed(t.Context(), "adblock2", server.FeedRequest{Action: "settings", Hours: 12}); err == nil {
		t.Fatal("local adblock accepted interval edit")
	}

	// 2. Online proxy feed: update hours in-place, persists across restoreFeeds.
	pf := &a.feeds[0]
	updated := time.Now().UTC().Add(-time.Hour).Truncate(time.Second).Format(time.RFC3339)
	pf.statusMu.Lock()
	pf.url = "https://sub.example.com/clash.yaml"
	pf.status = server.FeedStatus{Count: 5, Hours: 12, Updated: updated}
	pf.next = time.Now().Add(11 * time.Hour)
	pf.statusMu.Unlock()

	pst, err := a.Feed(t.Context(), "proxy", server.FeedRequest{Action: "settings", Hours: 48})
	if err != nil || pst.Hours != 48 || pst.Count != 5 || pst.NextRefresh == "" || pst.Settings == nil {
		t.Fatalf("proxy settings update failed: st=%+v err=%v", pst, err)
	}
	a.restoreFeeds(a.store.Get())
	if got := a.feedStatusView("proxy", &a.feeds[0]); got.Hours != 48 || a.feeds[0].url != "https://sub.example.com/clash.yaml" {
		t.Fatalf("proxy hours did not persist across restoreFeeds: st=%+v url=%q", got, a.feeds[0].url)
	}

	// Flash floor check enforced on interval write.
	free.Store(config.DefaultFlashFloorBytes - 1)
	if _, err := a.Feed(t.Context(), "proxy", server.FeedRequest{Action: "settings", Hours: 24}); err == nil {
		t.Fatal("proxy interval write accepted below flash floor")
	}
}

func TestFeedAdblockUndoAndSequentialInstall(t *testing.T) {
	awReq, ok := server.AdPresetRequest("awavenue")
	if !ok {
		t.Fatal("missing awavenue preset")
	}
	liteReq, ok := server.AdPresetRequest("adblockdnslite")
	if !ok {
		t.Fatal("missing adblockdnslite preset")
	}
	chinaReq, ok := server.AdPresetRequest("easylistchina")
	if !ok {
		t.Fatal("missing easylistchina preset")
	}

	free := &atomic.Int64{}
	free.Store(1 << 30)
	a := newFeatureApp(t, free, func(o *Options) {
		o.UpdateHTTPClient = &http.Client{
			Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				var body string
				switch r.URL.String() {
				case awReq.URL:
					body = "||aw-ad1.example.cn^\n||aw-ad2.example.cn^\n"
				case liteReq.URL:
					body = "||aw-ad2.example.cn^\n||lite-ad1.example.cn^\n"
				case chinaReq.URL:
					body = "||china-ad1.example.cn^\n"
				default:
					return &http.Response{StatusCode: http.StatusNotFound, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(""))}, nil
				}
				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     make(http.Header),
					Body:       io.NopCloser(strings.NewReader(body)),
				}, nil
			}),
		}
	})

	// 1. First install into empty slot adblock -> Undo MUST be false.
	st1, err := a.Feed(t.Context(), "adblock", server.FeedRequest{Action: "install", Preset: "awavenue"})
	if err != nil || st1.Preset != "awavenue" || st1.Count != 2 || st1.Merged != 2 || st1.Undo {
		t.Fatalf("first empty-slot install failed: st=%+v err=%v", st1, err)
	}
	if _, err := a.Feed(t.Context(), "adblock", server.FeedRequest{Action: "undo"}); err == nil {
		t.Fatal("undo should fail when first install was into an empty slot")
	}

	// 2. Sequential install into empty slot adblock2 merges cleanly with concurrent readers, Undo stays false.
	doneRead := make(chan struct{})
	go func() {
		defer close(doneRead)
		for range 20 {
			_, _ = a.Feed(t.Context(), "adblock", server.FeedRequest{Action: "status"})
			_, _ = a.Feed(t.Context(), "adblock2", server.FeedRequest{Action: "status"})
		}
	}()
	st2, err := a.Feed(t.Context(), "adblock2", server.FeedRequest{Action: "install", Preset: "adblockdnslite"})
	<-doneRead
	if err != nil || st2.Preset != "adblockdnslite" || st2.Count != 2 || st2.Merged != 3 || st2.Undo {
		t.Fatalf("sequential second-slot install failed: st=%+v err=%v", st2, err)
	}
	if got, _ := a.Feed(t.Context(), "adblock", server.FeedRequest{Action: "status"}); got.Merged != 3 || got.Undo {
		t.Fatalf("slot 1 status mismatch after slot 2 install: %+v", got)
	}

	// 3. Replacing an existing non-empty slot sets Undo=true, and undo restores the prior snapshot cleanly.
	st3, err := a.Feed(t.Context(), "adblock", server.FeedRequest{Action: "install", Preset: "easylistchina"})
	if err != nil || st3.Preset != "easylistchina" || st3.Count != 1 || st3.Merged != 3 || !st3.Undo {
		t.Fatalf("replace existing slot failed: st=%+v err=%v", st3, err)
	}
	if lookup, _ := a.Feed(t.Context(), "adblock", server.FeedRequest{Action: "lookup", Domain: "aw-ad1.example.cn"}); lookup.Decision == "blocked" {
		t.Fatalf("old awavenue domain should not be blocked after replacement: %+v", lookup)
	}
	if lookup, _ := a.Feed(t.Context(), "adblock", server.FeedRequest{Action: "lookup", Domain: "china-ad1.example.cn"}); lookup.Decision != "blocked" {
		t.Fatalf("new easylistchina domain should be blocked: %+v", lookup)
	}

	stUndo, err := a.Feed(t.Context(), "adblock", server.FeedRequest{Action: "undo"})
	if err != nil || stUndo.Preset != "awavenue" || stUndo.Count != 2 || stUndo.Merged != 3 || stUndo.Undo {
		t.Fatalf("undo restore failed: st=%+v err=%v", stUndo, err)
	}
	if lookup, _ := a.Feed(t.Context(), "adblock", server.FeedRequest{Action: "lookup", Domain: "aw-ad1.example.cn"}); lookup.Decision != "blocked" {
		t.Fatalf("restored awavenue domain not blocked after undo: %+v", lookup)
	}
	if lookup, _ := a.Feed(t.Context(), "adblock", server.FeedRequest{Action: "lookup", Domain: "china-ad1.example.cn"}); lookup.Decision == "blocked" {
		t.Fatalf("replaced easylistchina domain still blocked after undo: %+v", lookup)
	}

	// 4. Persisted adblock-feed.json containing a legacy empty Undo snapshot is sanitized on restoreAds().
	adPath := a.feedPath("adblock")
	raw, err := os.ReadFile(adPath)
	if err != nil {
		t.Fatal(err)
	}
	var legacy adStore
	if err := json.Unmarshal(raw, &legacy); err != nil {
		t.Fatal(err)
	}
	emptyPrev := snapshot{}
	legacy.Slot = 0
	legacy.Undo = &emptyPrev
	corrupted, err := json.Marshal(legacy)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(adPath, corrupted, 0o600); err != nil {
		t.Fatal(err)
	}

	a.restoreAds()
	if a.ads.Undo != nil {
		t.Fatalf("restoreAds did not clear legacy empty Undo: %+v", a.ads.Undo)
	}
	for _, kind := range server.AdKinds {
		if st, err := a.Feed(t.Context(), kind, server.FeedRequest{Action: "status"}); err != nil || st.Undo {
			t.Fatalf("slot %s still reports Undo=true after legacy sanitize: st=%+v err=%v", kind, st, err)
		}
	}
	if _, err := a.Feed(t.Context(), "adblock", server.FeedRequest{Action: "undo"}); err == nil {
		t.Fatal("undo succeeded after legacy empty Undo was sanitized")
	}
}

func TestAdblockUnifiedRefreshBatchSixteenSlotsAndV2Migration(t *testing.T) {
	awReq, _ := server.AdPresetRequest("awavenue")
	antiReq, _ := server.AdPresetRequest("anti_ad")
	agReq, _ := server.AdPresetRequest("adguard_dns")

	var version atomic.Int32
	version.Store(1)
	free := &atomic.Int64{}
	free.Store(1 << 30)
	a := newFeatureApp(t, free, func(o *Options) {
		o.UpdateHTTPClient = &http.Client{
			Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				v := version.Load()
				var body string
				switch r.URL.String() {
				case awReq.URL:
					body = fmt.Sprintf("||aw-v%d.example.cn^\n||shared.example.cn^\n", v)
				case antiReq.URL:
					body = fmt.Sprintf("||anti-v%d.example.cn^\n||shared.example.cn^\n", v)
				case agReq.URL:
					body = fmt.Sprintf("||ag-v%d.example.org^\n", v)
				default:
					return &http.Response{StatusCode: http.StatusNotFound, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(""))}, nil
				}
				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     make(http.Header),
					Body:       io.NopCloser(strings.NewReader(body)),
				}, nil
			}),
		}
	})

	// 1. Batch install 3 presets atomically (single merge, skip duplicates on repeat).
	st, err := a.Feed(t.Context(), "adblock", server.FeedRequest{
		Action:  "install_batch",
		Presets: []string{"awavenue", "anti_ad", "adguard_dns"},
	})
	if err != nil || st.Merged != 4 || !st.Online {
		t.Fatalf("install_batch failed: st=%+v err=%v", st, err)
	}
	// Repeat install_batch skips already-installed presets cleanly.
	if stDup, err := a.Feed(t.Context(), "adblock", server.FeedRequest{
		Action:  "install_batch",
		Presets: []string{"awavenue", "anti_ad"},
	}); err != nil || stDup.Merged != 4 {
		t.Fatalf("repeat install_batch failed: st=%+v err=%v", stDup, err)
	}

	// Verify v2 on-disk layout and zero RAM Packed residency.
	rawIdx, err := os.ReadFile(a.feedPath("adblock"))
	if err != nil {
		t.Fatal(err)
	}
	var idx adStore
	if err := json.Unmarshal(rawIdx, &idx); err != nil || idx.Version != 2 {
		t.Fatalf("expected v2 index, got err=%v v=%d", err, idx.Version)
	}
	for i := 0; i < 3; i++ {
		if a.ads.Lists[i].Packed != nil {
			t.Fatalf("slot %d kept Packed bytes in RAM", i)
		}
		if _, err := os.Stat(filepath.Join(a.adDir(), adSlotFileName(i))); err != nil {
			t.Fatalf("slot-%d.gz missing: %v", i, err)
		}
	}

	// 2. Unified global refresh settings: disable auto-refresh, then re-enable at 12h.
	off := false
	if _, err := a.Feed(t.Context(), "adblock", server.FeedRequest{Action: "settings", AutoRefresh: &off}); err != nil {
		t.Fatalf("disable auto_refresh failed: %v", err)
	}
	meta := a.AdFeedMeta()
	if meta.AutoRefresh || meta.NextRefresh != "" || meta.MaxLists != 16 || meta.MaxRules != dnsguard.MaxImportDomains || len(meta.Bundles) != 3 {
		t.Fatalf("unexpected AdFeedMeta when off: %+v", meta)
	}
	if s1, _ := a.Feed(t.Context(), "adblock", server.FeedRequest{Action: "status"}); !s1.Online || s1.NextRefresh != "" {
		t.Fatalf("online slot lost Online flag or kept NextRefresh when off: %+v", s1)
	}

	on := true
	if _, err := a.Feed(t.Context(), "adblock", server.FeedRequest{Action: "settings", AutoRefresh: &on, Hours: 12}); err != nil {
		t.Fatalf("enable auto_refresh failed: %v", err)
	}
	meta = a.AdFeedMeta()
	if !meta.AutoRefresh || meta.RefreshHours != 12 || meta.NextRefresh == "" || meta.MergedRules != 4 || meta.FlashUsedBytes <= 0 {
		t.Fatalf("unexpected AdFeedMeta when on: %+v", meta)
	}

	// 3. refresh_all updates all enabled online lists in one merge.
	version.Store(2)
	if _, err := a.Feed(t.Context(), "adblock", server.FeedRequest{Action: "refresh_all"}); err != nil {
		t.Fatalf("refresh_all failed: %v", err)
	}
	if got, err := a.Feed(t.Context(), "adblock", server.FeedRequest{Action: "lookup", Domain: "anti-v2.example.cn"}); err != nil || got.Decision != "blocked" {
		t.Fatalf("refresh_all did not activate v2 rules: %+v err=%v", got, err)
	}

	// 4. Populate slots up to slot 12 (>8 bitmask limit) and verify zero-RAM lookup attribution.
	for slot := 3; slot < 12; slot++ {
		kind := server.AdKinds[slot]
		text := fmt.Sprintf("||slot%d.example.net^\n", slot+1)
		if slot == 11 {
			text += "||shared.example.cn^\n"
		}
		p, err := a.Feed(t.Context(), kind, server.FeedRequest{Action: "preview", Text: text})
		if err != nil {
			t.Fatalf("preview %s: %v", kind, err)
		}
		if _, err := a.Feed(t.Context(), kind, server.FeedRequest{Action: "apply", Preview: p.Preview}); err != nil {
			t.Fatalf("apply %s: %v", kind, err)
		}
	}
	lu, err := a.Feed(t.Context(), "adblock", server.FeedRequest{Action: "lookup", Domain: "shared.example.cn"})
	if err != nil || lu.Decision != "blocked" || len(lu.Matches) != 3 || lu.Matches[0] != 1 || lu.Matches[1] != 2 || lu.Matches[2] != 12 {
		t.Fatalf("zero-RAM 16-slot attribution wrong: %+v err=%v", lu, err)
	}

	// 5. Legacy Version 1 inline Packed store migrates transparently to Version 2 on restoreAds().
	b := newFeatureApp(t, free, nil)
	legacySlot := snapshot{Text: "||legacy-v1.example.com^\n", Status: server.FeedStatus{Count: 1}}
	if err := packAd(&legacySlot); err != nil {
		t.Fatal(err)
	}
	legacyStore := adStore{Version: 1, Lists: []snapshot{legacySlot}}
	legacyRaw, _ := json.Marshal(legacyStore)
	if err := os.WriteFile(b.feedPath("adblock"), legacyRaw, 0o600); err != nil {
		t.Fatal(err)
	}
	b.restoreAds()
	if b.ads.Version != 2 || b.ads.Lists[0].Packed != nil || b.ads.Lists[0].File != "slot-0.gz" {
		t.Fatalf("v1->v2 migration failed: v=%d slot0=%+v", b.ads.Version, b.ads.Lists[0])
	}
	if lu2, err := b.lookupAd("legacy-v1.example.com"); err != nil || lu2.Decision != "blocked" || len(lu2.Matches) != 1 || lu2.Matches[0] != 1 {
		t.Fatalf("migrated v1 domain lookup failed: %+v err=%v", lu2, err)
	}
}

func TestAdblockRefreshAllPartialFailurePreservesErrorAndBackoff(t *testing.T) {
	awReq, _ := server.AdPresetRequest("awavenue")
	antiReq, _ := server.AdPresetRequest("anti_ad")

	var failAnti atomic.Bool
	var awVersion atomic.Int32
	awVersion.Store(1)

	free := &atomic.Int64{}
	free.Store(1 << 30)
	a := newFeatureApp(t, free, func(o *Options) {
		o.UpdateHTTPClient = &http.Client{
			Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				switch r.URL.String() {
				case awReq.URL:
					body := fmt.Sprintf("||aw-partial-v%d.example.cn^\n", awVersion.Load())
					return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body))}, nil
				case antiReq.URL:
					if failAnti.Load() {
						return &http.Response{StatusCode: http.StatusInternalServerError, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(""))}, nil
					}
					return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(strings.NewReader("||anti-orig.example.cn^\n"))}, nil
				default:
					return &http.Response{StatusCode: http.StatusNotFound, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(""))}, nil
				}
			}),
		}
	})

	if _, err := a.Feed(t.Context(), "adblock", server.FeedRequest{
		Action:  "install_batch",
		Presets: []string{"awavenue", "anti_ad"},
	}); err != nil {
		t.Fatalf("initial install_batch failed: %v", err)
	}

	// Slot 0 succeeds with v2 rules, Slot 1 returns HTTP 500 during refresh_all.
	awVersion.Store(2)
	failAnti.Store(true)
	before := time.Now()
	_, err := a.Feed(t.Context(), "adblock", server.FeedRequest{Action: "refresh_all"})
	if err == nil {
		t.Fatal("expected partial error from refresh_all when slot 1 fails")
	}

	// Slot 0 updated rules must be live and error-free.
	if lu, err := a.lookupAd("aw-partial-v2.example.cn"); err != nil || lu.Decision != "blocked" {
		t.Fatalf("slot 0 v2 rules not active after partial refresh_all: %+v err=%v", lu, err)
	}
	if s0, _ := a.Feed(t.Context(), "adblock", server.FeedRequest{Action: "status"}); s0.Error != "" {
		t.Fatalf("slot 0 unexpectedly has error: %+v", s0)
	}

	// Slot 1 old rules must still block, AND its Error/failureStage/15m backoff must be preserved!
	if lu, err := a.lookupAd("anti-orig.example.cn"); err != nil || lu.Decision != "blocked" {
		t.Fatalf("slot 1 previous rules lost on failed refresh: %+v err=%v", lu, err)
	}
	sf1 := a.feedByKind("adblock2")
	sf1.statusMu.RLock()
	errMsg := sf1.status.Error
	stage := sf1.failureStage
	nextAt := sf1.next
	sf1.statusMu.RUnlock()
	if errMsg == "" || stage != "download" {
		t.Fatalf("slot 1 failure state wiped by activateAds: err=%q stage=%q", errMsg, stage)
	}
	if delta := nextAt.Sub(before); delta < 14*time.Minute || delta > 16*time.Minute {
		t.Fatalf("slot 1 15m backoff wiped: next=%v delta=%v", nextAt, delta)
	}
}

func TestAdblockConcurrentBatchProgressAndStreamingGzip(t *testing.T) {
	presets := []string{"awavenue", "anti_ad", "adguard_dns", "hagezi_tif_mini"}
	urls := make(map[string]string, len(presets))
	for _, id := range presets {
		pr, ok := server.AdPresetRequest(id)
		if !ok {
			t.Fatalf("missing preset %s", id)
		}
		urls[pr.URL] = id
	}

	const perListDelay = 120 * time.Millisecond
	var inFlight, maxInFlight atomic.Int32
	var seenAcceptEncoding atomic.Value
	seenAcceptEncoding.Store("")

	free := &atomic.Int64{}
	free.Store(1 << 30)
	a := newFeatureApp(t, free, func(o *Options) {
		o.UpdateHTTPClient = &http.Client{
			Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				if ae := r.Header.Get("Accept-Encoding"); ae != "" {
					seenAcceptEncoding.Store(ae)
				}
				cur := inFlight.Add(1)
				for {
					prev := maxInFlight.Load()
					if cur <= prev || maxInFlight.CompareAndSwap(prev, cur) {
						break
					}
				}
				defer inFlight.Add(-1)

				select {
				case <-time.After(perListDelay):
				case <-r.Context().Done():
					return nil, r.Context().Err()
				}
				id, ok := urls[r.URL.String()]
				if !ok {
					return &http.Response{StatusCode: http.StatusNotFound, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(""))}, nil
				}
				slug := strings.ReplaceAll(id, "_", "-")
				body := fmt.Sprintf("||%s-ad1.example.cn^\n||%s-ad2.example.cn^\n||common-batch.example.cn^\n", slug, slug)
				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     make(http.Header),
					Body:       io.NopCloser(strings.NewReader(body)),
				}, nil
			}),
		}
	})

	// Poll AdFeedMeta concurrently during install_batch to prove it never blocks
	// on feedMu and exposes live Busy/Progress transitions.
	var metaMu sync.Mutex
	var sawBusy bool
	var progressSeen []string
	stopPoll := make(chan struct{})
	pollDone := make(chan struct{})
	go func() {
		defer close(pollDone)
		for {
			meta := a.AdFeedMeta()
			if meta.Busy && meta.Progress != "" {
				metaMu.Lock()
				sawBusy = true
				if len(progressSeen) == 0 || progressSeen[len(progressSeen)-1] != meta.Progress {
					progressSeen = append(progressSeen, meta.Progress)
				}
				metaMu.Unlock()
			}
			select {
			case <-stopPoll:
				return
			case <-time.After(10 * time.Millisecond):
			}
		}
	}()

	start := time.Now()
	st, err := a.Feed(t.Context(), "adblock", server.FeedRequest{
		Action:  "install_batch",
		Presets: presets,
	})
	elapsed := time.Since(start)
	close(stopPoll)
	<-pollDone

	if err != nil {
		t.Fatalf("concurrent install_batch failed: %v", err)
	}
	// 4 presets * 2 unique + 1 shared = 9 deduplicated block domains.
	if st.Merged != 9 || !st.Online || st.URL == "" {
		t.Fatalf("unexpected batch status: %+v", st)
	}
	// Parallel semaphore(3) should reach >=2 concurrent fetches (capped at 3) and
	// beat serial 4*120ms=480ms cleanly.
	if got := maxInFlight.Load(); got < 2 || got > maxConcurrentAdDownloads {
		t.Fatalf("maxInFlight=%d, want in [2, %d]", got, maxConcurrentAdDownloads)
	}
	if elapsed >= 4*perListDelay {
		t.Fatalf("concurrent install_batch took %v, expected faster than serial %v", elapsed, 4*perListDelay)
	}
	if ae := seenAcceptEncoding.Load().(string); ae != "" {
		t.Fatalf("request manually set Accept-Encoding=%q (would disable Go auto-gzip)", ae)
	}
	metaMu.Lock()
	gotBusy := sawBusy
	gotProg := append([]string(nil), progressSeen...)
	metaMu.Unlock()
	if !gotBusy || len(gotProg) == 0 {
		t.Fatalf("expected live Busy/Progress during install_batch, sawBusy=%v progress=%v", gotBusy, gotProg)
	}
	// After completion, Busy/Progress MUST be cleared.
	if after := a.AdFeedMeta(); after.Busy || after.Progress != "" {
		t.Fatalf("AdFeedMeta stayed busy after completion: %+v", after)
	}

	// Verify gzip.BestSpeed on-disk format & roundtrip via restoreAds(), and no leftover temp files.
	for i, id := range presets {
		slotPath := filepath.Join(a.adDir(), adSlotFileName(i))
		raw, err := os.ReadFile(slotPath)
		if err != nil {
			t.Fatalf("read %s: %v", slotPath, err)
		}
		if len(raw) < 2 || raw[0] != 0x1f || raw[1] != 0x8b {
			t.Fatalf("slot %d is not valid gzip", i)
		}
		gr, err := gzip.NewReader(bytes.NewReader(raw))
		if err != nil {
			t.Fatalf("gzip reader slot %d: %v", i, err)
		}
		plain, err := io.ReadAll(gr)
		_ = gr.Close()
		if err != nil || !strings.HasPrefix(string(plain), "# zteplus-rev-v1\n") {
			t.Fatalf("slot %d decoded content unexpected: err=%v head=%q", i, err, string(plain[:min(len(plain), 32)]))
		}
		if lu, err := a.lookupAd(strings.ReplaceAll(id, "_", "-") + "-ad1.example.cn"); err != nil || lu.Decision != "blocked" {
			t.Fatalf("domain for %s not blocked: %+v err=%v", id, lu, err)
		}
	}
	for _, dir := range []string{a.adDir(), a.adRuntimeDir()} {
		entries, _ := os.ReadDir(dir)
		for _, e := range entries {
			if strings.HasPrefix(e.Name(), ".dl-batch-") || strings.HasPrefix(e.Name(), ".batch-slot-") {
				t.Fatalf("leaked temp staging file %s in %s", e.Name(), dir)
			}
		}
	}

	// Reload cleanly from flash after clearing active DNS import.
	a.dns.SetImport(nil)
	a.restoreAds()
	for _, id := range presets {
		if lu, err := a.lookupAd(strings.ReplaceAll(id, "_", "-") + "-ad2.example.cn"); err != nil || lu.Decision != "blocked" {
			t.Fatalf("restored domain for %s not blocked: %+v err=%v", id, lu, err)
		}
	}

	// Verify concurrent refresh_all is also faster than serial and clears Busy/Progress.
	maxInFlight.Store(0)
	refStart := time.Now()
	if _, err := a.Feed(t.Context(), "adblock", server.FeedRequest{Action: "refresh_all"}); err != nil {
		t.Fatalf("concurrent refresh_all failed: %v", err)
	}
	refElapsed := time.Since(refStart)
	if got := maxInFlight.Load(); got < 2 || got > maxConcurrentAdDownloads {
		t.Fatalf("refresh_all maxInFlight=%d, want in [2, %d]", got, maxConcurrentAdDownloads)
	}
	if refElapsed >= 4*perListDelay {
		t.Fatalf("concurrent refresh_all took %v, expected faster than serial %v", refElapsed, 4*perListDelay)
	}
	if after := a.AdFeedMeta(); after.Busy || after.Progress != "" {
		t.Fatalf("AdFeedMeta stayed busy after refresh_all: %+v", after)
	}

	// Verify single-pass staging in commitAdBatch: a pre-staged sorted-rev .gz file
	// is reused directly without creating a second .batch-slot-* copy.
	preImp, err := dnsguard.ParseImport("||singlepass.example.cn^\n")
	if err != nil {
		t.Fatal(err)
	}
	prePath := filepath.Join(a.adStageDir(), ".dl-batch-singlepass.gz")
	preSize, err := writeImportGzip(prePath, preImp)
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(prePath)
	preCand := &snapshot{
		Normalized:  true,
		SortedRev:   true,
		runtimeFile: prePath,
		Bytes:       preSize,
		Status:      server.FeedStatus{Count: 1},
	}
	if err := a.commitAdBatch(map[int]*snapshot{4: preCand}); err != nil {
		t.Fatalf("commitAdBatch single-pass failed: %v", err)
	}
	if _, err := os.Stat(prePath); err != nil {
		t.Fatalf("commitAdBatch deleted caller-owned pre-staged file: %v", err)
	}
	if lu, err := a.lookupAd("singlepass.example.cn"); err != nil || lu.Decision != "blocked" {
		t.Fatalf("single-pass committed rule not active: %+v err=%v", lu, err)
	}

	// Verify real HTTP gzip Content-Encoding streaming + size limit + NUL validation via TLS server.
	gzSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/gzip.txt":
			if !strings.Contains(r.Header.Get("Accept-Encoding"), "gzip") {
				http.Error(w, "missing gzip", http.StatusBadRequest)
				return
			}
			w.Header().Set("Content-Encoding", "gzip")
			gw := gzip.NewWriter(w)
			_, _ = gw.Write([]byte("||gz-stream.example.cn^\n@@||safe.gz-stream.example.cn^\n"))
			_ = gw.Close()
		case "/oversize.txt":
			chunk := bytes.Repeat([]byte("! padding comment line for size limit\n"), 256)
			for written := int64(0); written <= adFeedLimit+1024; written += int64(len(chunk)) {
				if _, err := w.Write(chunk); err != nil {
					return
				}
			}
		case "/binary.txt":
			_, _ = w.Write([]byte("||bad.example.cn^\x00binary"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer gzSrv.Close()

	b := newFeatureApp(t, free, func(o *Options) {
		o.UpdateHTTPClient = gzSrv.Client()
		o.UpdateURLValidator = func(raw string) error {
			if strings.HasPrefix(raw, gzSrv.URL) {
				return nil
			}
			return errors.New("rejected")
		}
	})
	gzSt, err := b.Feed(t.Context(), "adblock", server.FeedRequest{Action: "install", URL: gzSrv.URL + "/gzip.txt", Hours: 24})
	if err != nil || gzSt.Count != 1 || gzSt.Exceptions != 1 || gzSt.URL != gzSrv.URL+"/gzip.txt" {
		t.Fatalf("streaming gzip install failed: st=%+v err=%v", gzSt, err)
	}
	if lu, err := b.lookupAd("gz-stream.example.cn"); err != nil || lu.Decision != "blocked" {
		t.Fatalf("streamed gzip rule not active: %+v err=%v", lu, err)
	}
	// Oversize must fail as downloadError.
	if _, err := b.prepareFeed(t.Context(), "adblock2", server.FeedRequest{URL: gzSrv.URL + "/oversize.txt", Hours: 24}); err == nil {
		t.Fatal("oversize streaming adblock accepted")
	} else if _, ok := err.(downloadError); !ok {
		t.Fatalf("oversize should classify as downloadError, got %T: %v", err, err)
	}
	// Binary NUL must fail as non-download validate error.
	if _, err := b.prepareFeed(t.Context(), "adblock2", server.FeedRequest{URL: gzSrv.URL + "/binary.txt", Hours: 24}); err == nil {
		t.Fatal("binary NUL streaming adblock accepted")
	} else if _, ok := err.(downloadError); ok {
		t.Fatalf("binary NUL should classify as validate error, not downloadError: %v", err)
	}

	// Verify install_batch cancels sibling in-flight downloads on first error.
	// Synchronize via siblingInFlight so the failing request only returns 500
	// once the sibling request is actively blocked in RoundTrip; otherwise fast
	// cancellation can short-circuit the sibling before RoundTrip is ever entered.
	var siblingCanceled atomic.Bool
	siblingInFlight := make(chan struct{})
	var markInFlight sync.Once
	c := newFeatureApp(t, free, func(o *Options) {
		o.UpdateHTTPClient = &http.Client{
			Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				if urls[r.URL.String()] == "awavenue" {
					select {
					case <-siblingInFlight:
					case <-r.Context().Done():
						return nil, r.Context().Err()
					case <-time.After(2 * time.Second):
					}
					return &http.Response{StatusCode: http.StatusInternalServerError, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(""))}, nil
				}
				markInFlight.Do(func() { close(siblingInFlight) })
				select {
				case <-r.Context().Done():
					siblingCanceled.Store(true)
					return nil, r.Context().Err()
				case <-time.After(2 * time.Second):
					return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(strings.NewReader("||late.example.cn^\n"))}, nil
				}
			}),
		}
	})
	if _, err := c.Feed(t.Context(), "adblock", server.FeedRequest{Action: "install_batch", Presets: []string{"awavenue", "anti_ad"}}); err == nil {
		t.Fatal("expected install_batch failure when one preset returns 500")
	}
	if !siblingCanceled.Load() {
		t.Fatal("sibling download was not canceled on first install_batch error")
	}
}

type fakeProviderRunner struct {
	runs atomic.Int32
}

func (r *fakeProviderRunner) Run(_ context.Context, _ string, args ...string) ([]byte, []byte, error) {
	r.runs.Add(1)
	var dir string
	for i := 0; i+1 < len(args); i++ {
		if args[i] == "-d" {
			dir = args[i+1]
			break
		}
	}
	raw, err := os.ReadFile(filepath.Join(dir, "feed.yaml"))
	if err != nil {
		return nil, nil, err
	}
	n := strings.Count(string(raw), "name:")
	if n == 0 {
		return nil, []byte("invalid yaml"), errors.New("exit status 1")
	}
	return []byte(fmt.Sprintf("level=info msg=\"provider refreshed count=%d\"\n", n)), nil, nil
}

type fakeCoreDecompressor struct {
	calls atomic.Int32
}

func (d *fakeCoreDecompressor) Decompress(_ context.Context, _, dst string) error {
	d.calls.Add(1)
	return os.WriteFile(dst, []byte("#!/bin/sh\n"), 0o755)
}

func TestProxyOfflineFeedLifecycleAndSettingsURL(t *testing.T) {
	var subHits atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		subHits.Add(1)
		switch r.URL.Path {
		case "/sub1.yaml":
			w.Header().Set("Subscription-Userinfo", "upload=100; download=200; total=1000; expire=1900000000")
			_, _ = w.Write([]byte("proxies:\n  - {name: HK-01, type: ss}\n  - {name: JP-01, type: ss}\n"))
		case "/sub2.yaml":
			w.Header().Set("Subscription-Userinfo", "upload=300; download=400; total=2000")
			_, _ = w.Write([]byte("proxies:\n  - {name: SG-01, type: ss}\n  - {name: US-01, type: ss}\n  - {name: TW-01, type: ss}\n"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	free := &atomic.Int64{}
	free.Store(1 << 30)
	xzPath := filepath.Join(t.TempDir(), "meow-rs.xz")
	if err := os.WriteFile(xzPath, []byte("fake-xz-payload"), 0o600); err != nil {
		t.Fatal(err)
	}
	a := newFeatureApp(t, free, func(o *Options) {
		o.CoreXZ = xzPath
		o.UpdateHTTPClient = srv.Client()
		o.UpdateURLValidator = func(raw string) error {
			if strings.HasPrefix(raw, srv.URL) {
				return nil
			}
			return errors.New("rejected")
		}
	})

	runner := &fakeProviderRunner{}
	decomp := &fakeCoreDecompressor{}
	cfg := a.Store().Get()
	a.drv = core.New(core.DriverConfig{
		Name:         "meow-rs",
		XZPath:       xzPath,
		BinDir:       filepath.Join(cfg.RuntimeDir, "bin"),
		ConfigDir:    filepath.Join(cfg.RuntimeDir, "core"),
		LogDir:       filepath.Join(cfg.RuntimeDir, "logs"),
		RuntimeDir:   cfg.RuntimeDir,
		APIPort:      cfg.Proxy.APIPort,
		APISecret:    cfg.Core.APISecret,
		PinCPU:       -1,
		Runner:       runner,
		Decompressor: decomp,
	})
	if a.drv.Alive() {
		t.Fatal("expected core to be stopped")
	}

	// Switch config to ModeBypass (Proxy OFF).
	if err := a.Store().Update(func(c *config.Config) error {
		c.Proxy.Mode = model.ModeBypass
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	// 1. feedLoop / feedTick MUST skip proxy auto-refresh when ModeBypass (zero HTTP hits, zero error, zero alerts).
	pf := a.sourceFeed(0)
	pf.statusMu.Lock()
	pf.url = srv.URL + "/sub1.yaml"
	pf.status = server.FeedStatus{Hours: 12}
	pf.next = time.Time{} // due immediately
	pf.statusMu.Unlock()

	a.feedTick(t.Context())
	if subHits.Load() != 0 || pf.status.Error != "" || len(a.alerts.Snapshot()) != 0 {
		t.Fatalf("feedTick ran proxy refresh in ModeBypass: hits=%d err=%q alerts=%d", subHits.Load(), pf.status.Error, len(a.alerts.Snapshot()))
	}

	// Even in ModeHybrid, if core is stopped (!drv.Alive()), feedTick MUST skip proxy refresh cleanly.
	if err := a.Store().Update(func(c *config.Config) error {
		c.Proxy.Mode = model.ModeHybrid
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	a.feedTick(t.Context())
	if subHits.Load() != 0 || pf.status.Error != "" {
		t.Fatalf("feedTick ran proxy refresh while core stopped: hits=%d err=%q", subHits.Load(), pf.status.Error)
	}
	if err := a.Store().Update(func(c *config.Config) error {
		c.Proxy.Mode = model.ModeBypass
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	// 2. restoreFeeds in ModeBypass preserves saved metadata (Quota/Updated/Count), clears stale core error, and leaves NextRefresh empty.
	savedUpdated := time.Now().UTC().Add(-2 * time.Hour).Truncate(time.Second).Format(time.RFC3339)
	savedSnap := snapshot{
		URL: srv.URL + "/sub1.yaml",
		Status: server.FeedStatus{
			Count:   7,
			Hours:   12,
			Updated: savedUpdated,
			Quota:   &server.FeedQuota{Used: 300, Total: 1000},
			Error:   "请先启动核心，再验证节点",
		},
	}
	rawSaved, _ := json.Marshal(savedSnap)
	if err := os.WriteFile(a.feedPath("proxy"), rawSaved, 0o600); err != nil {
		t.Fatal(err)
	}
	a.restoreFeeds(a.Store().Get())
	stRestored, err := a.Feed(t.Context(), "proxy", server.FeedRequest{Action: "status"})
	if err != nil || stRestored.Count != 7 || stRestored.Updated != savedUpdated || stRestored.Quota == nil || stRestored.Quota.Used != 300 ||
		stRestored.Error != "" || stRestored.NextRefresh != "" || stRestored.URL != srv.URL+"/sub1.yaml" {
		t.Fatalf("restoreFeeds in ModeBypass mismatch: st=%+v err=%v", stRestored, err)
	}

	// 3. Adding (preview+apply), refreshing, and editing URL via settings work cleanly while Proxy is OFF (!drv.Alive()).
	// Remove rules dir first to verify publishFeed creates it cleanly when core is stopped.
	_ = os.RemoveAll(filepath.Join(cfg.RuntimeDir, "rules"))
	prev, err := a.Feed(t.Context(), "proxy", server.FeedRequest{Action: "preview", URL: srv.URL + "/sub1.yaml", Hours: 12})
	if err != nil || prev.Count != 2 || prev.Quota == nil || prev.Quota.Used != 300 || prev.Preview == "" {
		t.Fatalf("offline proxy preview failed: st=%+v err=%v", prev, err)
	}
	if decomp.calls.Load() != 1 || runner.runs.Load() != 1 {
		t.Fatalf("expected standalone Prepare+CheckProvider while core stopped: decomp=%d runs=%d", decomp.calls.Load(), runner.runs.Load())
	}
	applied, err := a.Feed(t.Context(), "proxy", server.FeedRequest{Action: "apply", Preview: prev.Preview})
	if err != nil || applied.Count != 2 || applied.Error != "" || applied.NextRefresh != "" || applied.URL != srv.URL+"/sub1.yaml" {
		t.Fatalf("offline proxy apply failed: st=%+v err=%v", applied, err)
	}
	subPath := filepath.Join(cfg.RuntimeDir, "rules", "sub.yaml")
	subRaw, err := os.ReadFile(subPath)
	if err != nil || !strings.Contains(string(subRaw), "HK-01") {
		t.Fatalf("offline proxy apply did not write sub.yaml: err=%v body=%q", err, string(subRaw))
	}

	// Manual refresh while Proxy is OFF also succeeds cleanly with real node validation.
	refSt, err := a.Feed(t.Context(), "proxy", server.FeedRequest{Action: "refresh"})
	if err != nil || refSt.Count != 2 || refSt.Error != "" || refSt.NextRefresh != "" || refSt.URL != srv.URL+"/sub1.yaml" {
		t.Fatalf("offline proxy refresh failed: st=%+v err=%v", refSt, err)
	}

	// settings with unchanged URL updates hours in-place with ZERO HTTP re-download.
	hitsBefore := subHits.Load()
	sameSt, err := a.Feed(t.Context(), "proxy", server.FeedRequest{Action: "settings", URL: srv.URL + "/sub1.yaml", Hours: 24})
	if err != nil || sameSt.Hours != 24 || sameSt.URL != srv.URL+"/sub1.yaml" || sameSt.NextRefresh != "" || subHits.Load() != hitsBefore {
		t.Fatalf("settings same-URL should update in-place without download: st=%+v err=%v hits=%d->%d", sameSt, err, hitsBefore, subHits.Load())
	}

	// settings with NEW URL downloads, validates, and publishes atomically while Proxy is OFF!
	editedSt, err := a.Feed(t.Context(), "proxy", server.FeedRequest{Action: "settings", URL: srv.URL + "/sub2.yaml", Hours: 6})
	if err != nil || editedSt.URL != srv.URL+"/sub2.yaml" || editedSt.Count != 3 || editedSt.Hours != 6 || editedSt.Error != "" || editedSt.NextRefresh != "" {
		t.Fatalf("settings new-URL failed: st=%+v err=%v", editedSt, err)
	}
	if editedSt.Quota == nil || editedSt.Quota.Used != 700 {
		t.Fatalf("settings new-URL did not update quota: %+v", editedSt.Quota)
	}
	subRaw2, err := os.ReadFile(subPath)
	if err != nil || !strings.Contains(string(subRaw2), "SG-01") {
		t.Fatalf("settings new-URL did not update sub.yaml: err=%v body=%q", err, string(subRaw2))
	}

	// Control socket endpoints (/doctor, /adblock) must NEVER leak FeedStatus.URL.
	a.feeds[1].statusMu.Lock()
	a.feeds[1].url = "https://secret-adblock.example.org/private.txt"
	a.feeds[1].statusMu.Unlock()
	for _, path := range []string{"/doctor", "/adblock"} {
		w := httptest.NewRecorder()
		a.control(w, httptest.NewRequest("GET", path, nil))
		if w.Code != http.StatusOK {
			t.Fatalf("control %s status=%d", path, w.Code)
		}
		if strings.Contains(w.Body.String(), "https://") || strings.Contains(w.Body.String(), "sub2.yaml") || strings.Contains(w.Body.String(), "secret-adblock") {
			t.Fatalf("control %s leaked feed URL: %s", path, w.Body.String())
		}
	}

	// 4. onProxyModeChanged entering ModeBypass clears stale core error and countdown.
	pf.statusMu.Lock()
	pf.status.Error = "请先启动核心，再验证节点"
	pf.failureStage = "validate"
	pf.next = time.Now().Add(15 * time.Minute)
	pf.statusMu.Unlock()

	a.onProxyModeChanged(t.Context(), model.ModeHybrid, model.ModeBypass)
	pf.statusMu.RLock()
	if pf.status.Error != "" || pf.failureStage != "" || !pf.next.IsZero() {
		t.Fatalf("onProxyModeChanged(->bypass) did not clear state: err=%q stage=%q next=%v", pf.status.Error, pf.failureStage, pf.next)
	}
	pf.statusMu.RUnlock()

	// 5. onProxyModeChanged leaving ModeBypass:
	// Case A: hydrated sub.yaml restores updated+hours schedule cleanly.
	if err := a.Store().Update(func(c *config.Config) error {
		c.Proxy.Mode = model.ModeHybrid
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	hydratedUpdated := time.Now().UTC().Add(-time.Hour).Truncate(time.Second)
	pf.statusMu.Lock()
	pf.status.Count = 3
	pf.status.Hours = 6
	pf.status.Updated = hydratedUpdated.Format(time.RFC3339)
	pf.status.Error = "请先启动核心，再验证节点"
	pf.statusMu.Unlock()

	a.onProxyModeChanged(t.Context(), model.ModeBypass, model.ModeHybrid)
	pf.statusMu.RLock()
	if pf.status.Error != "" || pf.status.Count != 3 || !pf.next.Equal(hydratedUpdated.Add(6*time.Hour)) {
		t.Fatalf("onProxyModeChanged(bypass->hybrid hydrated) mismatch: err=%q count=%d next=%v want=%v",
			pf.status.Error, pf.status.Count, pf.next, hydratedUpdated.Add(6*time.Hour))
	}
	pf.statusMu.RUnlock()

	// Case B: unhydrated (emptyProvider or count==0) clears stale error & schedules immediate catch-up (next <= now).
	if err := os.WriteFile(subPath, []byte(emptyProvider), 0o600); err != nil {
		t.Fatal(err)
	}
	pf.statusMu.Lock()
	pf.status.Count = 3
	pf.status.Error = "请先启动核心，再验证节点"
	pf.next = time.Time{}
	pf.statusMu.Unlock()

	beforeCatchup := time.Now()
	a.onProxyModeChanged(t.Context(), model.ModeBypass, model.ModeHybrid)
	afterCatchup := time.Now()
	pf.statusMu.RLock()
	if pf.status.Error != "" || pf.status.Count != 0 || pf.next.IsZero() || pf.next.Before(beforeCatchup) || pf.next.After(afterCatchup) {
		t.Fatalf("onProxyModeChanged(bypass->hybrid catch-up) mismatch: err=%q count=%d next=%v window=[%v,%v]",
			pf.status.Error, pf.status.Count, pf.next, beforeCatchup, afterCatchup)
	}
	pf.statusMu.RUnlock()
}
