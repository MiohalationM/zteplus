package dnsguard

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// ProbeTarget is one candidate to measure.
type ProbeTarget struct {
	ID       string
	Name     string
	Address  string
	Role     string
	Protocol string
	Group    string
	Stock    bool
}

// ProbeResult is the on-demand speed-test view for one candidate.
type ProbeResult struct {
	ID       string   `json:"id,omitempty"`
	Name     string   `json:"name,omitempty"`
	Address  string   `json:"address"`
	Role     string   `json:"role,omitempty"`
	Protocol string   `json:"protocol,omitempty"`
	Group    string   `json:"group,omitempty"`
	OK       bool     `json:"ok"`
	RTTMS    int64    `json:"rtt_ms"`
	ColdMS   int64    `json:"cold_ms,omitempty"`
	RCode    int      `json:"rcode"`
	Answers  []string `json:"answers,omitempty"`
	Error    string   `json:"error,omitempty"`
	ViaProxy bool     `json:"via_proxy,omitempty"`
	Skipped  bool     `json:"skipped,omitempty"`
	Stock    bool     `json:"stock,omitempty"`
}

// ProbeOptions injects the test seams shared with the resolver.
type ProbeOptions struct {
	ProbeDomain              string
	Timeout                  time.Duration
	HTTPClient               *http.Client
	ProxyHTTPClient          *http.Client
	ProxyURL                 string
	SkipOverseasWithoutProxy bool
	Dialer                   *net.Dialer
	RootCAs                  *x509.CertPool
	CAFile                   string
	Bootstrap                func(context.Context, string) ([]string, error)
	Stock                    string
	Now                      func() time.Time
}

const (
	// probeConcurrency bounds simultaneous on-demand probes.
	probeConcurrency = 10
	// probeTimeout is the per-candidate budget covering warmup and warm measurement.
	probeTimeout = 3500 * time.Millisecond
	// skippedOverseasError explains why overseas targets are skipped without an active proxy node.
	skippedOverseasError = "未配置代理节点，已跳过直连测速"
)

// DefaultProbeDomain picks a well-known name per role.  A domestic upstream is
// probed against a mainland host so a blocked overseas name does not make a
// healthy resolver look broken.
func DefaultProbeDomain(role string) string {
	if role == "overseas" {
		return "www.cloudflare.com"
	}
	return "www.baidu.com"
}

// ConfirmProbeDomain picks a distinct secondary name per role for multi-query
// auto-apply confirmation so a single cached or transient result never triggers
// an upstream switch.
func ConfirmProbeDomain(role string) string {
	if role == "overseas" {
		return "one.one.one.one"
	}
	return "www.qq.com"
}

// ProbeUpstreams measures every target concurrently (at most probeConcurrency
// in flight) and returns the results in the same order as the input.
func ProbeUpstreams(ctx context.Context, targets []ProbeTarget, opts ProbeOptions) []ProbeResult {
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if opts.Timeout <= 0 {
		opts.Timeout = probeTimeout
	}
	results := make([]ProbeResult, len(targets))
	sem := make(chan struct{}, probeConcurrency)
	var wg sync.WaitGroup
	for i, t := range targets {
		wg.Add(1)
		go func(i int, t ProbeTarget) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			results[i] = probeOne(ctx, t, opts)
		}(i, t)
	}
	wg.Wait()
	return results
}

func probeOne(ctx context.Context, t ProbeTarget, opts ProbeOptions) ProbeResult {
	proto := t.Protocol
	if proto == "" {
		proto = probeProtocol(t.Address)
	}
	group := t.Group
	if group == "" {
		group = probeGroup(t.Role, proto)
	}
	res := ProbeResult{
		ID:       t.ID,
		Name:     t.Name,
		Address:  t.Address,
		Role:     t.Role,
		Protocol: proto,
		Group:    group,
		Stock:    t.Stock,
		RCode:    -1,
	}

	proxyRaw := strings.TrimSpace(opts.ProxyURL)
	var parsedProxy *url.URL
	viaProxy := false
	if t.Role == "overseas" {
		hasProxy := proxyRaw != "" || opts.ProxyHTTPClient != nil
		if !hasProxy && opts.SkipOverseasWithoutProxy {
			res.ViaProxy = true
			res.Skipped = true
			res.Error = skippedOverseasError
			return res
		}
		if hasProxy {
			viaProxy = true
			res.ViaProxy = true
			if proxyRaw != "" {
				pu, err := url.Parse(proxyRaw)
				if err != nil || pu.Host == "" || (pu.Scheme != "http" && pu.Scheme != "https") {
					res.Error = "代理地址无效"
					return res
				}
				parsedProxy = pu
			}
		}
	}

	domain := opts.ProbeDomain
	if domain == "" {
		domain = DefaultProbeDomain(t.Role)
	}
	qid := probeQueryID(domain)
	query1, err := bootstrapQuery(domain, qid)
	if err != nil {
		res.Error = err.Error()
		return res
	}
	query2, err := bootstrapQuery(domain, qid^1)
	if err != nil {
		res.Error = err.Error()
		return res
	}
	u, err := parseUpstream(ResolverUpstream{ID: t.ID, Name: t.Name, Address: t.Address, Role: t.Role})
	if err != nil {
		res.Error = err.Error()
		return res
	}

	dial := opts.Dialer
	if dial == nil {
		dial = &net.Dialer{Timeout: opts.Timeout, KeepAlive: 15 * time.Second}
	}
	r := &resolver{
		now:         opts.Now,
		dialer:      dial,
		roots:       opts.RootCAs,
		caFile:      opts.CAFile,
		tlsSessions: tls.NewLRUClientSessionCache(4),
	}
	if r.roots == nil {
		r.loadRoots()
	}
	if !viaProxy {
		if opts.Bootstrap != nil {
			r.bootstrap = opts.Bootstrap
		} else if opts.Stock != "" {
			r.bootstrap = BootstrapA(opts.Stock, r.dialer)
		}
	}

	// Build a dedicated per-target HTTP transport when no client was injected so
	// warm connection reuse stays isolated and all idle sockets close on return.
	var ownTransport *http.Transport
	if u.kind == kindDoH {
		if viaProxy {
			if opts.ProxyHTTPClient != nil {
				r.http = opts.ProxyHTTPClient
			} else {
				ownTransport = &http.Transport{
					Proxy:                 http.ProxyURL(parsedProxy),
					DialContext:           dial.DialContext,
					ForceAttemptHTTP2:     true,
					MaxIdleConns:          2,
					MaxIdleConnsPerHost:   2,
					IdleConnTimeout:       15 * time.Second,
					TLSHandshakeTimeout:   opts.Timeout,
					ResponseHeaderTimeout: opts.Timeout,
					TLSClientConfig: &tls.Config{
						MinVersion:         tls.VersionTLS12,
						RootCAs:            r.roots,
						ClientSessionCache: r.tlsSessions,
					},
				}
				r.http = &http.Client{
					Transport: ownTransport,
					Timeout:   opts.Timeout,
					CheckRedirect: func(*http.Request, []*http.Request) error {
						return http.ErrUseLastResponse
					},
				}
			}
		} else {
			if opts.HTTPClient != nil {
				r.http = opts.HTTPClient
			} else {
				ownTransport = &http.Transport{
					Proxy:                 nil,
					DialContext:           r.dialContext(dial),
					ForceAttemptHTTP2:     true,
					MaxIdleConns:          2,
					MaxIdleConnsPerHost:   2,
					IdleConnTimeout:       15 * time.Second,
					TLSHandshakeTimeout:   opts.Timeout,
					ResponseHeaderTimeout: opts.Timeout,
					TLSClientConfig: &tls.Config{
						MinVersion:         tls.VersionTLS12,
						RootCAs:            r.roots,
						ClientSessionCache: r.tlsSessions,
					},
				}
				r.http = &http.Client{
					Transport: ownTransport,
					Timeout:   opts.Timeout,
					CheckRedirect: func(*http.Request, []*http.Request) error {
						return http.ErrUseLastResponse
					},
				}
			}
		}
	}
	if ownTransport != nil {
		defer ownTransport.CloseIdleConnections()
	}

	attemptCtx, cancel := context.WithTimeout(ctx, opts.Timeout)
	defer cancel()

	var (
		resp   []byte
		rttMS  int64
		coldMS int64
		rcode  int
	)
	switch u.kind {
	case kindDoH:
		resp, rttMS, coldMS, rcode, err = probeDoH(attemptCtx, r, u, query1, query2, opts.Now)
	case kindDoT:
		if viaProxy && parsedProxy == nil {
			res.Skipped = true
			res.Error = "暂不支持经当前代理测速 DoT"
			return res
		}
		resp, rttMS, coldMS, rcode, err = probeDoT(attemptCtx, r, u, dial, parsedProxy, query1, query2, opts.Now)
	default:
		if viaProxy {
			res.Skipped = true
			res.Error = "暂不支持经代理测速明文 DNS"
			return res
		}
		start := opts.Now()
		resp, err = r.exchangePlain(attemptCtx, u, query1, "udp")
		rttMS = max(0, opts.Now().Sub(start).Milliseconds())
		if err == nil {
			rcode = ResponseRCode(resp)
		} else {
			rcode = -1
		}
	}

	res.RTTMS = rttMS
	res.ColdMS = coldMS
	if err != nil {
		res.Error = probeError(err)
		return res
	}
	res.RCode = rcode
	if res.RCode != rcodeNoError && res.RCode != rcodeNXDomain {
		res.Error = fmt.Sprintf("上游返回错误码 %d", res.RCode)
		return res
	}
	res.OK = true
	res.Answers = AnswerIPs(resp)
	if len(res.Answers) > 4 {
		res.Answers = res.Answers[:4]
	}
	return res
}

// probeDoH runs one warmup query to establish TCP+TLS/H2 and times a second
// query on the reused connection so cold handshake cost does not skew RTT.
func probeDoH(ctx context.Context, r *resolver, u *upstream, q1, q2 []byte, now func() time.Time) ([]byte, int64, int64, int, error) {
	coldStart := now()
	resp1, err := r.exchangeDoH(ctx, u, q1)
	coldMS := max(0, now().Sub(coldStart).Milliseconds())
	if err != nil {
		return nil, coldMS, coldMS, -1, err
	}
	rcode1 := ResponseRCode(resp1)
	if rcode1 != rcodeNoError && rcode1 != rcodeNXDomain {
		return resp1, coldMS, coldMS, rcode1, nil
	}
	if ctx.Err() != nil {
		return resp1, coldMS, coldMS, rcode1, nil
	}
	warmStart := now()
	resp2, err2 := r.exchangeDoH(ctx, u, q2)
	warmMS := max(0, now().Sub(warmStart).Milliseconds())
	if err2 != nil {
		return resp1, coldMS, coldMS, rcode1, nil
	}
	rcode2 := ResponseRCode(resp2)
	if rcode2 != rcodeNoError && rcode2 != rcodeNXDomain {
		return resp1, coldMS, coldMS, rcode1, nil
	}
	return resp2, warmMS, coldMS, rcode2, nil
}

// probeDoT opens one TLS connection (directly or through HTTP CONNECT), sends
// a warmup query, then times a second framed query on the same TLS stream.
func probeDoT(ctx context.Context, r *resolver, u *upstream, dial *net.Dialer, proxyURL *url.URL, q1, q2 []byte, now func() time.Time) ([]byte, int64, int64, int, error) {
	coldStart := now()
	targetAddr := net.JoinHostPort(u.host, u.port)
	var (
		raw net.Conn
		err error
	)
	if proxyURL != nil {
		raw, err = dialHTTPConnect(ctx, dial, proxyURL, targetAddr)
	} else {
		raw, err = r.dialContext(dial)(ctx, "tcp", targetAddr)
	}
	if err != nil {
		coldMS := max(0, now().Sub(coldStart).Milliseconds())
		return nil, coldMS, coldMS, -1, ctxErr(ctx, err)
	}
	tlsCfg := &tls.Config{}
	r.applyTLS(tlsCfg, u.host)
	conn := tls.Client(raw, tlsCfg)
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Now()) })
	defer stop()
	if err := conn.HandshakeContext(ctx); err != nil {
		_ = raw.Close()
		coldMS := max(0, now().Sub(coldStart).Milliseconds())
		return nil, coldMS, coldMS, -1, ctxErr(ctx, err)
	}
	defer conn.Close()

	resp1, err := writeFramed(conn, q1)
	coldMS := max(0, now().Sub(coldStart).Milliseconds())
	if err != nil {
		return nil, coldMS, coldMS, -1, ctxErr(ctx, err)
	}
	rcode1 := ResponseRCode(resp1)
	if rcode1 != rcodeNoError && rcode1 != rcodeNXDomain {
		return resp1, coldMS, coldMS, rcode1, nil
	}
	if ctx.Err() != nil {
		return resp1, coldMS, coldMS, rcode1, nil
	}
	warmStart := now()
	resp2, err2 := writeFramed(conn, q2)
	warmMS := max(0, now().Sub(warmStart).Milliseconds())
	if err2 != nil {
		return resp1, coldMS, coldMS, rcode1, nil
	}
	rcode2 := ResponseRCode(resp2)
	if rcode2 != rcodeNoError && rcode2 != rcodeNXDomain {
		return resp1, coldMS, coldMS, rcode1, nil
	}
	return resp2, warmMS, coldMS, rcode2, nil
}

func dialHTTPConnect(ctx context.Context, dial *net.Dialer, proxyURL *url.URL, targetAddr string) (net.Conn, error) {
	if proxyURL.Scheme != "http" {
		return nil, fmt.Errorf("proxy CONNECT requires http proxy, got %q", proxyURL.Scheme)
	}
	proxyAddr := proxyURL.Host
	if _, _, err := net.SplitHostPort(proxyAddr); err != nil {
		proxyAddr = net.JoinHostPort(proxyURL.Hostname(), "80")
	}
	raw, err := dial.DialContext(ctx, "tcp", proxyAddr)
	if err != nil {
		return nil, err
	}
	if deadline, ok := ctx.Deadline(); ok {
		_ = raw.SetDeadline(deadline)
	}
	stop := context.AfterFunc(ctx, func() { _ = raw.SetDeadline(time.Now()) })
	defer stop()

	var req strings.Builder
	req.WriteString("CONNECT ")
	req.WriteString(targetAddr)
	req.WriteString(" HTTP/1.1\r\nHost: ")
	req.WriteString(targetAddr)
	req.WriteString("\r\n")
	if proxyURL.User != nil {
		cred := base64.StdEncoding.EncodeToString([]byte(proxyURL.User.String()))
		req.WriteString("Proxy-Authorization: Basic ")
		req.WriteString(cred)
		req.WriteString("\r\n")
	}
	req.WriteString("\r\n")
	if _, err := io.WriteString(raw, req.String()); err != nil {
		_ = raw.Close()
		return nil, ctxErr(ctx, err)
	}
	br := bufio.NewReader(raw)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		_ = raw.Close()
		return nil, ctxErr(ctx, err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_ = raw.Close()
		return nil, fmt.Errorf("proxy CONNECT rejected with HTTP %d", resp.StatusCode)
	}
	if br.Buffered() > 0 {
		return &bufferedConn{Conn: raw, r: br}, nil
	}
	return raw, nil
}

type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *bufferedConn) Read(p []byte) (int, error) { return c.r.Read(p) }

// probeError keeps the UI message short and free of internal addresses.
func probeError(err error) string {
	var netErr net.Error
	switch {
	case err == nil:
		return ""
	case errors.Is(err, context.DeadlineExceeded),
		strings.Contains(err.Error(), "timeout"),
		asNetError(err, &netErr) && netErr.Timeout():
		return "连接超时"
	case errors.Is(err, context.Canceled):
		return "测速已取消"
	case strings.Contains(err.Error(), "proxy CONNECT"):
		return "代理连接失败"
	case strings.Contains(err.Error(), "no such host"):
		return "无法解析上游域名"
	case strings.Contains(err.Error(), "certificate"):
		return "证书校验失败"
	case strings.Contains(err.Error(), "connection refused"):
		return "连接被拒绝"
	}
	return err.Error()
}

func asNetError(err error, target *net.Error) bool {
	for err != nil {
		if ne, ok := err.(net.Error); ok {
			*target = ne
			return true
		}
		u, ok := err.(interface{ Unwrap() error })
		if !ok {
			return false
		}
		err = u.Unwrap()
	}
	return false
}

// SortByLatency returns results with successful probes first, ordered by RTT.
func SortByLatency(results []ProbeResult) []ProbeResult {
	out := make([]ProbeResult, len(results))
	copy(out, results)
	for i := 1; i < len(out); i++ {
		for j := i; j > 0; j-- {
			a, b := out[j-1], out[j]
			if betterProbe(a, b) {
				break
			}
			out[j-1], out[j] = b, a
		}
	}
	return out
}

func betterProbe(a, b ProbeResult) bool {
	if a.OK != b.OK {
		return a.OK
	}
	if !a.OK && a.Skipped != b.Skipped {
		return a.Skipped
	}
	if a.RTTMS != b.RTTMS {
		return a.RTTMS < b.RTTMS
	}
	return a.Address < b.Address
}

// probeIDFor derives a stable id for an ad-hoc probe address.
func probeIDFor(address string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(address) {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			b.WriteRune(r)
		case r == '.' || r == ':' || r == '/' || r == '-':
			b.WriteByte('-')
		}
	}
	id := strings.Trim(b.String(), "-")
	if len(id) > 32 {
		id = id[:32]
	}
	return id
}

func probeProtocol(addr string) string {
	switch {
	case strings.HasPrefix(addr, "https://"):
		return "doh"
	case strings.HasPrefix(addr, "tls://"):
		return "dot"
	default:
		return "udp"
	}
}

func probeGroup(role, proto string) string {
	if role == "overseas" {
		return "overseas"
	}
	if proto == "doh" || proto == "dot" {
		return "domestic_encrypted"
	}
	return "domestic_udp"
}

// probeQueryID keeps the probe transaction id deterministic for tests.
func probeQueryID(domain string) uint16 {
	var sum uint16 = 0x2a2a
	for _, r := range domain {
		sum = sum*31 + uint16(r)
	}
	return sum
}
