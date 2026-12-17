package netcap

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"zteplus/internal/util"
)

// Probe runs an active DNS + Direct vs Proxy TCP/TLS/HTTP reachability probe
// against opts.Target and synthesizes a structured verdict and diagnostic hints.
func Probe(ctx context.Context, opts ProbeOpts) (ProbeReport, error) {
	host, port, httpPath, schemeTLS, err := parseProbeTarget(opts)
	if err != nil {
		return ProbeReport{}, err
	}

	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = DefaultProbeTimeout
	}
	if timeout < 500*time.Millisecond {
		timeout = 500 * time.Millisecond
	}
	if timeout > MaxProbeTimeout {
		timeout = MaxProbeTimeout
	}

	qtypeCode := parseProbeQType(opts.QType)
	checkDirect := opts.CheckDirect == nil || *opts.CheckDirect
	checkProxy := (opts.CheckProxy == nil && strings.TrimSpace(opts.ProxyURL) != "") ||
		(opts.CheckProxy != nil && *opts.CheckProxy && strings.TrimSpace(opts.ProxyURL) != "")
	checkTLS := schemeTLS
	if opts.CheckTLS != nil {
		checkTLS = *opts.CheckTLS
	}

	var roots *x509.CertPool
	if opts.CAFile != "" {
		if pool, err := util.LoadCertPool(opts.CAFile); err == nil {
			roots = pool
		}
	}

	rep := ProbeReport{
		Target: strings.TrimSpace(opts.Target),
		Host:   host,
		Port:   port,
	}

	// 1. Compare requested DNS resolvers in parallel (preserving input order).
	if len(opts.DNSTargets) > 0 && net.ParseIP(host) == nil {
		rep.DNS = make([]DNSProbeOutcome, len(opts.DNSTargets))
		var wg sync.WaitGroup
		for i, t := range opts.DNSTargets {
			wg.Add(1)
			go func(idx int, target DNSProbeTarget) {
				defer wg.Done()
				pctx, cancel := context.WithTimeout(ctx, timeout)
				defer cancel()
				rep.DNS[idx] = probeDNS(pctx, host, qtypeCode, target, opts.ProxyURL, roots)
			}(i, t)
		}
		wg.Wait()
	}

	// 2. Run Direct and Proxy connectivity checks in parallel when both enabled.
	var directRes, proxyRes *ConnProbeOutcome
	var connWG sync.WaitGroup
	if checkDirect {
		connWG.Add(1)
		go func() {
			defer connWG.Done()
			pctx, cancel := context.WithTimeout(ctx, timeout)
			defer cancel()
			o := probeDirect(pctx, host, port, opts.DirectDNS, rep.DNS, checkTLS, opts.CheckHTTP, httpPath, roots)
			directRes = &o
		}()
	}
	if checkProxy {
		connWG.Add(1)
		go func() {
			defer connWG.Done()
			pctx, cancel := context.WithTimeout(ctx, timeout)
			defer cancel()
			o := probeViaProxy(pctx, host, port, opts.ProxyURL, checkTLS, opts.CheckHTTP, httpPath, roots)
			proxyRes = &o
		}()
	}
	connWG.Wait()

	rep.Direct = directRes
	rep.Proxy = proxyRes
	rep.Verdict, rep.Hints = buildProbeVerdictAndHints(rep)
	return rep, nil
}

func parseProbeTarget(opts ProbeOpts) (host string, port int, httpPath string, defaultTLS bool, err error) {
	raw := strings.TrimSpace(opts.Target)
	if raw == "" {
		return "", 0, "", false, errors.New("netcap: probe target is required")
	}
	httpPath = strings.TrimSpace(opts.HTTPPath)
	if strings.Contains(raw, "://") {
		u, uerr := url.Parse(raw)
		if uerr != nil || u.Hostname() == "" {
			return "", 0, "", false, fmt.Errorf("netcap: invalid probe URL %q", raw)
		}
		scheme := strings.ToLower(u.Scheme)
		if scheme != "http" && scheme != "https" {
			return "", 0, "", false, fmt.Errorf("netcap: unsupported probe scheme %q", u.Scheme)
		}
		host = u.Hostname()
		if p := u.Port(); p != "" {
			n, perr := strconv.Atoi(p)
			if perr != nil || n < 1 || n > 65535 {
				return "", 0, "", false, fmt.Errorf("netcap: invalid port %q", p)
			}
			port = n
		} else if opts.Port > 0 {
			port = opts.Port
		} else if scheme == "http" {
			port = 80
		} else {
			port = 443
		}
		defaultTLS = scheme == "https"
		if httpPath == "" {
			httpPath = u.RequestURI()
		}
	} else {
		// Strip accidental path component from bare target like "example.com/test".
		if slash := strings.IndexByte(raw, '/'); slash >= 0 {
			if httpPath == "" {
				httpPath = raw[slash:]
			}
			raw = raw[:slash]
		}
		if h, p, serr := net.SplitHostPort(raw); serr == nil {
			host = strings.Trim(h, "[]")
			n, perr := strconv.Atoi(p)
			if perr != nil || n < 1 || n > 65535 {
				return "", 0, "", false, fmt.Errorf("netcap: invalid port %q", p)
			}
			port = n
		} else {
			host = strings.Trim(raw, "[]")
			port = opts.Port
			if port <= 0 {
				port = 443
			}
		}
		defaultTLS = port == 443
	}
	if opts.Port > 0 && port == 0 {
		port = opts.Port
	}
	host = strings.TrimSuffix(strings.TrimSpace(host), ".")
	if host == "" {
		return "", 0, "", false, errors.New("netcap: empty probe host")
	}
	if port < 1 || port > 65535 {
		return "", 0, "", false, fmt.Errorf("netcap: invalid probe port %d", port)
	}
	if httpPath == "" {
		httpPath = "/"
	}
	return host, port, httpPath, defaultTLS, nil
}

func parseProbeQType(q string) uint16 {
	switch strings.ToUpper(strings.TrimSpace(q)) {
	case "", "A":
		return 1
	case "AAAA":
		return 28
	case "HTTPS":
		return 65
	case "CNAME":
		return 5
	case "TXT":
		return 16
	default:
		return 1
	}
}

func buildDNSQueryPacket(host string, qtype uint16) ([]byte, uint16, error) {
	host = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if host == "" || len(host) > 253 {
		return nil, 0, fmt.Errorf("netcap: invalid DNS host %q", host)
	}
	var idb [2]byte
	if _, err := rand.Read(idb[:]); err != nil {
		return nil, 0, err
	}
	id := binary.BigEndian.Uint16(idb[:])
	b := make([]byte, 12, 12+len(host)+6)
	binary.BigEndian.PutUint16(b[0:2], id)
	b[2] = 0x01 // RD
	binary.BigEndian.PutUint16(b[4:6], 1)
	for _, label := range strings.Split(host, ".") {
		if label == "" || len(label) > 63 {
			return nil, 0, fmt.Errorf("netcap: invalid DNS label in %q", host)
		}
		b = append(b, byte(len(label)))
		b = append(b, label...)
	}
	b = append(b, 0)
	var tail [4]byte
	binary.BigEndian.PutUint16(tail[0:2], qtype)
	binary.BigEndian.PutUint16(tail[2:4], 1) // IN
	b = append(b, tail[:]...)
	return b, id, nil
}

func probeDNS(ctx context.Context, host string, qtype uint16, target DNSProbeTarget, proxyURL string, roots *x509.CertPool) DNSProbeOutcome {
	addr := strings.TrimSpace(target.Address)
	out := DNSProbeOutcome{
		Label:    target.Label,
		Address:  addr,
		ViaProxy: target.ViaProxy,
	}
	query, qid, err := buildDNSQueryPacket(host, qtype)
	if err != nil {
		out.Error = err.Error()
		return out
	}

	start := time.Now()
	var resp []byte
	switch {
	case strings.HasPrefix(addr, "https://"):
		out.Protocol = "doh"
		resp, err = exchangeProbeDoH(ctx, addr, query, target.ViaProxy, proxyURL, roots)
	case strings.HasPrefix(addr, "tls://"):
		out.Protocol = "dot"
		resp, err = exchangeProbeDoT(ctx, addr, query, target.ViaProxy, proxyURL, roots)
	default:
		out.Protocol = "udp"
		resp, err = exchangeProbeUDP(ctx, addr, query)
	}
	out.RTTMS = time.Since(start).Milliseconds()
	if err != nil {
		out.Error = err.Error()
		return out
	}
	if len(resp) < 12 || binary.BigEndian.Uint16(resp[0:2]) != qid || resp[2]&0x80 == 0 {
		out.Error = "invalid DNS response"
		return out
	}
	info := parseDNS(resp)
	if info == nil {
		out.Error = "malformed DNS response"
		return out
	}
	out.RCode = info.RCode
	out.RCodeName = info.RCodeName
	out.Answers = info.Answers
	out.OK = info.RCode == 0
	for _, a := range info.Answers {
		if isFakeIPString(a) {
			out.IsFakeIP = true
			break
		}
	}
	return out
}

func exchangeProbeUDP(ctx context.Context, addr string, query []byte) ([]byte, error) {
	if _, _, err := net.SplitHostPort(addr); err != nil {
		addr = net.JoinHostPort(strings.Trim(addr, "[]"), "53")
	}
	var d net.Dialer
	conn, err := d.DialContext(ctx, "udp", addr)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Now()) })
	defer stop()

	if _, err := conn.Write(query); err != nil {
		return nil, err
	}
	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	if err != nil {
		return nil, err
	}
	resp := buf[:n]
	// Fallback to TCP if truncated.
	if len(resp) >= 4 && resp[2]&0x02 != 0 {
		if tcpResp, tcpErr := exchangeProbeTCP(ctx, addr, query); tcpErr == nil {
			return tcpResp, nil
		}
	}
	return resp, nil
}

func exchangeProbeTCP(ctx context.Context, addr string, query []byte) ([]byte, error) {
	var d net.Dialer
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	return exchangeFramedDNS(ctx, conn, query)
}

func exchangeFramedDNS(ctx context.Context, conn net.Conn, query []byte) ([]byte, error) {
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Now()) })
	defer stop()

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
		return nil, errors.New("netcap: bad DNS TCP frame length")
	}
	resp := make([]byte, n)
	if _, err := io.ReadFull(conn, resp); err != nil {
		return nil, err
	}
	return resp, nil
}

func exchangeProbeDoH(ctx context.Context, rawURL string, query []byte, viaProxy bool, proxyURL string, roots *x509.CertPool) ([]byte, error) {
	tr := &http.Transport{
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
			RootCAs:    roots,
		},
		ForceAttemptHTTP2: true,
	}
	if viaProxy && strings.TrimSpace(proxyURL) != "" {
		pu, err := url.Parse(strings.TrimSpace(proxyURL))
		if err != nil {
			return nil, fmt.Errorf("netcap: invalid proxy URL: %w", err)
		}
		if strings.EqualFold(pu.Scheme, "socks5") || strings.EqualFold(pu.Scheme, "socks5h") {
			tr.DialContext = func(dctx context.Context, _, address string) (net.Conn, error) {
				return dialProxyTunnel(dctx, proxyURL, address)
			}
		} else {
			tr.Proxy = http.ProxyURL(pu)
		}
	}
	defer tr.CloseIdleConnections()

	client := &http.Client{Transport: tr}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, rawURL, bytes.NewReader(query))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("DoH HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return nil, err
	}
	return body, nil
}

func exchangeProbeDoT(ctx context.Context, rawAddr string, query []byte, viaProxy bool, proxyURL string, roots *x509.CertPool) ([]byte, error) {
	rest := strings.TrimPrefix(rawAddr, "tls://")
	host, port, err := net.SplitHostPort(rest)
	if err != nil {
		host, port = strings.Trim(rest, "[]"), "853"
	}
	targetAddr := net.JoinHostPort(host, port)
	var raw net.Conn
	if viaProxy && strings.TrimSpace(proxyURL) != "" {
		raw, err = dialProxyTunnel(ctx, proxyURL, targetAddr)
	} else {
		var d net.Dialer
		raw, err = d.DialContext(ctx, "tcp", targetAddr)
	}
	if err != nil {
		return nil, err
	}
	defer raw.Close()

	tlsConn := tls.Client(raw, &tls.Config{
		ServerName: host,
		MinVersion: tls.VersionTLS12,
		RootCAs:    roots,
	})
	if dl, ok := ctx.Deadline(); ok {
		_ = tlsConn.SetDeadline(dl)
	}
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		return nil, err
	}
	return exchangeFramedDNS(ctx, tlsConn, query)
}

func probeDirect(
	ctx context.Context,
	host string,
	port int,
	directDNS string,
	dnsResults []DNSProbeOutcome,
	checkTLS bool,
	checkHTTP bool,
	httpPath string,
	roots *x509.CertPool,
) ConnProbeOutcome {
	totalStart := time.Now()
	var out ConnProbeOutcome

	resolvedIP, err := resolveDirectIP(ctx, host, directDNS, dnsResults)
	if err != nil {
		out.TotalMS = time.Since(totalStart).Milliseconds()
		out.FailedStage = "dns"
		out.ErrorKind = classifyProbeError(err)
		out.Error = err.Error()
		return out
	}
	out.ResolvedIP = resolvedIP

	tcpStart := time.Now()
	var d net.Dialer
	conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(resolvedIP, strconv.Itoa(port)))
	out.TCPMS = time.Since(tcpStart).Milliseconds()
	if err != nil {
		out.TotalMS = time.Since(totalStart).Milliseconds()
		out.FailedStage = "tcp_connect"
		out.ErrorKind = classifyProbeError(err)
		out.Error = err.Error()
		return out
	}
	defer conn.Close()

	return finishConnProbe(ctx, conn, host, port, checkTLS, checkHTTP, httpPath, roots, totalStart, out)
}

func resolveDirectIP(ctx context.Context, host, directDNS string, dnsResults []DNSProbeOutcome) (string, error) {
	if ip := net.ParseIP(host); ip != nil {
		return ip.String(), nil
	}
	if strings.TrimSpace(directDNS) != "" {
		res := probeDNS(ctx, host, 1, DNSProbeTarget{Address: directDNS}, "", nil)
		if ip := firstNonFakeIP(res.Answers); ip != "" {
			return ip, nil
		}
		res6 := probeDNS(ctx, host, 28, DNSProbeTarget{Address: directDNS}, "", nil)
		if ip := firstNonFakeIP(res6.Answers); ip != "" {
			return ip, nil
		}
		if res.Error != "" {
			return "", errors.New(res.Error)
		}
		return "", fmt.Errorf("DNS %s returned %s with no usable IP", directDNS, res.RCodeName)
	}
	// Reuse any non-Fake-IP answer already obtained from DNSTargets to avoid
	// router /etc/resolv.conf loops on BE5100.
	for _, r := range dnsResults {
		if r.OK && !r.IsFakeIP {
			if ip := firstNonFakeIP(r.Answers); ip != "" {
				return ip, nil
			}
		}
	}
	addrs, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return "", err
	}
	var fallback string
	for _, a := range addrs {
		if a.IP.To4() != nil {
			return a.IP.String(), nil
		}
		if fallback == "" {
			fallback = a.IP.String()
		}
	}
	if fallback != "" {
		return fallback, nil
	}
	return "", fmt.Errorf("no IP addresses found for %s", host)
}

func firstNonFakeIP(answers []string) string {
	var fallback string
	for _, a := range answers {
		addr, err := netip.ParseAddr(a)
		if err != nil {
			continue
		}
		addr = addr.Unmap()
		if fakeIPPrefix.Contains(addr) {
			continue
		}
		if addr.Is4() {
			return addr.String()
		}
		if fallback == "" {
			fallback = addr.String()
		}
	}
	return fallback
}

func probeViaProxy(
	ctx context.Context,
	host string,
	port int,
	proxyURL string,
	checkTLS bool,
	checkHTTP bool,
	httpPath string,
	roots *x509.CertPool,
) ConnProbeOutcome {
	totalStart := time.Now()
	var out ConnProbeOutcome

	tcpStart := time.Now()
	targetAddr := net.JoinHostPort(host, strconv.Itoa(port))
	conn, err := dialProxyTunnel(ctx, proxyURL, targetAddr)
	out.TCPMS = time.Since(tcpStart).Milliseconds()
	if err != nil {
		out.TotalMS = time.Since(totalStart).Milliseconds()
		out.FailedStage = "proxy_connect"
		out.ErrorKind = classifyProbeError(err)
		out.Error = err.Error()
		return out
	}
	defer conn.Close()

	return finishConnProbe(ctx, conn, host, port, checkTLS, checkHTTP, httpPath, roots, totalStart, out)
}

func dialProxyTunnel(ctx context.Context, rawProxyURL, targetAddr string) (net.Conn, error) {
	pu, err := url.Parse(strings.TrimSpace(rawProxyURL))
	if err != nil || pu.Host == "" {
		return nil, fmt.Errorf("invalid proxy URL %q", rawProxyURL)
	}
	scheme := strings.ToLower(pu.Scheme)
	proxyHost := pu.Host
	if _, _, err := net.SplitHostPort(proxyHost); err != nil {
		switch scheme {
		case "socks5", "socks5h":
			proxyHost = net.JoinHostPort(proxyHost, "1080")
		default:
			proxyHost = net.JoinHostPort(proxyHost, "7890")
		}
	}
	var d net.Dialer
	conn, err := d.DialContext(ctx, "tcp", proxyHost)
	if err != nil {
		return nil, err
	}
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Now()) })
	defer stop()

	switch scheme {
	case "http", "https":
		req := fmt.Sprintf("CONNECT %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: zteplus-probe/1.0\r\n\r\n", targetAddr, targetAddr)
		if _, err := io.WriteString(conn, req); err != nil {
			_ = conn.Close()
			return nil, err
		}
		br := bufio.NewReader(conn)
		resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
		if err != nil {
			_ = conn.Close()
			return nil, err
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			_ = conn.Close()
			return nil, fmt.Errorf("proxy CONNECT returned HTTP %d", resp.StatusCode)
		}
		_ = conn.SetDeadline(time.Time{})
		if br.Buffered() > 0 {
			return &bufferedConn{Conn: conn, r: br}, nil
		}
		return conn, nil

	case "socks5", "socks5h":
		if err := socks5Connect(conn, targetAddr); err != nil {
			_ = conn.Close()
			return nil, err
		}
		_ = conn.SetDeadline(time.Time{})
		return conn, nil

	default:
		_ = conn.Close()
		return nil, fmt.Errorf("unsupported proxy scheme %q", pu.Scheme)
	}
}

type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *bufferedConn) Read(p []byte) (int, error) { return c.r.Read(p) }

func socks5Connect(conn net.Conn, targetAddr string) error {
	host, portStr, err := net.SplitHostPort(targetAddr)
	if err != nil {
		return err
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return fmt.Errorf("invalid target port %q", portStr)
	}
	// Greeting: version 5, 1 method: no-auth (0x00).
	if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		return err
	}
	var greet [2]byte
	if _, err := io.ReadFull(conn, greet[:]); err != nil {
		return err
	}
	if greet[0] != 0x05 || greet[1] != 0x00 {
		return fmt.Errorf("socks5 auth rejected: 0x%02x", greet[1])
	}
	req := []byte{0x05, 0x01, 0x00}
	if ip := net.ParseIP(host); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			req = append(req, 0x01)
			req = append(req, v4...)
		} else {
			req = append(req, 0x04)
			req = append(req, ip.To16()...)
		}
	} else {
		if len(host) > 255 {
			return errors.New("socks5 host too long")
		}
		req = append(req, 0x03, byte(len(host)))
		req = append(req, host...)
	}
	req = append(req, byte(port>>8), byte(port))
	if _, err := conn.Write(req); err != nil {
		return err
	}
	var hdr [4]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return err
	}
	if hdr[0] != 0x05 || hdr[1] != 0x00 {
		return fmt.Errorf("socks5 connect failed: rep=0x%02x", hdr[1])
	}
	var skipLen int
	switch hdr[3] {
	case 0x01:
		skipLen = 4 + 2
	case 0x04:
		skipLen = 16 + 2
	case 0x03:
		var lb [1]byte
		if _, err := io.ReadFull(conn, lb[:]); err != nil {
			return err
		}
		skipLen = int(lb[0]) + 2
	default:
		return fmt.Errorf("socks5 unknown atyp 0x%02x", hdr[3])
	}
	if _, err := io.CopyN(io.Discard, conn, int64(skipLen)); err != nil {
		return err
	}
	return nil
}

func finishConnProbe(
	ctx context.Context,
	conn net.Conn,
	host string,
	port int,
	checkTLS bool,
	checkHTTP bool,
	httpPath string,
	roots *x509.CertPool,
	totalStart time.Time,
	out ConnProbeOutcome,
) ConnProbeOutcome {
	activeConn := conn
	if checkTLS {
		tlsStart := time.Now()
		nextProtos := []string{"h2", "http/1.1"}
		if checkHTTP {
			nextProtos = []string{"http/1.1"}
		}
		serverName := host
		if net.ParseIP(host) != nil {
			serverName = ""
		}
		tlsConn := tls.Client(conn, &tls.Config{
			ServerName: serverName,
			MinVersion: tls.VersionTLS12,
			RootCAs:    roots,
			NextProtos: nextProtos,
		})
		if dl, ok := ctx.Deadline(); ok {
			_ = tlsConn.SetDeadline(dl)
		}
		err := tlsConn.HandshakeContext(ctx)
		hsMS := time.Since(tlsStart).Milliseconds()
		info := &TLSProbeInfo{
			ServerName:  serverName,
			HandshakeMS: hsMS,
		}
		if err != nil {
			info.Error = err.Error()
			out.TLS = info
			out.TotalMS = time.Since(totalStart).Milliseconds()
			out.FailedStage = "tls_handshake"
			out.ErrorKind = classifyProbeError(err)
			out.Error = err.Error()
			return out
		}
		state := tlsConn.ConnectionState()
		info.OK = true
		info.Version = tlsVersionName(state.Version)
		info.ALPN = state.NegotiatedProtocol
		if len(state.PeerCertificates) > 0 {
			leaf := state.PeerCertificates[0]
			info.CertSubject = leaf.Subject.String()
			info.CertIssuer = leaf.Issuer.String()
			info.CertNotAfter = leaf.NotAfter.UTC().Format(time.RFC3339)
		}
		out.TLS = info
		activeConn = tlsConn
	}

	if checkHTTP {
		httpStart := time.Now()
		if dl, ok := ctx.Deadline(); ok {
			_ = activeConn.SetDeadline(dl)
		}
		stop := context.AfterFunc(ctx, func() { _ = activeConn.SetDeadline(time.Now()) })
		defer stop()

		hostHdr := host
		if (checkTLS && port != 443) || (!checkTLS && port != 80) {
			hostHdr = net.JoinHostPort(host, strconv.Itoa(port))
		}
		rawReq := fmt.Sprintf("HEAD %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: zteplus-probe/1.0\r\nAccept: */*\r\nConnection: close\r\n\r\n", httpPath, hostHdr)
		hinfo := &HTTPProbeInfo{}
		if _, err := io.WriteString(activeConn, rawReq); err != nil {
			hinfo.TTFBMS = time.Since(httpStart).Milliseconds()
			hinfo.Error = err.Error()
			out.HTTP = hinfo
			out.TotalMS = time.Since(totalStart).Milliseconds()
			out.FailedStage = "http_head"
			out.ErrorKind = classifyProbeError(err)
			out.Error = err.Error()
			return out
		}
		resp, err := http.ReadResponse(bufio.NewReader(activeConn), &http.Request{Method: http.MethodHead})
		hinfo.TTFBMS = time.Since(httpStart).Milliseconds()
		if err != nil {
			hinfo.Error = err.Error()
			out.HTTP = hinfo
			out.TotalMS = time.Since(totalStart).Milliseconds()
			out.FailedStage = "http_head"
			out.ErrorKind = classifyProbeError(err)
			out.Error = err.Error()
			return out
		}
		_ = resp.Body.Close()
		hinfo.StatusCode = resp.StatusCode
		hinfo.Location = resp.Header.Get("Location")
		hinfo.Server = resp.Header.Get("Server")
		hinfo.OK = resp.StatusCode >= 100 && resp.StatusCode < 500
		out.HTTP = hinfo
		if !hinfo.OK {
			out.TotalMS = time.Since(totalStart).Milliseconds()
			out.FailedStage = "http_head"
			out.ErrorKind = "other"
			out.Error = fmt.Sprintf("HTTP %d", resp.StatusCode)
			return out
		}
	}

	out.OK = true
	out.TotalMS = time.Since(totalStart).Milliseconds()
	return out
}

func classifyProbeError(err error) string {
	if err == nil {
		return ""
	}
	if errors.Is(err, context.DeadlineExceeded) || os.IsTimeout(err) {
		return "timeout"
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return "timeout"
	}
	if errors.Is(err, syscall.ECONNRESET) {
		return "connection_reset"
	}
	if errors.Is(err, syscall.ECONNREFUSED) {
		return "connection_refused"
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return "eof"
	}
	var ua x509.UnknownAuthorityError
	var ci x509.CertificateInvalidError
	var he x509.HostnameError
	var rhe tls.RecordHeaderError
	if errors.As(err, &ua) || errors.As(err, &ci) || errors.As(err, &he) || errors.As(err, &rhe) {
		return "cert_error"
	}
	low := strings.ToLower(err.Error())
	switch {
	case strings.Contains(low, "timeout") || strings.Contains(low, "deadline exceeded"):
		return "timeout"
	case strings.Contains(low, "connection reset"):
		return "connection_reset"
	case strings.Contains(low, "connection refused"):
		return "connection_refused"
	case strings.Contains(low, "eof"):
		return "eof"
	case strings.Contains(low, "x509:") || strings.Contains(low, "certificate"):
		return "cert_error"
	default:
		return "other"
	}
}

func buildProbeVerdictAndHints(rep ProbeReport) (string, []string) {
	var hints []string

	// DNS diagnostics.
	var fakeLabels, failLabels []string
	uniqueNonFake := make(map[string]struct{})
	for _, d := range rep.DNS {
		lbl := d.Label
		if lbl == "" {
			lbl = d.Address
		}
		if d.IsFakeIP {
			fakeLabels = append(fakeLabels, lbl)
		} else if d.OK && len(d.Answers) > 0 {
			uniqueNonFake[d.Answers[0]] = struct{}{}
		}
		if !d.OK {
			failLabels = append(failLabels, fmt.Sprintf("%s(%s)", lbl, d.RCodeName))
		}
	}
	if len(fakeLabels) > 0 {
		hints = append(hints, fmt.Sprintf("Fake-IP (198.18.x.x) returned by %s", strings.Join(fakeLabels, ", ")))
	}
	if len(failLabels) > 0 {
		hints = append(hints, fmt.Sprintf("DNS failed/non-NOERROR on %s", strings.Join(failLabels, ", ")))
	}
	if len(uniqueNonFake) > 1 {
		hints = append(hints, "Non-Fake-IP DNS resolvers returned different IPs (CDN split or DNS pollution)")
	}

	// Connectivity verdict.
	switch {
	case rep.Direct == nil && rep.Proxy == nil:
		return "dns_only", hints
	case rep.Direct != nil && rep.Proxy != nil:
		switch {
		case rep.Direct.OK && rep.Proxy.OK:
			return "both_ok", hints
		case !rep.Direct.OK && rep.Proxy.OK:
			if rep.Direct.FailedStage == "tls_handshake" && (rep.Direct.ErrorKind == "connection_reset" || rep.Direct.ErrorKind == "eof" || rep.Direct.ErrorKind == "timeout") {
				hints = append(hints, "Direct TLS failed ("+rep.Direct.ErrorKind+") while proxy succeeded: likely SNI/TLS filtering; route domain via PROXY")
			} else {
				hints = append(hints, fmt.Sprintf("Direct failed at %s (%s) while proxy succeeded: route domain via PROXY", rep.Direct.FailedStage, rep.Direct.ErrorKind))
			}
			return "direct_blocked_proxy_ok", hints
		case rep.Direct.OK && !rep.Proxy.OK:
			hints = append(hints, fmt.Sprintf("Proxy failed at %s (%s) while direct succeeded: check proxy node/rules", rep.Proxy.FailedStage, rep.Proxy.ErrorKind))
			return "proxy_failed_direct_ok", hints
		default:
			if rep.Direct.ErrorKind == "cert_error" || rep.Proxy.ErrorKind == "cert_error" {
				hints = append(hints, "TLS certificate validation failed on target (expired cert, hostname mismatch, or missing CA bundle)")
			}
			hints = append(hints, fmt.Sprintf("Both direct (%s:%s) and proxy (%s:%s) failed", rep.Direct.FailedStage, rep.Direct.ErrorKind, rep.Proxy.FailedStage, rep.Proxy.ErrorKind))
			return "both_failed", hints
		}
	case rep.Direct != nil:
		if rep.Direct.OK {
			return "both_ok", hints
		}
		hints = append(hints, fmt.Sprintf("Direct failed at %s (%s)", rep.Direct.FailedStage, rep.Direct.ErrorKind))
		return "both_failed", hints
	default:
		if rep.Proxy.OK {
			return "both_ok", hints
		}
		hints = append(hints, fmt.Sprintf("Proxy failed at %s (%s)", rep.Proxy.FailedStage, rep.Proxy.ErrorKind))
		return "both_failed", hints
	}
}
