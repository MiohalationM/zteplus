package netcap

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func generateTestCert(t *testing.T, dnsNames []string, ips []net.IP) (tls.Certificate, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "probe-test.local"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
		DNSNames:              dnsNames,
		IPAddresses:           ips,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	tlsCert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	caPath := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(caPath, certPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	return tlsCert, caPath
}

func startTestUDPDNS(t *testing.T, answerIP string, rcode int) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	go func() {
		buf := make([]byte, 1500)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			info := parseDNS(buf[:n])
			if info == nil {
				continue
			}
			var answers []string
			if rcode == 0 && answerIP != "" {
				answers = []string{answerIP}
			}
			resp := buildTestDNSPacket(info.ID, true, rcode, false, info.QName, 1, answers, 60)
			_, _ = pc.WriteTo(resp, addr)
		}
	}()
	return pc.LocalAddr().String()
}

func startTestDoH(t *testing.T, cert tls.Certificate, answerIP string) string {
	t.Helper()
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, "bad body", 400)
			return
		}
		info := parseDNS(body)
		if info == nil {
			http.Error(w, "bad dns", 400)
			return
		}
		resp := buildTestDNSPacket(info.ID, true, 0, false, info.QName, 1, []string{answerIP}, 60)
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(resp)
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv.URL + "/dns-query"
}

func startTestDoT(t *testing.T, cert tls.Certificate, answerIP string) string {
	t.Helper()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				var lb [2]byte
				if _, err := io.ReadFull(c, lb[:]); err != nil {
					return
				}
				q := make([]byte, binary.BigEndian.Uint16(lb[:]))
				if _, err := io.ReadFull(c, q); err != nil {
					return
				}
				info := parseDNS(q)
				if info == nil {
					return
				}
				resp := buildTestDNSPacket(info.ID, true, 0, false, info.QName, 1, []string{answerIP}, 60)
				binary.BigEndian.PutUint16(lb[:], uint16(len(resp)))
				_, _ = c.Write(lb[:])
				_, _ = c.Write(resp)
			}(c)
		}
	}()
	return "tls://" + ln.Addr().String()
}

func startTestHTTPSOrigin(t *testing.T, cert tls.Certificate) (string, int) {
	t.Helper()
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "zteplus-origin")
		w.WriteHeader(http.StatusNoContent)
	}))
	srv.TLS = &tls.Config{
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{"http/1.1"},
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	host, portStr, _ := net.SplitHostPort(strings.TrimPrefix(srv.URL, "https://"))
	port, _ := strconv.Atoi(portStr)
	return host, port
}

func startTestHTTPConnectProxy(t *testing.T, overrideTarget string, rejectStatus int) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(client net.Conn) {
				defer client.Close()
				br := bufio.NewReader(client)
				req, err := http.ReadRequest(br)
				if err != nil || req.Method != http.MethodConnect {
					return
				}
				if rejectStatus != 0 {
					_, _ = io.WriteString(client, "HTTP/1.1 "+strconv.Itoa(rejectStatus)+" Bad Gateway\r\n\r\n")
					return
				}
				dst := req.Host
				if overrideTarget != "" {
					dst = overrideTarget
				}
				up, err := net.DialTimeout("tcp", dst, 2*time.Second)
				if err != nil {
					_, _ = io.WriteString(client, "HTTP/1.1 502 Bad Gateway\r\n\r\n")
					return
				}
				defer up.Close()
				_, _ = io.WriteString(client, "HTTP/1.1 200 Connection Established\r\n\r\n")
				done := make(chan struct{}, 2)
				go func() { _, _ = io.Copy(up, br); done <- struct{}{} }()
				go func() { _, _ = io.Copy(client, up); done <- struct{}{} }()
				<-done
			}(c)
		}
	}()
	return "http://" + ln.Addr().String()
}

func TestProbeBothOKWithDNSComparisonTLSAndHTTP(t *testing.T) {
	cert, caPath := generateTestCert(t, []string{"probe-test.local"}, []net.IP{net.ParseIP("127.0.0.1")})
	originHost, originPort := startTestHTTPSOrigin(t, cert)
	originAddr := net.JoinHostPort(originHost, strconv.Itoa(originPort))

	realDNS := startTestUDPDNS(t, "127.0.0.1", 0)
	fakeDNS := startTestUDPDNS(t, "198.18.0.15", 0)
	dohURL := startTestDoH(t, cert, "127.0.0.1")
	dotAddr := startTestDoT(t, cert, "127.0.0.1")
	proxyURL := startTestHTTPConnectProxy(t, originAddr, 0)

	yes := true
	rep, err := Probe(context.Background(), ProbeOpts{
		Target: "https://probe-test.local:" + strconv.Itoa(originPort) + "/health",
		DNSTargets: []DNSProbeTarget{
			{Label: "real_1054", Address: realDNS},
			{Label: "smart_1055", Address: fakeDNS},
			{Label: "doh", Address: dohURL},
			{Label: "dot", Address: dotAddr},
		},
		DirectDNS:   realDNS,
		ProxyURL:    proxyURL,
		CheckDirect: &yes,
		CheckProxy:  &yes,
		CheckTLS:    &yes,
		CheckHTTP:   true,
		CAFile:      caPath,
		Timeout:     5 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Verdict != "both_ok" {
		t.Fatalf("verdict=%q want both_ok; report=%+v", rep.Verdict, rep)
	}
	if len(rep.DNS) != 4 {
		t.Fatalf("dns len=%d", len(rep.DNS))
	}
	if !rep.DNS[0].OK || rep.DNS[0].Protocol != "udp" || rep.DNS[0].IsFakeIP {
		t.Fatalf("real DNS mismatch: %+v", rep.DNS[0])
	}
	if !rep.DNS[1].OK || !rep.DNS[1].IsFakeIP {
		t.Fatalf("fake DNS mismatch: %+v", rep.DNS[1])
	}
	if !rep.DNS[2].OK || rep.DNS[2].Protocol != "doh" {
		t.Fatalf("DoH mismatch: %+v", rep.DNS[2])
	}
	if !rep.DNS[3].OK || rep.DNS[3].Protocol != "dot" {
		t.Fatalf("DoT mismatch: %+v", rep.DNS[3])
	}
	if rep.Direct == nil || !rep.Direct.OK || rep.Direct.ResolvedIP != "127.0.0.1" ||
		rep.Direct.TLS == nil || !rep.Direct.TLS.OK || rep.Direct.TLS.Version == "" ||
		rep.Direct.HTTP == nil || !rep.Direct.HTTP.OK || rep.Direct.HTTP.StatusCode != 204 || rep.Direct.HTTP.Server != "zteplus-origin" {
		t.Fatalf("direct outcome mismatch: %+v", rep.Direct)
	}
	if rep.Proxy == nil || !rep.Proxy.OK || rep.Proxy.TLS == nil || !rep.Proxy.TLS.OK ||
		rep.Proxy.HTTP == nil || !rep.Proxy.HTTP.OK || rep.Proxy.HTTP.StatusCode != 204 {
		t.Fatalf("proxy outcome mismatch: %+v", rep.Proxy)
	}
	joinedHints := strings.Join(rep.Hints, "; ")
	if !strings.Contains(joinedHints, "Fake-IP") {
		t.Fatalf("expected Fake-IP hint, got %v", rep.Hints)
	}
}

func TestProbeDirectBlockedProxyOKAndProxyFailedDirectOK(t *testing.T) {
	cert, caPath := generateTestCert(t, []string{"blocked.local"}, []net.IP{net.ParseIP("127.0.0.1")})
	originHost, originPort := startTestHTTPSOrigin(t, cert)
	originAddr := net.JoinHostPort(originHost, strconv.Itoa(originPort))

	// A listener that accepts TCP and immediately closes (simulates DPI EOF on TLS).
	dpiLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = dpiLn.Close() })
	go func() {
		for {
			c, err := dpiLn.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	_, dpiPortStr, _ := net.SplitHostPort(dpiLn.Addr().String())
	dpiPort, _ := strconv.Atoi(dpiPortStr)

	realDNS := startTestUDPDNS(t, "127.0.0.1", 0)
	goodProxy := startTestHTTPConnectProxy(t, originAddr, 0)
	badProxy := startTestHTTPConnectProxy(t, "", http.StatusBadGateway)
	yes := true

	// Case 1: Direct TLS EOF, Proxy succeeds -> direct_blocked_proxy_ok
	rep1, err := Probe(context.Background(), ProbeOpts{
		Target:      "blocked.local:" + strconv.Itoa(dpiPort),
		DirectDNS:   realDNS,
		ProxyURL:    goodProxy,
		CheckDirect: &yes,
		CheckProxy:  &yes,
		CheckTLS:    &yes,
		CAFile:      caPath,
	})
	if err != nil {
		t.Fatal(err)
	}
	if rep1.Verdict != "direct_blocked_proxy_ok" || rep1.Direct.FailedStage != "tls_handshake" || !rep1.Proxy.OK {
		t.Fatalf("case 1 mismatch: verdict=%q direct=%+v proxy=%+v", rep1.Verdict, rep1.Direct, rep1.Proxy)
	}

	// Case 2: Direct OK, Proxy CONNECT returns 502 -> proxy_failed_direct_ok
	rep2, err := Probe(context.Background(), ProbeOpts{
		Target:      "blocked.local:" + strconv.Itoa(originPort),
		DirectDNS:   realDNS,
		ProxyURL:    badProxy,
		CheckDirect: &yes,
		CheckProxy:  &yes,
		CheckTLS:    &yes,
		CAFile:      caPath,
	})
	if err != nil {
		t.Fatal(err)
	}
	if rep2.Verdict != "proxy_failed_direct_ok" || !rep2.Direct.OK || rep2.Proxy.FailedStage != "proxy_connect" {
		t.Fatalf("case 2 mismatch: verdict=%q direct=%+v proxy=%+v", rep2.Verdict, rep2.Direct, rep2.Proxy)
	}

	// Case 3: DNS-only mode
	no := false
	nxDNS := startTestUDPDNS(t, "", 3)
	rep3, err := Probe(context.Background(), ProbeOpts{
		Target:      "nx.example",
		DNSTargets:  []DNSProbeTarget{{Label: "nx", Address: nxDNS}},
		CheckDirect: &no,
	})
	if err != nil {
		t.Fatal(err)
	}
	if rep3.Verdict != "dns_only" || len(rep3.DNS) != 1 || rep3.DNS[0].OK || rep3.DNS[0].RCode != 3 {
		t.Fatalf("case 3 dns_only mismatch: %+v", rep3)
	}

	// Case 4: Invalid target
	if _, err := Probe(context.Background(), ProbeOpts{Target: ""}); err == nil {
		t.Fatal("empty target should fail")
	}
}
