package webadapter

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"zteplus-companion/core/sshclient"
	"zteplus-companion/core/telnet"
	"zteplus-companion/core/webclient"
	"zteplus-companion/core/workflow"
)

const (
	maxArtifactDownloadBytes  = 32 << 20
	artifactSpeedWindow       = 3 * time.Second
	artifactSpeedSampleEvery  = 150 * time.Millisecond
	artifactProgressEvery     = 150 * time.Millisecond
	artifactProgressByteDelta = int64(64 << 10)
)

var (
	artifactHeaderTimeout      = 15 * time.Second
	artifactIdleStallTimeout   = 45 * time.Second
	artifactMaxDownloadTimeout = 600 * time.Second
)

// DepsOptions customizes production transport wiring returned by
// DefaultDepsWithOptions.
type DepsOptions struct {
	// OnSSHHostKey, when set, is notified whenever SSH establishes a verified
	// connection with the server's SHA256:... host key fingerprint (TOFU).
	OnSSHHostKey func(host, fingerprint string)
}

// DefaultDeps wires the pure-Go production transports (stock Web, SSH, Telnet,
// and HTTPS artifact downloader) shared by desktop GUI, CLI, and mobile
// (Android/iOS gomobile) callers.
func DefaultDeps() workflow.Deps {
	return DefaultDepsWithOptions(DepsOptions{})
}

// DefaultDepsWithOptions wires production transports with optional callbacks
// such as TOFU SSH host-key persistence.
func DefaultDepsWithOptions(opts DepsOptions) workflow.Deps {
	return workflow.Deps{
		NewWeb: func(r workflow.Request) workflow.WebAPI {
			adapter, err := New(webclient.Config{Host: r.HostOrDefault()})
			if err != nil {
				return nil
			}
			return adapter
		},
		OpenSSH: func(ctx context.Context, r workflow.Request) (workflow.Transport, error) {
			host := r.HostOrDefault()
			cfg := sshclient.Config{
				Host:               host,
				PrivateKeyPath:     r.SSHKeyPath,
				User:               r.SSHUser,
				BindAddr:           r.SSHBindAddr,
				HostKeyFingerprint: r.SSHHostKey,
				Timeout:            3 * time.Second,
			}
			if opts.OnSSHHostKey != nil {
				cfg.OnHostKey = func(fp string) {
					opts.OnSSHHostKey(host, fp)
				}
			}
			if cfg.PrivateKeyPath == "" {
				cfg.PrivateKeyPath = DefaultKeyPath(r)
			}
			cli, err := sshclient.Dial(ctx, cfg)
			if err != nil {
				return nil, err
			}
			return cli, nil
		},
		OpenTelnet: func(ctx context.Context, r workflow.Request) (workflow.Transport, error) {
			if r.TelnetPassword == "" {
				return nil, errors.New("no telnet password")
			}
			cli, err := telnet.Dial(ctx, telnet.Config{
				Host:         r.HostOrDefault(),
				User:         r.TelnetUser,
				Password:     r.TelnetPassword,
				DialTimeout:  3 * time.Second,
				LoginTimeout: 10 * time.Second,
			})
			if err != nil {
				return nil, err
			}
			return cli, nil
		},
		DownloadArtifact:    DownloadHTTPSArtifact,
		ProbeConsoleHTTP:    ProbeConsoleHTTP,
		ProbeConsoleVersion: ProbeConsoleVersion,
	}
}

// ProbeConsoleHTTP verifies that the ZTEPlus console on host:port responds to
// GET /api/v1/auth/state with HTTP 200 and a versioned auth state.
func ProbeConsoleHTTP(ctx context.Context, host string, port int, timeout time.Duration) error {
	_, err := ProbeConsoleVersion(ctx, host, port, timeout)
	return err
}

// ProbeConsoleVersion verifies GET /api/v1/auth/state on host:port and returns
// the running daemon's reported version string.
func ProbeConsoleVersion(ctx context.Context, host string, port int, timeout time.Duration) (string, error) {
	if timeout <= 0 {
		timeout = 2 * time.Second
	}
	pctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	probeURL := fmt.Sprintf("http://%s/api/v1/auth/state", net.JoinHostPort(strings.TrimSpace(host), strconv.Itoa(port)))
	req, err := http.NewRequestWithContext(pctx, http.MethodGet, probeURL, nil)
	if err != nil {
		return "", err
	}
	client := &http.Client{
		Transport: &http.Transport{Proxy: nil, DisableKeepAlives: true},
		Timeout:   timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	if err != nil {
		return "", err
	}
	var payload map[string]any
	if err := json.Unmarshal(body, &payload); err != nil {
		return "", fmt.Errorf("invalid JSON response: %w", err)
	}
	version, _ := payload["version"].(string)
	_, auth := payload["authenticated"].(bool)
	_, setup := payload["setup_required"].(bool)
	if strings.TrimSpace(version) == "" || (!auth && !setup) {
		return "", errors.New("invalid ZTEPlus auth state")
	}
	return strings.TrimSpace(version), nil
}

// DefaultKeyPath prefers <workDir>/keys/zteplus_ed25519, then searches legacy
// ~/.zteplus-companion/keys and nearby keys/ directories (cwd, executable
// directory, and its parent) for existing zteplus_ed25519 or be5100_ed25519
// private keys.
func DefaultKeyPath(req workflow.Request) string {
	candidates := []string{
		filepath.Join(req.WorkDirOrDefault(), "keys", "zteplus_ed25519"),
		filepath.Join(req.WorkDirOrDefault(), "keys", "be5100_ed25519"),
	}
	if strings.TrimSpace(req.WorkDir) == "" {
		if home, err := os.UserHomeDir(); err == nil && home != "" {
			candidates = append(candidates,
				filepath.Join(home, ".zteplus-companion", "keys", "zteplus_ed25519"),
				filepath.Join(home, ".zteplus-companion", "keys", "be5100_ed25519"),
			)
		}
		candidates = append(candidates,
			filepath.Join("keys", "zteplus_ed25519"),
			filepath.Join("keys", "be5100_ed25519"),
		)
		if exe, err := os.Executable(); err == nil {
			exeDir := filepath.Dir(exe)
			parent := filepath.Dir(exeDir)
			candidates = append(candidates,
				filepath.Join(exeDir, "keys", "zteplus_ed25519"),
				filepath.Join(exeDir, "keys", "be5100_ed25519"),
				filepath.Join(parent, "keys", "zteplus_ed25519"),
				filepath.Join(parent, "keys", "be5100_ed25519"),
			)
		}
	}
	for _, candidate := range candidates {
		if fi, err := os.Stat(candidate); err == nil && !fi.IsDir() {
			return candidate
		}
	}
	return candidates[0]
}

// newArtifactHTTPClient builds the HTTPS-only client used for internet artifact
// downloads: respects HTTP/HTTPS proxy env vars, enforces TLS >= 1.2 and
// HTTPS-only redirects, and uses fast dial/TLS/header timeouts without a fixed
// total request Timeout so slow steady downloads can complete under the
// body idle-stall watchdog and outer max download cap.
func newArtifactHTTPClient() *http.Client {
	return &http.Client{
		Timeout: 0,
		Transport: &http.Transport{
			Proxy: http.ProxyFromEnvironment,
			DialContext: (&net.Dialer{
				Timeout:   8 * time.Second,
				KeepAlive: 30 * time.Second,
			}).DialContext,
			TLSHandshakeTimeout:   10 * time.Second,
			ResponseHeaderTimeout: artifactHeaderTimeout,
			TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12},
		},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) > 5 {
				return errors.New("重定向次数过多")
			}
			if !strings.EqualFold(req.URL.Scheme, "https") {
				return errors.New("拒绝降级重定向到非 HTTPS 地址")
			}
			for _, prev := range via {
				if !strings.EqualFold(req.URL.Host, prev.URL.Host) {
					req.Header.Del("Authorization")
					req.Header.Del("Cookie")
					break
				}
			}
			return nil
		},
	}
}

// DownloadHTTPSArtifact downloads an artifact over HTTPS (TLS >= 1.2, bounded
// redirects and size) and verifies its SHA-256 hex digest.
//
// Empty wantSHA256 is permitted only for JSON manifest fetches (which are
// subsequently authenticated via Ed25519 manifest_signature); binary artifacts
// always require a valid 64-hex SHA-256 pin.
func DownloadHTTPSArtifact(ctx context.Context, rawURL, wantSHA256 string) ([]byte, error) {
	client := newArtifactHTTPClient()
	defer client.CloseIdleConnections()
	return downloadHTTPSArtifactWithClient(ctx, client, rawURL, wantSHA256)
}

func isHexSHA256(s string) bool {
	if len(s) != 64 {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

type artifactSpeedSample struct {
	at    time.Time
	bytes int64
}

func formatArtifactBytes(b int64) string {
	if b < 0 {
		b = 0
	}
	switch {
	case b >= 1<<20:
		return fmt.Sprintf("%.2f MiB", float64(b)/(1<<20))
	case b >= 1<<10:
		return fmt.Sprintf("%.1f KiB", float64(b)/(1<<10))
	default:
		return fmt.Sprintf("%d B", b)
	}
}

func formatIdleStallSeconds(d time.Duration) string {
	if d >= time.Second && d%time.Second == 0 {
		return fmt.Sprintf("%d", int(d/time.Second))
	}
	return strings.TrimRight(strings.TrimRight(fmt.Sprintf("%.2f", d.Seconds()), "0"), ".")
}

func formatDownloadedOverTotal(downloaded, total int64) string {
	if total > 0 {
		return fmt.Sprintf("%s / %s", formatArtifactBytes(downloaded), formatArtifactBytes(total))
	}
	return fmt.Sprintf("%s / 未知大小", formatArtifactBytes(downloaded))
}

func downloadHTTPSArtifactWithClient(ctx context.Context, client *http.Client, rawURL, wantSHA256 string) ([]byte, error) {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || !strings.EqualFold(u.Scheme, "https") || u.Host == "" {
		return nil, fmt.Errorf("webadapter: 仅支持 HTTPS 下载地址")
	}
	want := strings.ToLower(strings.TrimSpace(wantSHA256))
	isJSONManifest := strings.HasSuffix(strings.ToLower(u.Path), ".json")
	if want == "" {
		if !isJSONManifest {
			return nil, fmt.Errorf("webadapter: 拒绝下载未提供 SHA-256 校验值的产物")
		}
	} else if !isHexSHA256(want) {
		return nil, fmt.Errorf("webadapter: 期望的 SHA-256 格式无效（必须为 64 位十六进制）")
	}

	maxTimeout := artifactMaxDownloadTimeout
	maxCtx, cancelMax := ctx, func() {}
	if maxTimeout > 0 {
		maxCtx, cancelMax = context.WithTimeout(ctx, maxTimeout)
	}
	defer cancelMax()

	reqCtx, cancelReq := context.WithCancel(maxCtx)
	defer cancelReq()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, err
	}

	headerTimeout := artifactHeaderTimeout
	var (
		hdrMu       sync.Mutex
		hdrFinished bool
		hdrTimedOut bool
		headerTimer *time.Timer
	)
	if headerTimeout > 0 {
		headerTimer = time.AfterFunc(headerTimeout, func() {
			hdrMu.Lock()
			if !hdrFinished {
				hdrTimedOut = true
				cancelReq()
			}
			hdrMu.Unlock()
		})
	}
	resp, err := client.Do(req)
	hdrMu.Lock()
	hdrFinished = true
	headerTimedOut := hdrTimedOut
	hdrMu.Unlock()
	if headerTimer != nil {
		headerTimer.Stop()
	}
	if headerTimedOut {
		if err == nil && resp != nil && resp.Body != nil {
			_ = resp.Body.Close()
		}
		return nil, fmt.Errorf("webadapter: 等待响应头超时（超过 %s 秒）: %w", formatIdleStallSeconds(headerTimeout), context.DeadlineExceeded)
	}
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, fmt.Errorf("webadapter: 下载已取消: %w", ctxErr)
		}
		if errors.Is(maxCtx.Err(), context.DeadlineExceeded) {
			return nil, fmt.Errorf("webadapter: 下载超过总时长上限 %v: %w", maxTimeout, context.DeadlineExceeded)
		}
		return nil, err
	}

	var closeOnce sync.Once
	closeBody := func() {
		closeOnce.Do(func() {
			_ = resp.Body.Close()
		})
	}
	defer closeBody()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("webadapter: 下载返回 HTTP %d", resp.StatusCode)
	}

	total := resp.ContentLength
	if total < 0 {
		total = -1
	}
	idleTimeout := artifactIdleStallTimeout
	var (
		watchMu        sync.Mutex
		lastProgressAt = time.Now()
		stallTimedOut  bool
		bodyDone       bool
	)
	stopWatch := make(chan struct{})
	watchDone := make(chan struct{})
	go func() {
		defer close(watchDone)
		var timer *time.Timer
		var timerCh <-chan time.Time
		resetTimer := func(d time.Duration) {
			if d <= 0 {
				d = time.Millisecond
			}
			if timer == nil {
				timer = time.NewTimer(d)
				timerCh = timer.C
				return
			}
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			timer.Reset(d)
		}
		if idleTimeout > 0 {
			resetTimer(idleTimeout)
			defer func() {
				if timer != nil {
					timer.Stop()
				}
			}()
		}
		for {
			select {
			case <-stopWatch:
				return
			case <-maxCtx.Done():
				closeBody()
				return
			case <-timerCh:
				watchMu.Lock()
				if bodyDone {
					watchMu.Unlock()
					return
				}
				elapsed := time.Since(lastProgressAt)
				if elapsed >= idleTimeout {
					stallTimedOut = true
					watchMu.Unlock()
					closeBody()
					return
				}
				remaining := idleTimeout - elapsed
				watchMu.Unlock()
				resetTimer(remaining)
			}
		}
	}()

	stopWatchdog := func() (stalled bool) {
		watchMu.Lock()
		bodyDone = true
		stalled = stallTimedOut
		watchMu.Unlock()
		close(stopWatch)
		<-watchDone
		return stalled
	}

	progressFn := workflow.DownloadProgressFromContext(ctx)
	startAt := time.Now()
	samples := []artifactSpeedSample{{at: startAt, bytes: 0}}
	lastAppendAt := startAt
	var (
		lastEmitAt    time.Time
		lastEmitBytes int64
		downloaded    int64
		out           bytes.Buffer
	)
	if total > 0 && total <= maxArtifactDownloadBytes {
		out.Grow(int(total))
	}
	calcSpeed := func(now time.Time, curBytes int64) int64 {
		base := samples[0]
		dt := now.Sub(base.at).Seconds()
		delta := curBytes - base.bytes
		if dt <= 0 || delta <= 0 {
			return 0
		}
		return int64(float64(delta) / dt)
	}

	buf := make([]byte, 32*1024)
	var readErr error
	for {
		n, err := resp.Body.Read(buf)
		if n > 0 {
			now := time.Now()
			downloaded += int64(n)
			watchMu.Lock()
			lastProgressAt = now
			watchMu.Unlock()

			if downloaded > maxArtifactDownloadBytes {
				stopWatchdog()
				return nil, fmt.Errorf("webadapter: 下载文件超过 %d 字节上限", maxArtifactDownloadBytes)
			}
			out.Write(buf[:n])

			if now.Sub(lastAppendAt) >= artifactSpeedSampleEvery {
				samples = append(samples, artifactSpeedSample{at: now, bytes: downloaded})
				lastAppendAt = now
			}
			cutoff := now.Add(-artifactSpeedWindow)
			drop := 0
			for drop+1 < len(samples) && samples[drop+1].at.Before(cutoff) {
				drop++
			}
			if drop > 0 {
				samples = samples[drop:]
			}

			if progressFn != nil && (lastEmitAt.IsZero() || now.Sub(lastEmitAt) >= artifactProgressEvery || downloaded-lastEmitBytes >= artifactProgressByteDelta) {
				progressFn(downloaded, total, calcSpeed(now, downloaded))
				lastEmitAt = now
				lastEmitBytes = downloaded
			}
		}
		if err != nil {
			readErr = err
			break
		}
	}

	stalled := stopWatchdog()
	if readErr != io.EOF {
		progressLabel := formatDownloadedOverTotal(downloaded, total)
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, fmt.Errorf("webadapter: 下载已取消（已下载 %s）: %w", progressLabel, ctxErr)
		}
		if stalled {
			return nil, fmt.Errorf("webadapter: 连续 %s 秒无新数据（已下载 %s）: %w", formatIdleStallSeconds(idleTimeout), progressLabel, context.DeadlineExceeded)
		}
		if errors.Is(maxCtx.Err(), context.DeadlineExceeded) {
			return nil, fmt.Errorf("webadapter: 下载超过总时长上限 %v（已下载 %s）: %w", maxTimeout, progressLabel, context.DeadlineExceeded)
		}
		return nil, fmt.Errorf("webadapter: 下载中断（已下载 %s）: %w", progressLabel, readErr)
	}

	if progressFn != nil && (lastEmitAt.IsZero() || lastEmitBytes != downloaded) {
		progressFn(downloaded, total, calcSpeed(time.Now(), downloaded))
	}

	data := out.Bytes()
	if want != "" {
		sum := sha256.Sum256(data)
		got := hex.EncodeToString(sum[:])
		if got != want {
			return nil, fmt.Errorf("webadapter: SHA-256 校验失败（got %s, want %s）", got, want)
		}
	}
	return data, nil
}
