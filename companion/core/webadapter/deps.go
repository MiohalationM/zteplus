package webadapter

import (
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
	"time"

	"zteplus-companion/core/sshclient"
	"zteplus-companion/core/telnet"
	"zteplus-companion/core/webclient"
	"zteplus-companion/core/workflow"
)

const maxArtifactDownloadBytes = 32 << 20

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
			return sshclient.Dial(ctx, cfg)
		},
		OpenTelnet: func(ctx context.Context, r workflow.Request) (workflow.Transport, error) {
			if r.TelnetPassword == "" {
				return nil, errors.New("no telnet password")
			}
			return telnet.Dial(ctx, telnet.Config{
				Host:         r.HostOrDefault(),
				Password:     r.TelnetPassword,
				DialTimeout:  3 * time.Second,
				LoginTimeout: 10 * time.Second,
			})
		},
		DownloadArtifact: DownloadHTTPSArtifact,
		ProbeConsoleHTTP: ProbeConsoleHTTP,
	}
}

// ProbeConsoleHTTP verifies that the ZTEPlus console on host:port responds to
// GET /api/v1/auth/state with HTTP 200 and a JSON object.
func ProbeConsoleHTTP(ctx context.Context, host string, port int, timeout time.Duration) error {
	if timeout <= 0 {
		timeout = 2 * time.Second
	}
	pctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	probeURL := fmt.Sprintf("http://%s/api/v1/auth/state", net.JoinHostPort(strings.TrimSpace(host), strconv.Itoa(port)))
	req, err := http.NewRequestWithContext(pctx, http.MethodGet, probeURL, nil)
	if err != nil {
		return err
	}
	client := &http.Client{
		Timeout: timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	if err != nil {
		return err
	}
	var payload map[string]any
	if err := json.Unmarshal(body, &payload); err != nil {
		return fmt.Errorf("invalid JSON response: %w", err)
	}
	return nil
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
// HTTPS-only redirects, and uses fast dial/TLS/header timeouts so unreachable
// mirrors fail over quickly while slow downloads have up to 120s overall.
func newArtifactHTTPClient() *http.Client {
	return &http.Client{
		Timeout: 120 * time.Second,
		Transport: &http.Transport{
			Proxy: http.ProxyFromEnvironment,
			DialContext: (&net.Dialer{
				Timeout:   8 * time.Second,
				KeepAlive: 30 * time.Second,
			}).DialContext,
			TLSHandshakeTimeout:   10 * time.Second,
			ResponseHeaderTimeout: 12 * time.Second,
			TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12},
		},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) > 5 {
				return errors.New("重定向次数过多")
			}
			if !strings.EqualFold(req.URL.Scheme, "https") {
				return errors.New("拒绝降级重定向到非 HTTPS 地址")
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
	return downloadHTTPSArtifactWithClient(ctx, newArtifactHTTPClient(), rawURL, wantSHA256)
}

func isHexSHA256(s string) bool {
	if len(s) != 64 {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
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

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("webadapter: 下载返回 HTTP %d", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxArtifactDownloadBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxArtifactDownloadBytes {
		return nil, fmt.Errorf("webadapter: 下载文件超过 %d 字节上限", maxArtifactDownloadBytes)
	}
	if want != "" {
		sum := sha256.Sum256(data)
		got := hex.EncodeToString(sum[:])
		if got != want {
			return nil, fmt.Errorf("webadapter: SHA-256 校验失败（got %s, want %s）", got, want)
		}
	}
	return data, nil
}
