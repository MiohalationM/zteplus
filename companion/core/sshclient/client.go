// Package sshclient is a pure-Go SSH client for the router's dropbear service.
//
// It generates per-user Ed25519 keys, dials with an automatic username fallback
// (Z500_w9bZ then root), runs commands, and moves files with an atomic
// temp-then-rename upload verified by BusyBox sha256sum.
//
// No external binaries are ever executed: everything here is
// golang.org/x/crypto/ssh so the same code runs inside an Android or iOS
// gomobile binding.
package sshclient

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"os"
	"path"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
)

// DefaultUsers is the username fallback order used by Dial.
//
// `Z500_w9bZ` is the account the stock firmware provisions for its own remote
// support path; `root` is the account a dropbear bootstrap usually lands on.
var DefaultUsers = []string{"Z500_w9bZ", "root"}

// DefaultHostKeyAlgorithms sets the client host-key negotiation preference.
//
// golang.org/x/crypto/ssh's built-in default places ssh-ed25519 last (behind
// ECDSA and RSA). Older Dropbear servers (such as 2022.83) that only load an
// Ed25519 host key can still advertise rsa-sha2-256/ssh-rsa and abort with a
// NULL RSA key assertion if the client picks RSA. Preferring ssh-ed25519 first
// matches OpenSSH while retaining full ECDSA and RSA fallbacks.
var DefaultHostKeyAlgorithms = []string{
	ssh.KeyAlgoED25519,
	ssh.KeyAlgoECDSA256,
	ssh.KeyAlgoECDSA384,
	ssh.KeyAlgoECDSA521,
	ssh.KeyAlgoRSASHA256,
	ssh.KeyAlgoRSASHA512,
	ssh.KeyAlgoRSA,
}

// legacyPinnedHostKeyAlgorithms mirrors golang.org/x/crypto/ssh's pre-Ed25519
// preference order (ECDSA then RSA). It is used only as a strict-pin retry when
// a caller passes a non-empty HostKeyFingerprint that does not match the peer's
// Ed25519 key (e.g. a multi-key router pinned by an earlier ZTEPlus-Tool build).
var legacyPinnedHostKeyAlgorithms = []string{
	ssh.KeyAlgoECDSA256,
	ssh.KeyAlgoECDSA384,
	ssh.KeyAlgoECDSA521,
	ssh.KeyAlgoRSASHA256,
	ssh.KeyAlgoRSASHA512,
	ssh.KeyAlgoRSA,
}

// DefaultPort is the stock SSH port.
const DefaultPort = 22

// BusyBoxPath is the ROM BusyBox used for hashing and process management.
const BusyBoxPath = "/lxc/lxclower/bin/busybox"

var (
	// ErrNoAuth reports that no credential was supplied.
	ErrNoAuth = errors.New("sshclient: no authentication method configured")
	// ErrAuthFailed reports that every user/method combination was refused.
	ErrAuthFailed = errors.New("sshclient: public key authentication failed")
	// ErrHostKeyChanged reports a host key that does not match the pin.
	ErrHostKeyChanged = errors.New("sshclient: host key does not match the pinned fingerprint")
	// ErrNotConnected reports use of a closed session.
	ErrNotConnected = errors.New("sshclient: not connected")
)

// KeyPair is a freshly generated Ed25519 identity.
type KeyPair struct {
	// PrivateKeyPEM is the OpenSSH-format, unencrypted private key.
	PrivateKeyPEM []byte
	// PublicKeyLine is one `ssh-ed25519 AAAA... comment` authorized_keys line.
	PublicKeyLine string
	// Fingerprint is the SHA-256 fingerprint in OpenSSH form (SHA256:...).
	Fingerprint string
	// Signer is the parsed private key, ready for ssh.PublicKeys.
	Signer ssh.Signer
	// PublicKey is the parsed public key.
	PublicKey ssh.PublicKey
}

// GenerateEd25519Keypair creates a brand-new per-user identity.
//
// Keys are never shared, never shipped in a binary and never logged: the
// private key only ever exists in memory and in the caller's key file.
func GenerateEd25519Keypair(comment string) (*KeyPair, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("sshclient: cannot generate an ed25519 key: %w", err)
	}
	block, err := ssh.MarshalPrivateKey(priv, comment)
	if err != nil {
		return nil, fmt.Errorf("sshclient: cannot marshal the private key: %w", err)
	}
	pemBytes := pem.EncodeToMemory(block)
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		return nil, fmt.Errorf("sshclient: cannot build a signer: %w", err)
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		return nil, fmt.Errorf("sshclient: cannot build a public key: %w", err)
	}
	line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub)))
	if comment != "" {
		line += " " + comment
	}
	return &KeyPair{
		PrivateKeyPEM: pemBytes,
		PublicKeyLine: line,
		Fingerprint:   ssh.FingerprintSHA256(sshPub),
		Signer:        signer,
		PublicKey:     sshPub,
	}, nil
}

// AuthorizedKeysLine reduces a public key line to the two fields dropbear needs.
func AuthorizedKeysLine(publicKey string) (string, error) {
	parts := strings.Fields(strings.TrimSpace(publicKey))
	if len(parts) < 2 || parts[0] != "ssh-ed25519" {
		return "", fmt.Errorf("sshclient: unexpected public key format: %q", truncate(publicKey, 60))
	}
	if _, err := base64.StdEncoding.DecodeString(parts[1]); err != nil {
		return "", fmt.Errorf("sshclient: public key is not valid base64: %w", err)
	}
	return parts[0] + " " + parts[1], nil
}

// WriteKeyFile persists a private key with 0600 permissions (best effort on
// Windows, exact on POSIX). It refuses to overwrite an existing file.
func WriteKeyFile(path string, pemBytes []byte) error {
	if _, err := os.Stat(path); err == nil {
		return fmt.Errorf("sshclient: refusing to overwrite existing key: %s", path)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return fmt.Errorf("sshclient: cannot create the key directory: %w", err)
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fmt.Errorf("sshclient: cannot create the key file: %w", err)
	}
	if _, err := f.Write(pemBytes); err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return fmt.Errorf("sshclient: cannot write the key file: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("sshclient: cannot close the key file: %w", err)
	}
	_ = os.Chmod(path, 0o600)
	return nil
}

// LoadKeyFile reads and parses an OpenSSH or PEM private key.
func LoadKeyFile(path string) (ssh.Signer, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("sshclient: cannot read %s: %w", path, err)
	}
	signer, err := ssh.ParsePrivateKey(data)
	if err != nil {
		return nil, fmt.Errorf("sshclient: cannot parse %s: %w", path, err)
	}
	return signer, nil
}

// Config configures a connection.
type Config struct {
	// Host is the router address.
	Host string
	// Port is the SSH port (default 22).
	Port int
	// User pins a username. When empty, Users is tried in order.
	User string
	// Users overrides DefaultUsers.
	Users []string
	// Signer authenticates the session.
	Signer ssh.Signer
	// PrivateKeyPEM is parsed when Signer is nil.
	PrivateKeyPEM []byte
	// PrivateKeyPath is loaded when both Signer and PrivateKeyPEM are nil.
	PrivateKeyPath string
	// Password is optional password auth (bootstrap only). Never logged.
	Password string
	// BindAddr is an optional local source address (multi-NIC machines).
	BindAddr string
	// Timeout bounds the TCP connect (default 10s).
	Timeout time.Duration
	// HostKeyFingerprint, when set, pins the server host key (SHA256:... form).
	HostKeyFingerprint string
	// OnHostKey, when set, is called with the verified (or TOFU-captured when
	// HostKeyFingerprint is empty) server host key fingerprint (SHA256:...)
	// once Dial establishes an authenticated SSH connection.
	OnHostKey func(fingerprint string)
	// InsecureIgnoreHostKey skips host key verification. Callers should prefer
	// pinning; this exists for first-contact bootstrap.
	InsecureIgnoreHostKey bool
}

// Client is a live SSH session.
type Client struct {
	cfg                Config
	client             *ssh.Client
	user               string
	hostKeyFingerprint string

	mu     sync.Mutex
	closed bool
}

type sshDialResult struct {
	conn    ssh.Conn
	chans   <-chan ssh.NewChannel
	reqs    <-chan *ssh.Request
	fp      string
	keyType string
	err     error
}

func dialSSHAttempt(
	ctx context.Context,
	dialer *net.Dialer,
	addr string,
	cfg Config,
	user string,
	auth []ssh.AuthMethod,
	hostKeyAlgos []string,
) (sshDialResult, error) {
	var (
		mu              sync.Mutex
		capturedFP      string
		capturedKeyType string
	)
	hkCallback := hostKeyCallback(cfg, func(fp, keyType string) {
		mu.Lock()
		capturedFP = fp
		capturedKeyType = keyType
		mu.Unlock()
	})
	sshCfg := &ssh.ClientConfig{
		User:              user,
		Auth:              auth,
		HostKeyCallback:   hkCallback,
		HostKeyAlgorithms: append([]string(nil), hostKeyAlgos...),
		Timeout:           cfg.Timeout,
	}
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		// A TCP-level failure (connection refused / timeout / unreachable)
		// will not succeed under another username; fail fast instead of
		// multiplying the connect delay by len(users).
		return sshDialResult{}, fmt.Errorf("sshclient: cannot connect to %s: %w", addr, err)
	}
	if cfg.Timeout > 0 {
		deadline := time.Now().Add(cfg.Timeout)
		if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
			deadline = ctxDeadline
		}
		_ = conn.SetDeadline(deadline)
	} else if ctxDeadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(ctxDeadline)
	}
	ch := make(chan sshDialResult, 1)
	go func() {
		c, chans, reqs, err := ssh.NewClientConn(conn, addr, sshCfg)
		mu.Lock()
		fp := capturedFP
		kt := capturedKeyType
		mu.Unlock()
		if err != nil {
			_ = conn.Close()
			ch <- sshDialResult{fp: fp, keyType: kt, err: err}
			return
		}
		_ = conn.SetDeadline(time.Time{})
		ch <- sshDialResult{conn: c, chans: chans, reqs: reqs, fp: fp, keyType: kt}
	}()
	select {
	case <-ctx.Done():
		_ = conn.Close()
		return sshDialResult{}, ctx.Err()
	case res := <-ch:
		return res, nil
	}
}

// Dial connects with the automatic username fallback.
func Dial(ctx context.Context, cfg Config) (*Client, error) {
	if strings.TrimSpace(cfg.Host) == "" {
		return nil, errors.New("sshclient: host must not be empty")
	}
	if cfg.Port == 0 {
		cfg.Port = DefaultPort
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 10 * time.Second
	}
	auth, err := authMethods(&cfg)
	if err != nil {
		return nil, err
	}
	dialer := &net.Dialer{Timeout: cfg.Timeout}
	if cfg.BindAddr != "" {
		local := net.ParseIP(cfg.BindAddr)
		if local == nil {
			return nil, fmt.Errorf("sshclient: invalid bind address %q", cfg.BindAddr)
		}
		dialer.LocalAddr = &net.TCPAddr{IP: local}
	}
	users := cfg.Users
	if cfg.User != "" {
		users = []string{cfg.User}
	}
	if len(users) == 0 {
		users = DefaultUsers
	}

	addr := net.JoinHostPort(cfg.Host, fmt.Sprintf("%d", cfg.Port))
	hostKeyAlgos := append([]string(nil), DefaultHostKeyAlgorithms...)
	pinned := strings.TrimSpace(cfg.HostKeyFingerprint) != ""
	usedLegacyPinFallback := false
	var lastErr error

	for _, user := range users {
		res, err := dialSSHAttempt(ctx, dialer, addr, cfg, user, auth, hostKeyAlgos)
		if err != nil {
			return nil, err
		}
		if res.err != nil {
			if errors.Is(res.err, ErrHostKeyChanged) {
				if pinned && !usedLegacyPinFallback && res.keyType == ssh.KeyAlgoED25519 {
					usedLegacyPinFallback = true
					hostKeyAlgos = append([]string(nil), legacyPinnedHostKeyAlgorithms...)
					legacyRes, legacyDialErr := dialSSHAttempt(ctx, dialer, addr, cfg, user, auth, hostKeyAlgos)
					if legacyDialErr != nil {
						if ctx.Err() != nil {
							return nil, legacyDialErr
						}
						return nil, res.err
					}
					if legacyRes.err != nil {
						if legacyRes.fp == "" {
							// The peer never proved possession of the pinned host key;
							// preserve the original ErrHostKeyChanged mismatch error.
							return nil, res.err
						}
						lastErr = legacyRes.err
						continue
					}
					res = legacyRes
				} else {
					return nil, res.err
				}
			} else {
				lastErr = res.err
				continue
			}
		}
		if res.fp != "" && cfg.OnHostKey != nil {
			cfg.OnHostKey(res.fp)
		}
		return &Client{
			cfg:                cfg,
			client:             ssh.NewClient(res.conn, res.chans, res.reqs),
			user:               user,
			hostKeyFingerprint: res.fp,
		}, nil
	}
	if lastErr == nil {
		lastErr = ErrAuthFailed
	}
	if isAuthError(lastErr) {
		return nil, fmt.Errorf("%w (tried %s)", ErrAuthFailed, strings.Join(users, ", "))
	}
	return nil, lastErr
}

func isAuthError(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "unable to authenticate") ||
		strings.Contains(msg, "no supported methods") ||
		strings.Contains(msg, "permission denied")
}

func authMethods(cfg *Config) ([]ssh.AuthMethod, error) {
	var methods []ssh.AuthMethod
	signer := cfg.Signer
	if signer == nil && len(cfg.PrivateKeyPEM) > 0 {
		s, err := ssh.ParsePrivateKey(cfg.PrivateKeyPEM)
		if err != nil {
			return nil, fmt.Errorf("sshclient: cannot parse the private key: %w", err)
		}
		signer = s
	}
	if signer == nil && cfg.PrivateKeyPath != "" {
		s, err := LoadKeyFile(cfg.PrivateKeyPath)
		if err != nil {
			return nil, err
		}
		signer = s
	}
	if signer != nil {
		methods = append(methods, ssh.PublicKeys(signer))
	}
	if cfg.Password != "" {
		methods = append(methods, ssh.Password(cfg.Password))
	}
	if len(methods) == 0 {
		return nil, ErrNoAuth
	}
	return methods, nil
}

func hostKeyCallback(cfg Config, record func(fp, keyType string)) ssh.HostKeyCallback {
	want := strings.TrimSpace(cfg.HostKeyFingerprint)
	return func(_ string, _ net.Addr, key ssh.PublicKey) error {
		got := ssh.FingerprintSHA256(key)
		keyType := key.Type()
		if want != "" && got != want {
			if record != nil {
				record("", keyType)
			}
			return fmt.Errorf("%w: got %s want %s", ErrHostKeyChanged, got, want)
		}
		if record != nil {
			record(got, keyType)
		}
		return nil
	}
}

// User returns the username that authenticated.
func (c *Client) User() string { return c.user }

// Host returns the configured host.
func (c *Client) Host() string { return c.cfg.Host }

// HostKeyFingerprint returns the SHA-256 fingerprint of the peer's host key
// observed during the SSH handshake (SHA256:...).
func (c *Client) HostKeyFingerprint() string { return c.hostKeyFingerprint }

// ServerVersion returns the peer's SSH banner.
func (c *Client) ServerVersion() string {
	if c.client == nil {
		return ""
	}
	return string(c.client.ServerVersion())
}

// Run executes a command and returns stdout, stderr and the exit code.
func (c *Client) Run(ctx context.Context, command string) (string, string, int, error) {
	c.mu.Lock()
	client := c.client
	closed := c.closed
	c.mu.Unlock()
	if closed || client == nil {
		return "", "", 1, ErrNotConnected
	}
	session, err := client.NewSession()
	if err != nil {
		return "", "", 1, fmt.Errorf("sshclient: cannot open a session: %w", err)
	}
	defer session.Close()

	var stdout, stderr bytes.Buffer
	session.Stdout = &stdout
	session.Stderr = &stderr

	done := make(chan error, 1)
	go func() { done <- session.Run(command) }()
	select {
	case <-ctx.Done():
		_ = session.Signal(ssh.SIGKILL)
		_ = session.Close()
		<-done
		return stdout.String(), stderr.String(), 1, ctx.Err()
	case err := <-done:
		code := 0
		if err != nil {
			var exitErr *ssh.ExitError
			if errors.As(err, &exitErr) {
				code = exitErr.ExitStatus()
			} else if errors.Is(err, context.Canceled) {
				return stdout.String(), stderr.String(), 1, err
			} else {
				return stdout.String(), stderr.String(), 1, fmt.Errorf("sshclient: command failed: %w", err)
			}
		}
		return stdout.String(), stderr.String(), code, nil
	}
}

// MustRun runs a command and fails when the exit status is non-zero.
func (c *Client) MustRun(ctx context.Context, command string) (string, error) {
	out, errOut, code, err := c.Run(ctx, command)
	if err != nil {
		return out, err
	}
	if code != 0 {
		detail := strings.TrimSpace(errOut)
		if detail == "" {
			detail = strings.TrimSpace(out)
		}
		return out, fmt.Errorf("sshclient: remote command failed (rc=%d): %s", code, truncate(detail, 400))
	}
	return out, nil
}

// UploadBytes writes data to remotePath atomically and verifies it with
// BusyBox sha256sum.
//
// The write goes to a temporary sibling and is renamed into place only after the
// digest matches, so a dropped connection can never leave a half-written file
// where the device expects a complete one.
func (c *Client) UploadBytes(ctx context.Context, remotePath string, data []byte, perm uint32) error {
	dir := path.Dir(remotePath)
	tmp := remotePath + ".tmp"
	if _, err := c.MustRun(ctx, "mkdir -p "+shellQuote(dir)); err != nil {
		return err
	}
	if _, err := c.MustRun(ctx, ": > "+shellQuote(tmp)); err != nil {
		return err
	}

	c.mu.Lock()
	client := c.client
	closed := c.closed
	c.mu.Unlock()
	if closed || client == nil {
		return ErrNotConnected
	}
	session, err := client.NewSession()
	if err != nil {
		return fmt.Errorf("sshclient: cannot open an upload session: %w", err)
	}
	stdin, err := session.StdinPipe()
	if err != nil {
		_ = session.Close()
		return fmt.Errorf("sshclient: cannot open stdin: %w", err)
	}
	var stderr bytes.Buffer
	session.Stderr = &stderr
	if err := session.Start("cat > " + shellQuote(tmp)); err != nil {
		_ = session.Close()
		return fmt.Errorf("sshclient: cannot start the upload: %w", err)
	}
	writeErr := make(chan error, 1)
	go func() {
		_, err := stdin.Write(data)
		if closeErr := stdin.Close(); err == nil {
			err = closeErr
		}
		writeErr <- err
	}()
	select {
	case <-ctx.Done():
		_ = session.Signal(ssh.SIGKILL)
		_ = session.Close()
		return ctx.Err()
	case err := <-writeErr:
		if err != nil {
			_ = session.Close()
			return fmt.Errorf("sshclient: upload stream failed: %w", err)
		}
	}
	if err := session.Wait(); err != nil {
		_ = session.Close()
		return fmt.Errorf("sshclient: upload did not complete: %w (%s)", err, truncate(stderr.String(), 200))
	}
	_ = session.Close()

	if err := c.verifyUploadedDigest(ctx, tmp, data); err != nil {
		_, _, _, _ = c.Run(ctx, "rm -f "+shellQuote(tmp))
		return err
	}
	if perm != 0 {
		if _, err := c.MustRun(ctx, fmt.Sprintf("chmod %04o %s", perm, shellQuote(tmp))); err != nil {
			return err
		}
	}
	if _, err := c.MustRun(ctx, fmt.Sprintf("mv %s %s", shellQuote(tmp), shellQuote(remotePath))); err != nil {
		return err
	}
	return nil
}

// VerifySHA256 compares a remote file against the local bytes.
func (c *Client) VerifySHA256(ctx context.Context, remotePath string, data []byte) error {
	want := sha256Hex(data)
	out, _, code, runErr := c.Run(ctx, fmt.Sprintf("%s sha256sum %s 2>/dev/null", BusyBoxPath, shellQuote(remotePath)))
	if runErr != nil {
		return runErr
	}
	if code == 0 && strings.TrimSpace(out) != "" {
		return compareSHA256Output(remotePath, out, want)
	}
	if code == 127 || strings.TrimSpace(out) == "" {
		out, _, code, runErr = c.Run(ctx, "sha256sum "+shellQuote(remotePath)+" 2>/dev/null")
		if runErr != nil {
			return runErr
		}
		if code == 0 && strings.TrimSpace(out) != "" {
			return compareSHA256Output(remotePath, out, want)
		}
		if code == 127 {
			if _, _, probeCode, probeErr := c.Run(ctx, "command -v sha256sum >/dev/null 2>&1"); probeErr != nil {
				return probeErr
			} else if probeCode != 0 {
				return c.verifyStreamSHA256(ctx, remotePath, want)
			}
		}
	}
	return compareSHA256Output(remotePath, out, want)
}

func compareSHA256Output(remotePath, out, wantSHA string) error {
	got := firstField(lastNonEmptyLine(out))
	if got == "" {
		return fmt.Errorf("sshclient: no sha256 digest returned for %s", remotePath)
	}
	if !strings.EqualFold(got, wantSHA) {
		return fmt.Errorf("sshclient: sha256 mismatch for %s: got %s want %s", remotePath, truncate(got, 12), truncate(wantSHA, 12))
	}
	return nil
}

// verifyUploadedDigest verifies an uploaded file with SHA-256 when available
// (ROM BusyBox or PATH sha256sum), and falls back to md5sum only when remote
// explicitly lacks sha256sum (exit code 127 and absent from PATH). Runtime
// errors never downgrade integrity verification to MD5.
func (c *Client) verifyUploadedDigest(ctx context.Context, remotePath string, data []byte) error {
	wantSHA := sha256Hex(data)
	quoted := shellQuote(remotePath)

	busyboxOut, busyboxErr, busyboxCode, runErr := c.Run(ctx, fmt.Sprintf("%s sha256sum %s 2>/dev/null", BusyBoxPath, quoted))
	if runErr != nil {
		return runErr
	}
	if busyboxCode == 0 {
		return compareSHA256Output(remotePath, busyboxOut, wantSHA)
	}
	if busyboxCode != 127 {
		return fmt.Errorf("sshclient: sha256sum failed for %s (rc=%d): %s", remotePath, busyboxCode, truncate(strings.TrimSpace(busyboxErr), 120))
	}

	out, errOut, code, runErr := c.Run(ctx, "sha256sum "+quoted+" 2>/dev/null")
	if runErr != nil {
		return runErr
	}
	if code == 0 {
		return compareSHA256Output(remotePath, out, wantSHA)
	}
	if code != 127 {
		return fmt.Errorf("sshclient: sha256sum failed for %s (rc=%d): %s", remotePath, code, truncate(strings.TrimSpace(errOut), 120))
	}

	// Confirm sha256sum is genuinely absent before falling back to md5sum
	// (so an existing wrapper exiting 127 cannot downgrade integrity checks).
	if _, _, probeCode, probeErr := c.Run(ctx, "command -v sha256sum >/dev/null 2>&1"); probeErr != nil {
		return probeErr
	} else if probeCode == 0 {
		return fmt.Errorf("sshclient: sha256sum exists but failed for %s (rc=%d)", remotePath, code)
	}

	md5Out, md5ErrOut, md5Code, md5Err := c.Run(ctx, "md5sum "+quoted+" 2>/dev/null")
	if md5Err != nil {
		return md5Err
	}
	if md5Code == 127 {
		// Confirm md5sum is genuinely absent (e.g., SR7011 BusyBox v1.17.2 omits
		// all hash applets) and verify full SHA-256 via zero-buffer SSH readback.
		if _, _, probeCode, probeErr := c.Run(ctx, "command -v md5sum >/dev/null 2>&1"); probeErr != nil {
			return probeErr
		} else if probeCode != 0 {
			return c.verifyStreamSHA256(ctx, remotePath, wantSHA)
		}
	}
	if md5Code != 0 {
		return fmt.Errorf("sshclient: md5sum failed for %s (rc=%d): %s", remotePath, md5Code, truncate(strings.TrimSpace(md5ErrOut), 120))
	}
	gotMD5 := firstField(lastNonEmptyLine(md5Out))
	if gotMD5 == "" {
		return fmt.Errorf("sshclient: no digest returned for %s", remotePath)
	}
	wantMD5 := md5Hex(data)
	if !strings.EqualFold(gotMD5, wantMD5) {
		return fmt.Errorf("sshclient: md5 mismatch for %s: got %s want %s", remotePath, truncate(gotMD5, 12), truncate(wantMD5, 12))
	}
	return nil
}

// verifyStreamSHA256 hashes a remote file locally over SSH (`cat <path>`)
// directly into crypto/sha256 without buffering the file in RAM. Used when the
// router's BusyBox lacks both sha256sum and md5sum.
func (c *Client) verifyStreamSHA256(ctx context.Context, remotePath, wantSHA string) error {
	c.mu.Lock()
	client := c.client
	closed := c.closed
	c.mu.Unlock()
	if closed || client == nil {
		return ErrNotConnected
	}
	session, err := client.NewSession()
	if err != nil {
		return fmt.Errorf("sshclient: cannot open verify session: %w", err)
	}
	defer session.Close()
	h := sha256.New()
	var stderr bytes.Buffer
	session.Stdout = h
	session.Stderr = &stderr
	done := make(chan error, 1)
	go func() { done <- session.Run("cat " + shellQuote(remotePath)) }()
	select {
	case <-ctx.Done():
		_ = session.Close()
		return ctx.Err()
	case err := <-done:
		if err != nil {
			return fmt.Errorf("sshclient: readback sha256 for %s failed: %w (%s)", remotePath, err, truncate(stderr.String(), 200))
		}
		got := hex.EncodeToString(h.Sum(nil))
		if !strings.EqualFold(got, wantSHA) {
			return fmt.Errorf("sshclient: sha256 mismatch for %s: got %s want %s", remotePath, truncate(got, 12), truncate(wantSHA, 12))
		}
		return nil
	}
}

// DownloadBytes reads a remote file into memory.
func (c *Client) DownloadBytes(ctx context.Context, remotePath string) ([]byte, error) {
	c.mu.Lock()
	client := c.client
	closed := c.closed
	c.mu.Unlock()
	if closed || client == nil {
		return nil, ErrNotConnected
	}
	session, err := client.NewSession()
	if err != nil {
		return nil, fmt.Errorf("sshclient: cannot open a download session: %w", err)
	}
	defer session.Close()
	var stdout, stderr bytes.Buffer
	session.Stdout = &stdout
	session.Stderr = &stderr
	done := make(chan error, 1)
	go func() { done <- session.Run("cat " + shellQuote(remotePath)) }()
	select {
	case <-ctx.Done():
		_ = session.Close()
		return nil, ctx.Err()
	case err := <-done:
		if err != nil {
			return nil, fmt.Errorf("sshclient: cannot read %s: %w (%s)", remotePath, err, truncate(stderr.String(), 200))
		}
		return stdout.Bytes(), nil
	}
}

// Close tears the session down.
func (c *Client) Close() error {
	if c == nil {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return nil
	}
	c.closed = true
	if c.client == nil {
		return nil
	}
	err := c.client.Close()
	c.client = nil
	return err
}

// ParsePrivateKeyPEM is a thin wrapper so callers (and gomobile bindings) can
// validate a key without touching the filesystem.
func ParsePrivateKeyPEM(pemBytes []byte) (ssh.Signer, error) {
	return ssh.ParsePrivateKey(pemBytes)
}

// PublicKeyFromSigner returns the authorized_keys line for a signer.
func PublicKeyFromSigner(signer ssh.Signer) string {
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey())))
}

// FingerprintFromSigner returns the SHA256 fingerprint for a signer.
func FingerprintFromSigner(signer ssh.Signer) string {
	return ssh.FingerprintSHA256(signer.PublicKey())
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func md5Hex(data []byte) string {
	sum := md5.Sum(data)
	return hex.EncodeToString(sum[:])
}

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func lastNonEmptyLine(s string) string {
	lines := strings.Split(strings.TrimRight(s, "\r\n"), "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		if strings.TrimSpace(lines[i]) != "" {
			return lines[i]
		}
	}
	return ""
}

func firstField(s string) string {
	fields := strings.Fields(s)
	if len(fields) == 0 {
		return ""
	}
	return fields[0]
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}

// marshalSSHString is exposed for tests that build wire-format fixtures.
func marshalSSHString(b []byte) []byte {
	out := make([]byte, 4+len(b))
	binary.BigEndian.PutUint32(out, uint32(len(b)))
	copy(out[4:], b)
	return out
}
