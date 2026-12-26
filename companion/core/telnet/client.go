// Package telnet implements a pure-Go RFC 854 Telnet client with the small
// subset the ZTE stock shell needs: option negotiation, a login sequence
// against `root`, and command execution delimited by unique sentinels.
//
// It satisfies workflow.ShellTransport so the higher layers can talk to a
// device that only has plaintext Telnet available.
package telnet

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Telnet protocol bytes (RFC 854).
const (
	IAC  byte = 255
	DONT byte = 254
	DO   byte = 253
	WONT byte = 252
	WILL byte = 251
	SB   byte = 250
	SE   byte = 240

	// OptionEcho and OptionSGA are the only options we negotiate.
	OptionEcho byte = 1
	OptionSGA  byte = 3

	// DefaultPort is the stock LAN Telnet port.
	DefaultPort = 23
	// DefaultUser is the stock LAN Telnet login name.
	DefaultUser = "root"
)

var (
	// ErrAuthFailed reports a rejected login.
	ErrAuthFailed = errors.New("telnet: login rejected")
	// ErrTimeout reports a command that produced no sentinel in time.
	ErrTimeout = errors.New("telnet: command timed out")
	// ErrClosed reports use of a closed connection.
	ErrClosed = errors.New("telnet: connection closed")
	// ErrNotConnected reports Run/Upload before Dial.
	ErrNotConnected = errors.New("telnet: not connected")
)

// Config configures a Telnet session.
type Config struct {
	// Host is the router address.
	Host string
	// Port is the Telnet port (default 23).
	Port int
	// User is the login name (default root).
	User string
	// Password is the login password. Never logged.
	Password string
	// Timeout bounds connect and per-command reads (default 10s).
	Timeout time.Duration
	// DialTimeout bounds only the TCP connect (default = Timeout).
	DialTimeout time.Duration
	// LoginTimeout bounds the whole login exchange (default 20s).
	LoginTimeout time.Duration
}

// Client is a live Telnet session.
type Client struct {
	cfg Config

	mu     sync.Mutex
	conn   net.Conn
	reader *reader
	closed bool
}

// Dial connects and logs in. It never performs any device write by itself.
func Dial(ctx context.Context, cfg Config) (*Client, error) {
	if strings.TrimSpace(cfg.Host) == "" {
		return nil, errors.New("telnet: host must not be empty")
	}
	if cfg.Port == 0 {
		cfg.Port = DefaultPort
	}
	if cfg.User == "" {
		cfg.User = DefaultUser
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 10 * time.Second
	}
	if cfg.DialTimeout <= 0 {
		cfg.DialTimeout = cfg.Timeout
	}
	if cfg.LoginTimeout <= 0 {
		cfg.LoginTimeout = 20 * time.Second
	}

	dialer := &net.Dialer{
		Timeout:   cfg.DialTimeout,
		KeepAlive: 10 * time.Second,
	}
	addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("telnet: cannot connect to %s: %w", addr, err)
	}
	c := &Client{cfg: cfg, conn: conn, reader: newReader(conn)}
	if err := c.login(ctx); err != nil {
		_ = conn.Close()
		return nil, err
	}
	return c, nil
}

var promptRE = regexp.MustCompile(`(?m)(?:^|\n)[^\n]{0,80}[#>$][ \t]*$`)

func (c *Client) login(ctx context.Context) error {
	deadline := time.Now().Add(c.cfg.LoginTimeout)
	// Give the daemon a moment to emit its banner / login prompt.
	if _, err := c.reader.readUntil(ctx, deadline, func(buf []byte) bool {
		return bytes.Contains(bytes.ToLower(buf), []byte("login")) || promptRE.Match(buf)
	}); err != nil && !errors.Is(err, ErrTimeout) {
		return fmt.Errorf("telnet: 等待登录提示失败: %w", err)
	}
	if err := c.send(c.cfg.User + "\r\n"); err != nil {
		return err
	}
	// The device may skip the password prompt for a passwordless root; tolerate
	// both shapes by looking for either marker.
	if _, err := c.reader.readUntil(ctx, deadline, func(buf []byte) bool {
		low := bytes.ToLower(buf)
		return bytes.Contains(low, []byte("password")) || promptRE.Match(buf)
	}); err != nil && !errors.Is(err, ErrTimeout) {
		return fmt.Errorf("telnet: 等待口令提示失败: %w", err)
	}
	if err := c.send(c.cfg.Password + "\r\n"); err != nil {
		return err
	}
	out, err := c.reader.readUntil(ctx, deadline, func(buf []byte) bool {
		low := bytes.ToLower(buf)
		if bytes.Contains(low, []byte("incorrect")) || bytes.Contains(low, []byte("failed")) ||
			bytes.Contains(low, []byte("denied")) || bytes.Contains(low, []byte("invalid")) {
			return true
		}
		return promptRE.Match(buf)
	})
	if err != nil && !errors.Is(err, ErrTimeout) {
		return fmt.Errorf("telnet: 校验口令阶段连接中断: %w", err)
	}
	low := bytes.ToLower(out)
	if bytes.Contains(low, []byte("incorrect")) || bytes.Contains(low, []byte("login failed")) ||
		bytes.Contains(low, []byte("access denied")) || bytes.Contains(low, []byte("invalid password")) {
		return ErrAuthFailed
	}
	if !promptRE.Match(out) && !bytes.Contains(low, []byte("#")) && !bytes.Contains(low, []byte("$")) {
		return fmt.Errorf("%w: no shell prompt after login", ErrAuthFailed)
	}
	return nil
}

func (c *Client) send(s string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed || c.conn == nil {
		return ErrClosed
	}
	_ = c.conn.SetWriteDeadline(time.Now().Add(c.cfg.Timeout))
	_, err := io.WriteString(c.conn, s)
	if err != nil {
		return fmt.Errorf("telnet: write failed: %w", err)
	}
	return nil
}

// Run executes one command and returns its stdout, stderr and exit code.
//
// A unique start/end sentinel plus an exit-status line make the parse immune to
// prompts that echo the command back (the stock shell does echo).
func (c *Client) Run(ctx context.Context, command string) (stdout, stderr string, code int, err error) {
	return c.runWithTimeout(ctx, command, c.cfg.Timeout)
}

// RunWithTimeout executes one command with an explicit minimum timeout bound.
// If timeout is less than the client's configured Timeout, the configured
// Timeout is preserved.
func (c *Client) RunWithTimeout(ctx context.Context, command string, timeout time.Duration) (stdout, stderr string, code int, err error) {
	if timeout < c.cfg.Timeout {
		timeout = c.cfg.Timeout
	}
	return c.runWithTimeout(ctx, command, timeout)
}

func (c *Client) runWithTimeout(ctx context.Context, command string, timeout time.Duration) (string, string, int, error) {
	if timeout <= 0 {
		timeout = c.cfg.Timeout
	}
	token, err := randomToken()
	if err != nil {
		return "", "", 1, err
	}
	startMark := "__ZP_BEGIN_" + token + "__"
	rcMark := "__ZP_RC_" + token + "="

	// Clear any pending prompt noise before writing.
	c.reader.drain()

	// The shell echoes the wrapped command back, so the wrapper must not
	// contain anything that looks like a finished exit-status line. `%d` in the
	// echo never matches the "=" + digits pattern, while the real output does —
	// that is what makes the delimiter unambiguous.
	// POSIX sh forbids "&;" inside `{ ...; }`; omit the trailing semicolon when
	// the command ends with a background operator so detached jobs execute cleanly.
	sep := ";"
	if strings.HasSuffix(strings.TrimSpace(command), "&") {
		sep = ""
	}
	wrapped := fmt.Sprintf(
		"printf '\\n%s\\n'; { %s%s }; printf '\\n%s%%d\\n' \"$?\"\n",
		startMark, command, sep, rcMark,
	)
	if err := c.send(wrapped); err != nil {
		return "", "", 1, err
	}

	deadline := time.Now().Add(timeout)
	buf, err := c.reader.readUntil(ctx, deadline, func(b []byte) bool {
		_, _, ok := findExitStatus(b, rcMark)
		return ok
	})
	if err != nil {
		if errors.Is(err, ErrTimeout) {
			return "", "", 1, fmt.Errorf("%w after %s", ErrTimeout, timeout)
		}
		return "", "", 1, err
	}

	body, code, ok := findExitStatus(buf, rcMark)
	if !ok {
		return "", "", 1, errors.New("telnet: missing exit-status sentinel")
	}
	// Drop the echoed command line (everything up to and including the echoed
	// start marker) and the trailing wrapper fragment.
	if idx := strings.LastIndex(body, startMark); idx >= 0 {
		body = body[idx+len(startMark):]
	}
	if idx := strings.Index(body, "}; printf"); idx >= 0 {
		body = body[:idx]
	}
	return trimOutput(body), "", code, nil
}

// findExitStatus locates the last "<rcMark><digits>" occurrence in buf and
// returns the payload before it plus the parsed exit code.
func findExitStatus(buf []byte, rcMark string) (string, int, bool) {
	text := string(buf)
	idx := strings.LastIndex(text, rcMark)
	if idx < 0 {
		return text, 0, false
	}
	rest := text[idx+len(rcMark):]
	end := 0
	for end < len(rest) {
		ch := rest[end]
		if (ch >= '0' && ch <= '9') || (ch == '-' && end == 0) {
			end++
			continue
		}
		break
	}
	if end == 0 {
		return text, 0, false
	}
	code, convErr := strconv.Atoi(rest[:end])
	if convErr != nil {
		return text, 0, false
	}
	return text[:idx], code, true
}

// trimOutput strips the echoed command line and trailing prompt noise.
func trimOutput(s string) string {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	lines := strings.Split(s, "\n")
	for len(lines) > 0 && strings.TrimSpace(lines[0]) == "" {
		lines = lines[1:]
	}
	for len(lines) > 0 && strings.TrimSpace(lines[len(lines)-1]) == "" {
		lines = lines[:len(lines)-1]
	}
	// Drop a trailing bare prompt line such as "root@BE5100:/# ".
	if len(lines) > 0 && promptRE.MatchString(lines[len(lines)-1]) {
		last := strings.TrimSpace(lines[len(lines)-1])
		if last == "#" || last == "$" || strings.HasSuffix(last, "#") || strings.HasSuffix(last, "$") {
			lines = lines[:len(lines)-1]
		}
	}
	return strings.Join(lines, "\n")
}

// UploadBytes writes data to remotePath using base64 chunks and verifies the
// result with BusyBox sha256sum. Telnet has no file transfer, so this mirrors
// the reference TelnetTransport while using distinct .b64 / .tmp staging files
// and preferring the ROM BusyBox base64 applet (stock BE5100 has no /bin/base64).
func (c *Client) UploadBytes(ctx context.Context, remotePath string, data []byte, perm uint32) error {
	writeTimeout := c.cfg.Timeout
	if writeTimeout < 25*time.Second {
		writeTimeout = 25 * time.Second
	}
	if err := c.mkdirAllWithTimeout(ctx, parentDir(remotePath), writeTimeout); err != nil {
		return err
	}
	tmpB64 := remotePath + ".b64"
	tmpBin := remotePath + ".tmp"
	if _, _, code, err := c.runWithTimeout(ctx, fmt.Sprintf(": > %s", shellQuote(tmpB64)), writeTimeout); err != nil {
		return err
	} else if code != 0 {
		return fmt.Errorf("telnet: cannot create %s (rc=%d)", tmpB64, code)
	}

	cleanupIfAlive := func(err error, paths ...string) {
		if errors.Is(err, ErrTimeout) || errors.Is(err, ErrClosed) {
			return
		}
		var quoted []string
		for _, p := range paths {
			quoted = append(quoted, shellQuote(p))
		}
		_, _, _, _ = c.Run(ctx, "rm -f "+strings.Join(quoted, " "))
	}

	payload := base64.StdEncoding.EncodeToString(data)
	// Keep every shell line comfortably below 1024-byte embedded telnetd line
	// buffers (matching tools/zteplus_setup.py's proven 512-byte chunk size).
	const chunk = 512
	for i := 0; i < len(payload); i += chunk {
		end := i + chunk
		if end > len(payload) {
			end = len(payload)
		}
		cmd := fmt.Sprintf("printf %%s %s >> %s", shellQuote(payload[i:end]), shellQuote(tmpB64))
		if _, _, code, err := c.runWithTimeout(ctx, cmd, writeTimeout); err != nil {
			cleanupIfAlive(err, tmpB64)
			return err
		} else if code != 0 {
			cleanupIfAlive(nil, tmpB64)
			return fmt.Errorf("telnet: base64 chunk write failed (rc=%d)", code)
		}
	}

	decodeTimeout := c.cfg.Timeout
	if decodeTimeout < 30*time.Second {
		decodeTimeout = 30 * time.Second
	}
	decodeCmd := fmt.Sprintf(
		"(/lxc/lxclower/bin/busybox base64 -d %s 2>/dev/null || base64 -d %s) > %s && rm -f %s",
		shellQuote(tmpB64), shellQuote(tmpB64), shellQuote(tmpBin),
		shellQuote(tmpB64),
	)
	if _, _, code, err := c.runWithTimeout(ctx, decodeCmd, decodeTimeout); err != nil {
		cleanupIfAlive(err, tmpB64, tmpBin)
		return err
	} else if code != 0 {
		cleanupIfAlive(nil, tmpB64, tmpBin)
		return fmt.Errorf("telnet: base64 decode failed for %s (rc=%d)", remotePath, code)
	}
	if err := c.VerifySHA256(ctx, tmpBin, data); err != nil {
		cleanupIfAlive(err, tmpBin)
		return err
	}
	if perm != 0 {
		if _, _, code, err := c.runWithTimeout(ctx, fmt.Sprintf("chmod %04o %s", perm, shellQuote(tmpBin)), writeTimeout); err != nil {
			cleanupIfAlive(err, tmpBin)
			return err
		} else if code != 0 {
			cleanupIfAlive(nil, tmpBin)
			return fmt.Errorf("telnet: chmod failed for %s (rc=%d)", remotePath, code)
		}
	}
	if _, _, code, err := c.runWithTimeout(ctx, "mv "+shellQuote(tmpBin)+" "+shellQuote(remotePath), writeTimeout); err != nil {
		cleanupIfAlive(err, tmpBin)
		return err
	} else if code != 0 {
		cleanupIfAlive(nil, tmpBin)
		return fmt.Errorf("telnet: rename failed for %s (rc=%d)", remotePath, code)
	}
	return nil
}

// VerifySHA256 checks the remote file against the local digest.
func (c *Client) VerifySHA256(ctx context.Context, remotePath string, data []byte) error {
	want := sha256Hex(data)
	hashTimeout := c.cfg.Timeout
	if hashTimeout < 30*time.Second {
		hashTimeout = 30 * time.Second
	}
	out, _, code, err := c.runWithTimeout(ctx, fmt.Sprintf(
		"/lxc/lxclower/bin/busybox sha256sum %s 2>/dev/null | /lxc/lxclower/bin/busybox awk '{print $1}'",
		shellQuote(remotePath)), hashTimeout)
	if err != nil {
		return err
	}
	if code != 0 {
		return fmt.Errorf("telnet: cannot hash %s (rc=%d)", remotePath, code)
	}
	got := strings.ToLower(strings.TrimSpace(lastLine(out)))
	// Accept both `sha256sum` and `... | awk '{print $1}'` output shapes: take
	// the first whitespace-separated field of the last non-empty line.
	if fields := strings.Fields(got); len(fields) > 0 {
		got = fields[0]
	}
	if got == "" {
		// Fall back to plain sha256sum for images without the ROM busybox.
		out2, _, code2, err2 := c.Run(ctx, fmt.Sprintf("sha256sum %s 2>/dev/null", shellQuote(remotePath)))
		if err2 != nil {
			return err2
		}
		if code2 != 0 {
			return fmt.Errorf("telnet: cannot hash %s", remotePath)
		}
		got = strings.ToLower(strings.TrimSpace(lastLine(out2)))
		if fields := strings.Fields(got); len(fields) > 0 {
			got = fields[0]
		}
	}
	if got != want {
		return fmt.Errorf("telnet: sha256 mismatch for %s: got %s want %s", remotePath, shortHash(got), shortHash(want))
	}
	return nil
}

// DownloadBytes reads a remote file via base64.
func (c *Client) DownloadBytes(ctx context.Context, remotePath string) ([]byte, error) {
	out, _, code, err := c.Run(ctx, fmt.Sprintf(
		"(/lxc/lxclower/bin/busybox base64 %s 2>/dev/null || base64 %s 2>/dev/null)",
		shellQuote(remotePath), shellQuote(remotePath)))
	if err != nil {
		return nil, err
	}
	if code != 0 {
		return nil, fmt.Errorf("telnet: cannot read %s (rc=%d)", remotePath, code)
	}
	compact := strings.Map(func(r rune) rune {
		switch r {
		case ' ', '\t', '\r', '\n':
			return -1
		}
		return r
	}, out)
	data, err := base64.StdEncoding.DecodeString(compact)
	if err != nil {
		return nil, fmt.Errorf("telnet: base64 decode failed for %s: %w", remotePath, err)
	}
	return data, nil
}

func (c *Client) mkdirAll(ctx context.Context, dir string) error {
	return c.mkdirAllWithTimeout(ctx, dir, c.cfg.Timeout)
}

func (c *Client) mkdirAllWithTimeout(ctx context.Context, dir string, timeout time.Duration) error {
	if dir == "" || dir == "/" || dir == "." {
		return nil
	}
	_, _, code, err := c.runWithTimeout(ctx, fmt.Sprintf("mkdir -p %s", shellQuote(dir)), timeout)
	if err != nil {
		return err
	}
	if code != 0 {
		return fmt.Errorf("telnet: mkdir -p %s failed (rc=%d)", dir, code)
	}
	return nil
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
	if c.conn == nil {
		return nil
	}
	_ = c.conn.SetDeadline(time.Now().Add(500 * time.Millisecond))
	_, _ = io.WriteString(c.conn, "exit\n")
	err := c.conn.Close()
	c.conn = nil
	return err
}

// --- helpers ---------------------------------------------------------------

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func parentDir(p string) string {
	i := strings.LastIndex(p, "/")
	if i <= 0 {
		return ""
	}
	return p[:i]
}

func lastLine(s string) string {
	lines := strings.Split(strings.TrimRight(s, "\r\n"), "\n")
	if len(lines) == 0 {
		return ""
	}
	return lines[len(lines)-1]
}

func shortHash(h string) string {
	if len(h) > 12 {
		return h[:12]
	}
	return h
}

func randomToken() (string, error) {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}
