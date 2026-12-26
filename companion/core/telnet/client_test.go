package telnet

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// mockServer is an offline stand-in for the stock LAN telnetd + BusyBox shell.
type mockServer struct {
	t *testing.T

	mu       sync.Mutex
	ln       net.Listener
	password string
	user     string
	// sendNegotiation makes the server emit IAC sequences before the banner.
	sendNegotiation bool
	// banner replaces the default banner.
	banner string
	// commands maps an exact command line to (stdout, exit code).
	commands map[string]mockResult
	// files holds uploaded bytes keyed by remote path.
	files map[string][]byte
	// seen records every command line the server executed.
	seen []string
	// closeAfterBanner drops the connection immediately (auth timeout test).
	closeAfterBanner bool
	// silent disables all output (timeout test).
	silent bool
	// failAuth rejects any password.
	failAuth bool
	// uploads records the number of base64 chunks written.
	uploadChunks int
	// pendingB64 accumulates base64 text per remote path before decoding.
	pendingB64 map[string]string
	// hang makes the shell ignore the next command (timeout/cancel tests).
	hang atomic.Bool
}

type mockResult struct {
	stdout string
	code   int
}

func newMockServer(t *testing.T) *mockServer {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	s := &mockServer{
		t:          t,
		ln:         ln,
		password:   "Telnet-PW-1",
		user:       "root",
		banner:     "",
		commands:   map[string]mockResult{},
		files:      map[string][]byte{},
		pendingB64: map[string]string{},
	}
	go s.serve()
	t.Cleanup(func() { _ = ln.Close() })
	return s
}

func (s *mockServer) addr() (string, int) {
	a := s.ln.Addr().(*net.TCPAddr)
	return a.IP.String(), a.Port
}

func (s *mockServer) serve() {
	for {
		conn, err := s.ln.Accept()
		if err != nil {
			return
		}
		go s.handle(conn)
	}
}

var (
	mockBeginRE = regexp.MustCompile(`__ZP_BEGIN_([0-9a-f]+)__`)
)

func (s *mockServer) handle(conn net.Conn) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(30 * time.Second))

	s.mu.Lock()
	sendNegotiation := s.sendNegotiation
	silent := s.silent
	banner := s.banner
	closeAfterBanner := s.closeAfterBanner
	password := s.password
	user := s.user
	failAuth := s.failAuth
	s.mu.Unlock()

	if sendNegotiation {
		_, _ = conn.Write([]byte{IAC, WILL, OptionEcho, IAC, WILL, OptionSGA, IAC, DO, OptionSGA})
		// Refuse an option we do not implement so the client must answer DONT.
		_, _ = conn.Write([]byte{IAC, WILL, 24})
		// Consume the full 12-byte reply block (4x 3-byte answers) so no
		// negotiation bytes are mistaken for the login line.
		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		got := 0
		buf := make([]byte, 32)
		for got < 12 {
			n, err := conn.Read(buf)
			if err != nil {
				break
			}
			got += n
		}
		_ = conn.SetReadDeadline(time.Now().Add(30 * time.Second))
	}
	if silent {
		// Read and discard until the client gives up.
		buf := make([]byte, 4096)
		for {
			if _, err := conn.Read(buf); err != nil {
				return
			}
		}
	}
	if banner == "" {
		banner = "\r\nBE5100 login: "
	}
	_, _ = conn.Write([]byte(banner))
	if closeAfterBanner {
		return
	}

	reader := bufio.NewReader(conn)
	line, err := readLine(reader)
	if err != nil {
		return
	}
	if line != user {
		_, _ = conn.Write([]byte("\r\nLogin incorrect\r\nBE5100 login: "))
		return
	}
	_, _ = conn.Write([]byte("\r\nPassword: "))
	line, err = readLine(reader)
	if err != nil {
		return
	}
	if failAuth || line != password {
		_, _ = conn.Write([]byte("\r\nLogin incorrect\r\nBE5100 login: "))
		return
	}
	_, _ = conn.Write([]byte("\r\n# "))

	for {
		line, err := readLine(reader)
		if err != nil {
			return
		}
		if strings.TrimSpace(line) == "exit" {
			return
		}
		if !strings.Contains(line, "__ZP_BEGIN_") {
			continue
		}
		if s.hang.Load() {
			continue
		}
		s.mu.Lock()
		s.seen = append(s.seen, line)
		s.mu.Unlock()

		begin := mockBeginRE.FindStringSubmatch(line)
		if begin == nil {
			continue
		}
		token := begin[1]
		inner := line[strings.Index(line, begin[0])+len(begin[0]):]
		// The wrapper is `...; { <command>; }; printf ...` (or `{ <command> }` for trailing `&`).
		if start := strings.Index(inner, "{ "); start >= 0 {
			inner = inner[start+2:]
			if end := strings.Index(inner, "; }; printf"); end >= 0 {
				inner = inner[:end]
			} else if end := strings.Index(inner, " }; printf"); end >= 0 {
				inner = inner[:end]
			}
		}
		inner = strings.TrimSpace(inner)
		stdout, code := s.execute(inner)

		var out bytes.Buffer
		fmt.Fprintf(&out, "\r\n__ZP_BEGIN_%s__\r\n", token)
		if stdout != "" {
			out.WriteString(strings.ReplaceAll(stdout, "\n", "\r\n"))
			out.WriteString("\r\n")
		}
		fmt.Fprintf(&out, "\r\n__ZP_RC_%s=%d\r\n", token, code)
		_, _ = conn.Write(out.Bytes())
	}
}

func readLine(r *bufio.Reader) (string, error) {
	line, err := r.ReadString('\n')
	if err != nil {
		return "", err
	}
	return strings.TrimRight(line, "\r\n"), nil
}

func (s *mockServer) execute(cmd string) (string, int) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if res, ok := s.commands[cmd]; ok {
		return res.stdout, res.code
	}

	// sha256sum support for uploaded files.
	if strings.Contains(cmd, "sha256sum") {
		for path, data := range s.files {
			if strings.Contains(cmd, shellQuote(path)) {
				sum := sha256.Sum256(data)
				return hex.EncodeToString(sum[:]) + "  " + path, 0
			}
		}
		return "", 1
	}

	if strings.Contains(cmd, "base64 -d") {
		_, target, ok := strings.Cut(cmd, ") > ")
		if !ok {
			return "", 1
		}
		path := strings.Trim(strings.Fields(target)[0], "'")
		b64Path := strings.TrimSuffix(path, ".tmp") + ".b64"
		if !strings.HasSuffix(path, ".tmp") || !strings.Contains(cmd, shellQuote(b64Path)) {
			return "", 1
		}
		text, ok := s.pendingB64[b64Path]
		if !ok {
			return "", 1
		}
		decoded, err := base64.StdEncoding.DecodeString(text)
		if err != nil {
			return "", 1
		}
		s.files[path] = decoded
		delete(s.pendingB64, b64Path)
		return "", 0
	}

	// printf %s '<b64>' >> '<tmp>'
	if strings.HasPrefix(cmd, "printf %s ") {
		rest := strings.TrimPrefix(cmd, "printf %s ")
		args := splitShellArgs(rest)
		if len(args) < 3 {
			return "", 1
		}
		quoted, target := args[0], strings.Trim(args[len(args)-1], "'")
		if target == "" {
			return "", 1
		}
		payload, err := unquoteShell(quoted)
		if err != nil {
			return "", 1
		}
		// Chunks are base64 slices of one stream: append the text and decode at
		// the end, exactly like the device's `base64 -d` step does.
		s.pendingB64[target] += payload
		s.uploadChunks++
		return "", 0
	}

	// : > '<tmp>'
	if strings.HasPrefix(cmd, ": > ") {
		path := strings.Trim(strings.TrimSpace(strings.TrimPrefix(cmd, ": > ")), "'")
		s.files[path] = nil
		s.pendingB64[path] = ""
		return "", 0
	}

	if strings.HasPrefix(cmd, "mkdir -p ") {
		return "", 0
	}
	if strings.HasPrefix(cmd, "chmod ") {
		return "", 0
	}

	if strings.HasPrefix(cmd, "mv ") {
		args := splitShellArgs(cmd)
		if len(args) != 3 {
			return "", 1
		}
		src, dst := strings.Trim(args[1], "'"), strings.Trim(args[2], "'")
		data, ok := s.files[src]
		if !ok {
			return "", 1
		}
		s.files[dst] = data
		delete(s.files, src)
		return "", 0
	}
	if strings.HasPrefix(cmd, "rm -f ") {
		for _, path := range splitShellArgs(cmd)[2:] {
			delete(s.files, strings.Trim(path, "'"))
		}
		return "", 0
	}
	// base64 <path> for downloads.
	if strings.Contains(cmd, "base64 ") && !strings.Contains(cmd, "base64 -d") {
		for path, data := range s.files {
			if strings.Contains(cmd, shellQuote(path)) || strings.Contains(cmd, path) {
				return base64.StdEncoding.EncodeToString(data), 0
			}
		}
		return "", 1
	}
	return "", 127
}

func unquoteShell(s string) (string, error) {
	s = strings.TrimSpace(s)
	if len(s) < 2 || s[0] != '\'' || s[len(s)-1] != '\'' {
		return "", errors.New("not single quoted")
	}
	inner := s[1 : len(s)-1]
	return strings.ReplaceAll(inner, `'\''`, "'"), nil
}

func splitShellArgs(s string) []string {
	var out []string
	var cur strings.Builder
	inQuote := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '\'':
			inQuote = !inQuote
			cur.WriteByte(c)
		case c == ' ' && !inQuote:
			if cur.Len() > 0 {
				out = append(out, cur.String())
				cur.Reset()
			}
		default:
			cur.WriteByte(c)
		}
	}
	if cur.Len() > 0 {
		out = append(out, cur.String())
	}
	return out
}

func dialMock(t *testing.T, s *mockServer) *Client {
	t.Helper()
	host, port := s.addr()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	c, err := Dial(ctx, Config{
		Host:         host,
		Port:         port,
		Password:     s.password,
		Timeout:      3 * time.Second,
		LoginTimeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

func TestDialLoginSuccess(t *testing.T) {
	s := newMockServer(t)
	c := dialMock(t, s)
	if c == nil {
		t.Fatal("nil client")
	}
}

func TestDialLoginFailure(t *testing.T) {
	s := newMockServer(t)
	s.mu.Lock()
	s.failAuth = true
	s.mu.Unlock()
	host, port := s.addr()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_, err := Dial(ctx, Config{
		Host: host, Port: port, Password: "wrong", Timeout: 2 * time.Second, LoginTimeout: 4 * time.Second,
	})
	if err == nil {
		t.Fatal("Dial accepted a wrong password")
	}
	if !errors.Is(err, ErrAuthFailed) {
		t.Fatalf("error = %v, want ErrAuthFailed", err)
	}
	if strings.Contains(err.Error(), "wrong") {
		t.Fatalf("error leaked the password: %v", err)
	}
}

func TestDialConnectionRefused(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, err = Dial(ctx, Config{Host: "127.0.0.1", Port: port, Password: "x", Timeout: time.Second})
	if err == nil {
		t.Fatal("Dial succeeded against a closed port")
	}
}

func TestDialHonoursContextCancel(t *testing.T) {
	s := newMockServer(t)
	s.mu.Lock()
	s.silent = true
	s.mu.Unlock()
	host, port := s.addr()
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err := Dial(ctx, Config{Host: host, Port: port, Password: "x", Timeout: 5 * time.Second, LoginTimeout: 5 * time.Second})
	if err == nil {
		t.Fatal("Dial succeeded against a silent server")
	}
	if elapsed := time.Since(start); elapsed > 3*time.Second {
		t.Fatalf("Dial took %s to honour cancellation", elapsed)
	}
}

func TestRunCapturesOutputAndExitCode(t *testing.T) {
	s := newMockServer(t)
	s.commands["echo hello"] = mockResult{stdout: "hello", code: 0}
	s.commands["false"] = mockResult{stdout: "", code: 1}
	s.commands["printf multi\\nline"] = mockResult{stdout: "multi\nline", code: 0}
	c := dialMock(t, s)
	ctx := context.Background()

	out, _, code, err := c.Run(ctx, "echo hello")
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if out != "hello" || code != 0 {
		t.Fatalf("Run(echo hello) = (%q, %d)", out, code)
	}

	_, _, code, err = c.Run(ctx, "false")
	if err != nil {
		t.Fatalf("Run(false): %v", err)
	}
	if code != 1 {
		t.Fatalf("Run(false) code = %d, want 1", code)
	}

	out, _, code, err = c.Run(ctx, "printf multi\\nline")
	if err != nil {
		t.Fatalf("Run(multi): %v", err)
	}
	if out != "multi\nline" {
		t.Fatalf("multi-line output = %q", out)
	}
	if code != 0 {
		t.Fatalf("multi-line code = %d", code)
	}
}

func TestRunParsesExitCodes(t *testing.T) {
	s := newMockServer(t)
	c := dialMock(t, s)
	ctx := context.Background()
	for _, want := range []int{0, 1, 2, 42, 127, 255} {
		s.mu.Lock()
		s.commands[fmt.Sprintf("exit %d", want)] = mockResult{stdout: "", code: want}
		s.mu.Unlock()
		_, _, code, err := c.Run(ctx, fmt.Sprintf("exit %d", want))
		if err != nil {
			t.Fatalf("Run(exit %d): %v", want, err)
		}
		if code != want {
			t.Fatalf("exit code = %d, want %d", code, want)
		}
	}
}

func TestRunTimeout(t *testing.T) {
	s := newMockServer(t)
	c := dialMock(t, s)
	// Make the shell go silent for the next command by pausing the handler.
	s.mu.Lock()
	s.commands["hang"] = mockResult{stdout: "", code: 0}
	s.mu.Unlock()
	s.hang.Store(true)
	defer s.hang.Store(false)

	ctx := context.Background()
	start := time.Now()
	_, _, _, err := c.Run(ctx, "hang")
	if err == nil {
		t.Fatal("Run did not time out")
	}
	if !errors.Is(err, ErrTimeout) {
		t.Fatalf("error = %v, want ErrTimeout", err)
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("timeout took %s", elapsed)
	}
}

func TestRunHonoursContextCancel(t *testing.T) {
	s := newMockServer(t)
	c := dialMock(t, s)
	s.hang.Store(true)
	defer s.hang.Store(false)
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(100 * time.Millisecond)
		cancel()
	}()
	start := time.Now()
	_, _, _, err := c.Run(ctx, "hang")
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("error = %v, want context.Canceled", err)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("Run took %s to honour cancellation", elapsed)
	}
}

func TestIACNegotiation(t *testing.T) {
	s := newMockServer(t)
	s.mu.Lock()
	s.sendNegotiation = true
	s.mu.Unlock()
	s.commands["id -u"] = mockResult{stdout: "0", code: 0}
	c := dialMock(t, s)

	out, _, code, err := c.Run(context.Background(), "id -u")
	if err != nil {
		t.Fatalf("Run after negotiation: %v", err)
	}
	if out != "0" || code != 0 {
		t.Fatalf("Run = (%q, %d)", out, code)
	}
}

func TestParserHandlesSplitSequences(t *testing.T) {
	var p parser
	// Feed a WILL ECHO sequence one byte at a time.
	for _, b := range []byte{IAC, WILL, OptionEcho} {
		p.feed([]byte{b})
	}
	if got := p.takeReplies(); !bytes.Equal(got, []byte{IAC, DO, OptionEcho}) {
		t.Fatalf("reply = % x, want IAC DO ECHO", got)
	}
	// A Telnet client must refuse DO ECHO (WONT ECHO), never offer to echo server output.
	p.feed([]byte{IAC, DO, OptionEcho})
	if got := p.takeReplies(); !bytes.Equal(got, []byte{IAC, WONT, OptionEcho}) {
		t.Fatalf("DO ECHO reply = % x, want IAC WONT ECHO", got)
	}
	p.feed([]byte("abc"))
	if got := string(p.take()); got != "abc" {
		t.Fatalf("payload = %q", got)
	}
}

func TestParserRefusesUnknownOptions(t *testing.T) {
	var p parser
	p.feed([]byte{IAC, WILL, 24})
	if got := p.takeReplies(); !bytes.Equal(got, []byte{IAC, DONT, 24}) {
		t.Fatalf("reply = % x, want IAC DONT 24", got)
	}
	p.feed([]byte{IAC, DO, 31})
	if got := p.takeReplies(); !bytes.Equal(got, []byte{IAC, WONT, 31}) {
		t.Fatalf("reply = % x, want IAC WONT 31", got)
	}
}

func TestParserSkipsSubnegotiation(t *testing.T) {
	var p parser
	p.feed([]byte{IAC, SB, 24, 1, 2, 3, IAC, SE})
	p.feed([]byte("ok"))
	if got := string(p.take()); got != "ok" {
		t.Fatalf("payload = %q, want ok", got)
	}
}

func TestParserHandlesEscapedIAC(t *testing.T) {
	var p parser
	p.feed([]byte{IAC, IAC, 'x'})
	if got := p.take(); !bytes.Equal(got, []byte{IAC, 'x'}) {
		t.Fatalf("payload = % x", got)
	}
}

func TestUploadBytesVerifiesSHA256(t *testing.T) {
	s := newMockServer(t)
	c := dialMock(t, s)
	data := bytes.Repeat([]byte("zteplus-companion\n"), 400)
	if err := c.UploadBytes(context.Background(), "/tmp/upload.bin", data, 0o600); err != nil {
		t.Fatalf("UploadBytes: %v", err)
	}
	s.mu.Lock()
	got := s.files["/tmp/upload.bin"]
	chunks := s.uploadChunks
	s.mu.Unlock()
	if !bytes.Equal(got, data) {
		t.Fatalf("uploaded %d bytes, want %d", len(got), len(data))
	}
	if chunks < 2 {
		t.Fatalf("expected chunked uploads, got %d chunk(s)", chunks)
	}
}

func TestUploadBytesPreservesLiveFileOnFailure(t *testing.T) {
	for _, tc := range []struct{ want, cmd string }{
		{"sha256", "printf %s 'cGF5bG9hZA==' >> '/tmp/x.bin.b64'"},
		{"chmod", "chmod 0600 '/tmp/x.bin.tmp'"},
		{"rename", "mv '/tmp/x.bin.tmp' '/tmp/x.bin'"},
	} {
		t.Run(tc.want, func(t *testing.T) {
			s := newMockServer(t)
			s.files["/tmp/x.bin"] = []byte("live")
			// A successful but dropped chunk simulates corruption before verification.
			if tc.want == "sha256" {
				s.commands[tc.cmd] = mockResult{}
			} else {
				s.commands[tc.cmd] = mockResult{code: 1}
			}
			c := dialMock(t, s)
			err := c.UploadBytes(context.Background(), "/tmp/x.bin", []byte("payload"), 0600)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("want %s failure, got %v", tc.want, err)
			}
			s.mu.Lock()
			defer s.mu.Unlock()
			if string(s.files["/tmp/x.bin"]) != "live" {
				t.Fatal("live file changed")
			}
			if _, ok := s.files["/tmp/x.bin.tmp"]; ok {
				t.Fatal("staging file left behind")
			}
		})
	}
}

func TestDownloadBytes(t *testing.T) {
	s := newMockServer(t)
	data := []byte("config-payload-\x00\x01\x02")
	s.mu.Lock()
	s.files["/Plugin/zteplus/config/config.json"] = data
	s.mu.Unlock()
	c := dialMock(t, s)
	got, err := c.DownloadBytes(context.Background(), "/Plugin/zteplus/config/config.json")
	if err != nil {
		t.Fatalf("DownloadBytes: %v", err)
	}
	if !bytes.Equal(got, data) {
		t.Fatalf("downloaded %q, want %q", got, data)
	}
}

func TestDownloadBytesMissingFile(t *testing.T) {
	s := newMockServer(t)
	c := dialMock(t, s)
	if _, err := c.DownloadBytes(context.Background(), "/nope"); err == nil {
		t.Fatal("DownloadBytes succeeded for a missing file")
	}
}

func TestRunAfterClose(t *testing.T) {
	s := newMockServer(t)
	c := dialMock(t, s)
	if err := c.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if _, _, _, err := c.Run(context.Background(), "id"); !errors.Is(err, ErrClosed) {
		t.Fatalf("error = %v, want ErrClosed", err)
	}
	if err := c.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
}

func TestTrimOutputStripsPromptAndEcho(t *testing.T) {
	cases := map[string]string{
		"\nhello\n":         "hello",
		"hello\r\n":         "hello",
		"\nroot@BE5100:/# ": "",
		"a\nb\n\n":          "a\nb",
		"":                  "",
	}
	for in, want := range cases {
		if got := trimOutput(in); got != want {
			t.Errorf("trimOutput(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestShellQuote(t *testing.T) {
	if got := shellQuote("a b"); got != "'a b'" {
		t.Fatalf("shellQuote = %q", got)
	}
	if got := shellQuote("it's"); got != `'it'\''s'` {
		t.Fatalf("shellQuote(apostrophe) = %q", got)
	}
}

func TestParentDir(t *testing.T) {
	cases := map[string]string{
		"/Plugin/zteplus/config/config.json": "/Plugin/zteplus/config",
		"/file":                              "",
		"file":                               "",
		"/":                                  "",
	}
	for in, want := range cases {
		if got := parentDir(in); got != want {
			t.Errorf("parentDir(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestSentinelExtractionIgnoresEcho(t *testing.T) {
	// The device echoes the whole wrapped command; the parser must still find
	// the last, fully expanded exit-status line.
	echo := "\n__ZP_BEGIN_abc__\nprintf '__ZP_RC_abc__=%d\n' \"$?\"\n__ZP_BEGIN_abc__\nreal-output\n\n__ZP_RC_abc=0\n"
	body, code, ok := findExitStatus([]byte(echo), "__ZP_RC_abc=")
	if !ok {
		t.Fatal("findExitStatus did not find the status line")
	}
	if code != 0 {
		t.Fatalf("code = %d", code)
	}
	if !strings.Contains(body, "real-output") {
		t.Fatalf("extracted body = %q", body)
	}
	if strings.Contains(body, "__ZP_RC_abc=0") {
		t.Fatalf("body still contains the status line")
	}
	// An unexpanded template must not be mistaken for a status line.
	if _, _, ok := findExitStatus([]byte("printf '__ZP_RC_abc__=%d\\n'"), "__ZP_RC_abc="); ok {
		t.Fatal("findExitStatus accepted the unexpanded template")
	}
}

func TestFindExitStatusNegative(t *testing.T) {
	_, code, ok := findExitStatus([]byte("__ZP_RC_ff=-3\n"), "__ZP_RC_ff=")
	if !ok || code != -3 {
		t.Fatalf("code=%d ok=%v", code, ok)
	}
	if _, _, ok := findExitStatus([]byte("no marker here"), "__ZP_RC_ff="); ok {
		t.Fatal("findExitStatus matched a missing marker")
	}
}

func TestRandomTokenUnique(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 64; i++ {
		tok, err := randomToken()
		if err != nil {
			t.Fatalf("randomToken: %v", err)
		}
		if len(tok) != 16 {
			t.Fatalf("token length = %d", len(tok))
		}
		if seen[tok] {
			t.Fatalf("duplicate token %q", tok)
		}
		seen[tok] = true
		if _, err := strconv.ParseUint(tok, 16, 64); err != nil {
			t.Fatalf("token is not hex: %q", tok)
		}
	}
}

func TestRunBackgroundCommandOmitsIllegalAmpSemicolon(t *testing.T) {
	srv := newMockServer(t)
	bgCmd := "setsid /bin/sh -c 'sleep 1' >/dev/null 2>&1 &"
	srv.mu.Lock()
	srv.commands[bgCmd] = mockResult{code: 0}
	srv.mu.Unlock()
	c := dialMock(t, srv)

	_, _, code, err := c.Run(context.Background(), bgCmd)
	if err != nil || code != 0 {
		t.Fatalf("Run background cmd: code=%d err=%v", code, err)
	}
	srv.mu.Lock()
	seen := append([]string(nil), srv.seen...)
	srv.mu.Unlock()
	if len(seen) == 0 {
		t.Fatal("mock server saw no commands")
	}
	if strings.Contains(seen[0], "&;") {
		t.Fatalf("wrapped command contains illegal POSIX '&;' syntax: %q", seen[0])
	}
}

func TestRunWithTimeoutPreservesConfiguredMinimum(t *testing.T) {
	srv := newMockServer(t)
	srv.mu.Lock()
	srv.commands["echo fast"] = mockResult{stdout: "fast", code: 0}
	srv.mu.Unlock()
	host, port := srv.addr()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	c, err := Dial(ctx, Config{
		Host:         host,
		Port:         port,
		Password:     srv.password,
		Timeout:      400 * time.Millisecond,
		LoginTimeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	t.Cleanup(func() { _ = c.Close() })

	out, _, code, err := c.RunWithTimeout(context.Background(), "echo fast", 25*time.Second)
	if err != nil || code != 0 || out != "fast" {
		t.Fatalf("RunWithTimeout = (%q, %d, %v), want (fast, 0, nil)", out, code, err)
	}

	// Passing a smaller timeout than c.cfg.Timeout must NOT shorten the client's configured bound.
	srv.hang.Store(true)
	defer srv.hang.Store(false)
	start := time.Now()
	_, _, _, err = c.RunWithTimeout(context.Background(), "hang", 50*time.Millisecond)
	elapsed := time.Since(start)
	if !errors.Is(err, ErrTimeout) {
		t.Fatalf("RunWithTimeout(hang) err = %v, want ErrTimeout", err)
	}
	if elapsed < 300*time.Millisecond {
		t.Fatalf("RunWithTimeout shortened configured 400ms timeout to %s", elapsed)
	}
}
