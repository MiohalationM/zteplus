package sshclient

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// testServer is an in-process SSH server that speaks just enough of the
// protocol to exercise the client: public-key auth, exec, and stdin streaming.
type testServer struct {
	t *testing.T

	ln         net.Listener
	hostKey    ssh.Signer
	hostKeys   []ssh.Signer
	authorized map[string]bool

	mu    sync.Mutex
	files map[string][]byte
	// commands maps an exact command string to (stdout, exit code).
	commands map[string]testResult
	// seen records executed commands.
	seen []string
	// allowUsers lists the usernames that may authenticate.
	allowUsers map[string]bool
	// streams records the bytes received via `cat > file`.
	streams map[string][]byte
	// hangCommands makes those commands never return (cancel tests).
	hangCommands map[string]bool
}

type testResult struct {
	stdout string
	stderr string
	code   uint32
}

func newTestServer(t *testing.T, authorized []ssh.PublicKey) *testServer {
	t.Helper()
	hostKey, err := GenerateEd25519Keypair("host")
	if err != nil {
		t.Fatalf("host key: %v", err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	s := &testServer{
		t:            t,
		ln:           ln,
		hostKey:      hostKey.Signer,
		authorized:   map[string]bool{},
		files:        map[string][]byte{},
		commands:     map[string]testResult{},
		allowUsers:   map[string]bool{"root": true, "Z500_w9bZ": true},
		streams:      map[string][]byte{},
		hangCommands: map[string]bool{},
	}
	for _, key := range authorized {
		s.authorized[string(key.Marshal())] = true
	}
	go s.serve()
	t.Cleanup(func() { _ = ln.Close() })
	return s
}

func (s *testServer) addr() (string, int) {
	a := s.ln.Addr().(*net.TCPAddr)
	return a.IP.String(), a.Port
}

func (s *testServer) config() *ssh.ServerConfig {
	cfg := &ssh.ServerConfig{
		PublicKeyCallback: func(meta ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			s.mu.Lock()
			allowedUser := s.allowUsers[meta.User()]
			allowedKey := s.authorized[string(key.Marshal())]
			s.mu.Unlock()
			if !allowedUser {
				return nil, fmt.Errorf("unknown user %q", meta.User())
			}
			if !allowedKey {
				return nil, errors.New("unknown public key")
			}
			return &ssh.Permissions{}, nil
		},
	}
	if len(s.hostKeys) > 0 {
		for _, hk := range s.hostKeys {
			cfg.AddHostKey(hk)
		}
	} else {
		cfg.AddHostKey(s.hostKey)
	}
	return cfg
}

func (s *testServer) serve() {
	for {
		conn, err := s.ln.Accept()
		if err != nil {
			return
		}
		go s.handleConn(conn)
	}
}

func (s *testServer) handleConn(conn net.Conn) {
	defer conn.Close()
	sshConn, chans, reqs, err := ssh.NewServerConn(conn, s.config())
	if err != nil {
		return
	}
	defer sshConn.Close()
	go ssh.DiscardRequests(reqs)
	for newChan := range chans {
		if newChan.ChannelType() != "session" {
			_ = newChan.Reject(ssh.UnknownChannelType, "only sessions")
			continue
		}
		ch, chReqs, err := newChan.Accept()
		if err != nil {
			return
		}
		go s.handleSession(ch, chReqs)
	}
}

func (s *testServer) handleSession(ch ssh.Channel, reqs <-chan *ssh.Request) {
	defer ch.Close()
	for req := range reqs {
		switch req.Type {
		case "exec":
			var payload struct{ Command string }
			if err := ssh.Unmarshal(req.Payload, &payload); err != nil {
				_ = req.Reply(false, nil)
				return
			}
			_ = req.Reply(true, nil)
			code := s.exec(ch, payload.Command)
			status := struct{ Status uint32 }{code}
			_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(&status))
			return
		case "shell":
			_ = req.Reply(true, nil)
			return
		default:
			_ = req.Reply(false, nil)
		}
	}
}

func (s *testServer) exec(ch ssh.Channel, command string) uint32 {
	s.mu.Lock()
	s.seen = append(s.seen, command)
	if s.hangCommands[command] {
		s.mu.Unlock()
		// Never answer: the client must cancel.
		time.Sleep(30 * time.Second)
		return 1
	}
	if res, ok := s.commands[command]; ok {
		s.mu.Unlock()
		if res.stdout != "" {
			_, _ = io.WriteString(ch, res.stdout)
		}
		if res.stderr != "" {
			_, _ = ch.Stderr().Write([]byte(res.stderr))
		}
		return res.code
	}
	// `cat > '<path>'` streams stdin into a file.
	if strings.HasPrefix(command, "cat > ") {
		target := unquote(strings.TrimSpace(strings.TrimPrefix(command, "cat > ")))
		s.mu.Unlock()
		data, err := io.ReadAll(ch)
		if err != nil {
			return 1
		}
		s.mu.Lock()
		s.streams[target] = data
		if strings.HasSuffix(target, ".tmp") {
			s.files[target] = data
		}
		s.mu.Unlock()
		return 0
	}
	// `mkdir -p`, `chmod`, `: >` and `rm -f` succeed silently.
	for _, prefix := range []string{"mkdir -p ", "chmod ", ": > ", "rm -f "} {
		if strings.HasPrefix(command, prefix) {
			s.mu.Unlock()
			return 0
		}
	}
	// `mv '<tmp>' '<path>'`
	if strings.HasPrefix(command, "mv ") {
		args := splitArgs(strings.TrimPrefix(command, "mv "))
		if len(args) == 2 {
			if data, ok := s.files[args[0]]; ok {
				s.files[args[1]] = data
				delete(s.files, args[0])
			}
		}
		s.mu.Unlock()
		return 0
	}
	// sha256sum
	if strings.Contains(command, "sha256sum") {
		for path, data := range s.files {
			if strings.Contains(command, path) {
				sum := sha256.Sum256(data)
				s.mu.Unlock()
				_, _ = io.WriteString(ch, hex.EncodeToString(sum[:])+"  "+path+"\n")
				return 0
			}
		}
		s.mu.Unlock()
		return 1
	}
	// cat
	if strings.HasPrefix(command, "cat ") {
		target := unquote(strings.TrimSpace(strings.TrimPrefix(command, "cat ")))
		data, ok := s.files[target]
		s.mu.Unlock()
		if !ok {
			return 1
		}
		_, _ = ch.Write(data)
		return 0
	}
	s.mu.Unlock()
	return 127
}

func unquote(s string) string {
	return strings.Trim(s, "'")
}

func splitArgs(s string) []string {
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
				out = append(out, unquote(cur.String()))
				cur.Reset()
			}
		default:
			cur.WriteByte(c)
		}
	}
	if cur.Len() > 0 {
		out = append(out, unquote(cur.String()))
	}
	return out
}

func dialTest(t *testing.T, s *testServer, kp *KeyPair) *Client {
	t.Helper()
	host, port := s.addr()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	c, err := Dial(ctx, Config{
		Host:    host,
		Port:    port,
		Signer:  kp.Signer,
		Timeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

func TestGenerateEd25519Keypair(t *testing.T) {
	kp, err := GenerateEd25519Keypair("zteplus-test")
	if err != nil {
		t.Fatalf("GenerateEd25519Keypair: %v", err)
	}
	if !bytes.HasPrefix(kp.PrivateKeyPEM, []byte("-----BEGIN OPENSSH PRIVATE KEY-----")) {
		t.Fatalf("private key is not OpenSSH format: %q", firstLine(kp.PrivateKeyPEM))
	}
	if !bytes.HasSuffix(bytes.TrimSpace(kp.PrivateKeyPEM), []byte("-----END OPENSSH PRIVATE KEY-----")) {
		t.Fatalf("private key has no end marker")
	}
	if !strings.HasPrefix(kp.PublicKeyLine, "ssh-ed25519 AAAA") {
		t.Fatalf("public key line = %q", kp.PublicKeyLine)
	}
	if !strings.HasSuffix(kp.PublicKeyLine, " zteplus-test") {
		t.Fatalf("public key comment missing: %q", kp.PublicKeyLine)
	}
	if !strings.HasPrefix(kp.Fingerprint, "SHA256:") {
		t.Fatalf("fingerprint = %q", kp.Fingerprint)
	}
	// The PEM must parse back to the same public key.
	signer, err := ParsePrivateKeyPEM(kp.PrivateKeyPEM)
	if err != nil {
		t.Fatalf("ParsePrivateKeyPEM: %v", err)
	}
	if FingerprintFromSigner(signer) != kp.Fingerprint {
		t.Fatalf("round-trip fingerprint mismatch")
	}
	if PublicKeyFromSigner(signer) != strings.TrimSpace(strings.TrimSuffix(kp.PublicKeyLine, " zteplus-test")) {
		t.Fatalf("round-trip public key mismatch")
	}
}

func TestGenerateKeypairIsUnique(t *testing.T) {
	a, err := GenerateEd25519Keypair("a")
	if err != nil {
		t.Fatalf("first: %v", err)
	}
	b, err := GenerateEd25519Keypair("b")
	if err != nil {
		t.Fatalf("second: %v", err)
	}
	if a.Fingerprint == b.Fingerprint {
		t.Fatal("two generated keys share a fingerprint")
	}
	if bytes.Equal(a.PrivateKeyPEM, b.PrivateKeyPEM) {
		t.Fatal("two generated keys share private bytes")
	}
}

func TestAuthorizedKeysLine(t *testing.T) {
	kp, err := GenerateEd25519Keypair("with-comment")
	if err != nil {
		t.Fatalf("keygen: %v", err)
	}
	line, err := AuthorizedKeysLine(kp.PublicKeyLine)
	if err != nil {
		t.Fatalf("AuthorizedKeysLine: %v", err)
	}
	if strings.Contains(line, "with-comment") {
		t.Fatalf("authorized_keys line kept the comment: %q", line)
	}
	if _, err := AuthorizedKeysLine("ssh-rsa AAAA"); err == nil {
		t.Fatal("AuthorizedKeysLine accepted a non-ed25519 key")
	}
	if _, err := AuthorizedKeysLine("ssh-ed25519 !!!"); err == nil {
		t.Fatal("AuthorizedKeysLine accepted invalid base64")
	}
}

func TestWriteAndLoadKeyFile(t *testing.T) {
	kp, err := GenerateEd25519Keypair("file-test")
	if err != nil {
		t.Fatalf("keygen: %v", err)
	}
	dir := t.TempDir()
	path := dir + "/keys/ed25519"
	if err := WriteKeyFile(path, kp.PrivateKeyPEM); err != nil {
		t.Fatalf("WriteKeyFile: %v", err)
	}
	signer, err := LoadKeyFile(path)
	if err != nil {
		t.Fatalf("LoadKeyFile: %v", err)
	}
	if FingerprintFromSigner(signer) != kp.Fingerprint {
		t.Fatal("loaded key does not match")
	}
	if err := WriteKeyFile(path, kp.PrivateKeyPEM); err == nil {
		t.Fatal("WriteKeyFile overwrote an existing key")
	}
	if _, err := LoadKeyFile(dir + "/missing"); err == nil {
		t.Fatal("LoadKeyFile accepted a missing file")
	}
}

func TestDialPublicKeyAuth(t *testing.T) {
	kp, err := GenerateEd25519Keypair("auth")
	if err != nil {
		t.Fatalf("keygen: %v", err)
	}
	s := newTestServer(t, []ssh.PublicKey{kp.PublicKey})
	c := dialTest(t, s, kp)
	if c.User() != "Z500_w9bZ" {
		t.Fatalf("first-choice user = %q, want Z500_w9bZ", c.User())
	}
	if !strings.Contains(c.ServerVersion(), "SSH-2.0") {
		t.Fatalf("server version = %q", c.ServerVersion())
	}
}

func TestDialUserFallback(t *testing.T) {
	kp, err := GenerateEd25519Keypair("fallback")
	if err != nil {
		t.Fatalf("keygen: %v", err)
	}
	s := newTestServer(t, []ssh.PublicKey{kp.PublicKey})
	s.mu.Lock()
	s.allowUsers = map[string]bool{"root": true}
	s.mu.Unlock()

	c := dialTest(t, s, kp)
	if c.User() != "root" {
		t.Fatalf("fallback user = %q, want root", c.User())
	}
}

func TestDialWrongKeyRejected(t *testing.T) {
	good, err := GenerateEd25519Keypair("good")
	if err != nil {
		t.Fatalf("keygen: %v", err)
	}
	bad, err := GenerateEd25519Keypair("bad")
	if err != nil {
		t.Fatalf("keygen: %v", err)
	}
	s := newTestServer(t, []ssh.PublicKey{good.PublicKey})
	host, port := s.addr()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_, err = Dial(ctx, Config{Host: host, Port: port, Signer: bad.Signer, Timeout: 3 * time.Second})
	if err == nil {
		t.Fatal("Dial accepted a key the server does not know")
	}
	if !errors.Is(err, ErrAuthFailed) {
		t.Fatalf("error = %v, want ErrAuthFailed", err)
	}
	if strings.Contains(err.Error(), "bad") {
		t.Fatalf("error leaked key material: %v", err)
	}
}

func TestDialRequiresAuth(t *testing.T) {
	s := newTestServer(t, nil)
	host, port := s.addr()
	_, err := Dial(context.Background(), Config{Host: host, Port: port})
	if !errors.Is(err, ErrNoAuth) {
		t.Fatalf("error = %v, want ErrNoAuth", err)
	}
}

func TestDialHonoursContextCancel(t *testing.T) {
	s := newTestServer(t, nil)
	host, port := s.addr()
	kp, _ := GenerateEd25519Keypair("cancel")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := Dial(ctx, Config{Host: host, Port: port, Signer: kp.Signer, Timeout: 2 * time.Second})
	if err == nil {
		t.Fatal("Dial succeeded with an already-cancelled context")
	}
}

func TestHostKeyPinning(t *testing.T) {
	kp, err := GenerateEd25519Keypair("pin")
	if err != nil {
		t.Fatalf("keygen: %v", err)
	}
	s := newTestServer(t, []ssh.PublicKey{kp.PublicKey})
	host, port := s.addr()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// Correct pin.
	good := ssh.FingerprintSHA256(s.hostKey.PublicKey())
	c, err := Dial(ctx, Config{Host: host, Port: port, Signer: kp.Signer, HostKeyFingerprint: good, Timeout: 3 * time.Second})
	if err != nil {
		t.Fatalf("Dial with a correct pin: %v", err)
	}
	_ = c.Close()

	// Wrong pin.
	_, err = Dial(ctx, Config{Host: host, Port: port, Signer: kp.Signer, HostKeyFingerprint: "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", Timeout: 3 * time.Second})
	if err == nil {
		t.Fatal("Dial accepted a wrong host key pin")
	}
	if !errors.Is(err, ErrHostKeyChanged) {
		t.Fatalf("error = %v, want ErrHostKeyChanged", err)
	}
}

func TestHostKeyTOFUCaptureAndSubsequentMismatchRejection(t *testing.T) {
	kp, err := GenerateEd25519Keypair("tofu")
	if err != nil {
		t.Fatalf("keygen: %v", err)
	}
	s1 := newTestServer(t, []ssh.PublicKey{kp.PublicKey})
	host1, port1 := s1.addr()
	wantFP := ssh.FingerprintSHA256(s1.hostKey.PublicKey())

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// 1) First connect without pin captures host key via OnHostKey and Client.HostKeyFingerprint().
	var captured []string
	c, err := Dial(ctx, Config{
		Host:    host1,
		Port:    port1,
		Signer:  kp.Signer,
		Timeout: 3 * time.Second,
		OnHostKey: func(fp string) {
			captured = append(captured, fp)
		},
	})
	if err != nil {
		t.Fatalf("TOFU Dial: %v", err)
	}
	_ = c.Close()
	if c.HostKeyFingerprint() != wantFP {
		t.Fatalf("HostKeyFingerprint = %q, want %q", c.HostKeyFingerprint(), wantFP)
	}
	if len(captured) != 1 || captured[0] != wantFP {
		t.Fatalf("OnHostKey captured = %v, want [%q]", captured, wantFP)
	}

	// 2) Second connect to a different server with the pinned fingerprint fails with ErrHostKeyChanged
	//    and must NOT invoke OnHostKey.
	s2 := newTestServer(t, []ssh.PublicKey{kp.PublicKey})
	host2, port2 := s2.addr()
	mismatchCallbacks := 0
	_, err = Dial(ctx, Config{
		Host:               host2,
		Port:               port2,
		Signer:             kp.Signer,
		HostKeyFingerprint: wantFP,
		Timeout:            3 * time.Second,
		OnHostKey: func(string) {
			mismatchCallbacks++
		},
	})
	if !errors.Is(err, ErrHostKeyChanged) {
		t.Fatalf("Dial against rotated host key = %v, want ErrHostKeyChanged", err)
	}
	if mismatchCallbacks != 0 {
		t.Fatalf("OnHostKey invoked %d times on host key mismatch, want 0", mismatchCallbacks)
	}

	// 3) Failed auth must not invoke OnHostKey either.
	otherKey, err := GenerateEd25519Keypair("unauth")
	if err != nil {
		t.Fatalf("keygen: %v", err)
	}
	unauthCallbacks := 0
	_, err = Dial(ctx, Config{
		Host:    host1,
		Port:    port1,
		Signer:  otherKey.Signer,
		Timeout: 3 * time.Second,
		OnHostKey: func(string) {
			unauthCallbacks++
		},
	})
	if !errors.Is(err, ErrAuthFailed) {
		t.Fatalf("unauth Dial = %v, want ErrAuthFailed", err)
	}
	if unauthCallbacks != 0 {
		t.Fatalf("OnHostKey invoked %d times on auth failure, want 0", unauthCallbacks)
	}
}

func TestRun(t *testing.T) {
	kp, _ := GenerateEd25519Keypair("run")
	s := newTestServer(t, []ssh.PublicKey{kp.PublicKey})
	s.mu.Lock()
	s.commands["id -u"] = testResult{stdout: "0\n"}
	s.commands["false"] = testResult{code: 1}
	s.commands["multi"] = testResult{stdout: "line1\nline2\n", stderr: "warn\n", code: 3}
	s.mu.Unlock()
	c := dialTest(t, s, kp)
	ctx := context.Background()

	out, errOut, code, err := c.Run(ctx, "id -u")
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if out != "0\n" || code != 0 || errOut != "" {
		t.Fatalf("Run(id -u) = (%q, %q, %d)", out, errOut, code)
	}

	_, _, code, err = c.Run(ctx, "false")
	if err != nil {
		t.Fatalf("Run(false): %v", err)
	}
	if code != 1 {
		t.Fatalf("Run(false) code = %d", code)
	}

	out, errOut, code, err = c.Run(ctx, "multi")
	if err != nil {
		t.Fatalf("Run(multi): %v", err)
	}
	if out != "line1\nline2\n" || errOut != "warn\n" || code != 3 {
		t.Fatalf("Run(multi) = (%q, %q, %d)", out, errOut, code)
	}

	if _, err := c.MustRun(ctx, "false"); err == nil {
		t.Fatal("MustRun accepted rc=1")
	}
	if _, err := c.MustRun(ctx, "id -u"); err != nil {
		t.Fatalf("MustRun(id -u): %v", err)
	}
}

func TestRunHonoursContextCancel(t *testing.T) {
	kp, _ := GenerateEd25519Keypair("cancel-run")
	s := newTestServer(t, []ssh.PublicKey{kp.PublicKey})
	s.mu.Lock()
	s.hangCommands["hang"] = true
	s.mu.Unlock()
	c := dialTest(t, s, kp)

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
	if elapsed := time.Since(start); elapsed > 3*time.Second {
		t.Fatalf("Run took %s to cancel", elapsed)
	}
}

func TestUploadBytes(t *testing.T) {
	kp, _ := GenerateEd25519Keypair("upload")
	s := newTestServer(t, []ssh.PublicKey{kp.PublicKey})
	c := dialTest(t, s, kp)

	data := bytes.Repeat([]byte("companion-upload-payload\n"), 256)
	if err := c.UploadBytes(context.Background(), "/Plugin/zteplus/bin/zteplus.xz", data, 0o755); err != nil {
		t.Fatalf("UploadBytes: %v", err)
	}
	s.mu.Lock()
	got := s.files["/Plugin/zteplus/bin/zteplus.xz"]
	tmp := s.files["/Plugin/zteplus/bin/zteplus.xz.tmp"]
	seen := append([]string(nil), s.seen...)
	s.mu.Unlock()
	if !bytes.Equal(got, data) {
		t.Fatalf("stored %d bytes, want %d", len(got), len(data))
	}
	if tmp != nil {
		t.Fatalf("the temporary file was left behind")
	}
	joined := strings.Join(seen, "\n")
	if !strings.Contains(joined, "sha256sum") {
		t.Fatalf("upload did not verify with sha256sum:\n%s", joined)
	}
	if !strings.Contains(joined, "mv ") {
		t.Fatalf("upload did not rename atomically:\n%s", joined)
	}
	if !strings.Contains(joined, "chmod 0755") {
		t.Fatalf("upload did not apply the mode:\n%s", joined)
	}
	// The rename must come after the hash check.
	if strings.Index(joined, "sha256sum") > strings.Index(joined, "mv ") {
		t.Fatalf("upload renamed before verifying:\n%s", joined)
	}
}

func TestUploadBytesDetectsMismatch(t *testing.T) {
	kp, _ := GenerateEd25519Keypair("upload-mismatch")
	s := newTestServer(t, []ssh.PublicKey{kp.PublicKey})
	c := dialTest(t, s, kp)

	// The server will hash whatever it stored; corrupt it after the stream lands
	// by pre-registering a wrong digest for the exact command the client issues.
	data := []byte("payload-that-will-be-corrupted")
	s.mu.Lock()
	s.commands["/lxc/lxclower/bin/busybox sha256sum '/tmp/x.bin.tmp' 2>/dev/null"] =
		testResult{stdout: strings.Repeat("a", 64) + "  /tmp/x.bin.tmp\n"}
	s.mu.Unlock()

	err := c.UploadBytes(context.Background(), "/tmp/x.bin", data, 0)
	if err == nil {
		t.Fatal("UploadBytes accepted a digest mismatch")
	}
	if !strings.Contains(err.Error(), "sha256 mismatch") {
		t.Fatalf("error = %v, want a sha256 mismatch", err)
	}
	s.mu.Lock()
	_, finalExists := s.files["/tmp/x.bin"]
	s.mu.Unlock()
	if finalExists {
		t.Fatal("a mismatched upload was still renamed into place")
	}
}

func TestUploadBytesFallsBackToMD5WhenSHA256Absent(t *testing.T) {
	kp, _ := GenerateEd25519Keypair("upload-md5")
	s := newTestServer(t, []ssh.PublicKey{kp.PublicKey})
	c := dialTest(t, s, kp)

	data := []byte("legacy-busybox-md5-payload")
	tmpPath := "/status/zteplus-lite/bin/test.xz.tmp"
	s.mu.Lock()
	s.commands["/lxc/lxclower/bin/busybox sha256sum '"+tmpPath+"' 2>/dev/null"] = testResult{code: 127}
	s.commands["sha256sum '"+tmpPath+"' 2>/dev/null"] = testResult{code: 127}
	s.commands["command -v sha256sum >/dev/null 2>&1"] = testResult{code: 1}
	s.commands["md5sum '"+tmpPath+"' 2>/dev/null"] = testResult{stdout: md5Hex(data) + "  " + tmpPath + "\n", code: 0}
	s.mu.Unlock()

	if err := c.UploadBytes(context.Background(), "/status/zteplus-lite/bin/test.xz", data, 0o644); err != nil {
		t.Fatalf("UploadBytes md5 fallback: %v", err)
	}
	s.mu.Lock()
	got := s.files["/status/zteplus-lite/bin/test.xz"]
	s.mu.Unlock()
	if !bytes.Equal(got, data) {
		t.Fatalf("stored %q, want %q", got, data)
	}

	// Mismatch must abort and delete .tmp.
	badTmp := "/status/zteplus-lite/bin/bad.xz.tmp"
	s.mu.Lock()
	s.commands["/lxc/lxclower/bin/busybox sha256sum '"+badTmp+"' 2>/dev/null"] = testResult{code: 127}
	s.commands["sha256sum '"+badTmp+"' 2>/dev/null"] = testResult{code: 127}
	s.commands["md5sum '"+badTmp+"' 2>/dev/null"] = testResult{stdout: strings.Repeat("b", 32) + "  " + badTmp + "\n", code: 0}
	s.mu.Unlock()
	err := c.UploadBytes(context.Background(), "/status/zteplus-lite/bin/bad.xz", data, 0o644)
	if err == nil || !strings.Contains(err.Error(), "md5 mismatch") {
		t.Fatalf("expected md5 mismatch error, got %v", err)
	}
	s.mu.Lock()
	_, badExists := s.files["/status/zteplus-lite/bin/bad.xz"]
	s.mu.Unlock()
	if badExists {
		t.Fatal("mismatched md5 upload was renamed into place")
	}
}

func TestUploadBytesDigestErrorsFailClosedWithoutMD5Downgrade(t *testing.T) {
	kp, _ := GenerateEd25519Keypair("upload-fail-closed")
	data := []byte("fail-closed-payload")

	t.Run("busybox_sha256sum_runtime_error", func(t *testing.T) {
		s := newTestServer(t, []ssh.PublicKey{kp.PublicKey})
		c := dialTest(t, s, kp)
		tmp := "/tmp/bb-err.xz.tmp"
		s.mu.Lock()
		s.commands["/lxc/lxclower/bin/busybox sha256sum '"+tmp+"' 2>/dev/null"] = testResult{code: 1}
		s.commands["md5sum '"+tmp+"' 2>/dev/null"] = testResult{stdout: md5Hex(data) + "  " + tmp + "\n", code: 0}
		s.mu.Unlock()
		if err := c.UploadBytes(context.Background(), "/tmp/bb-err.xz", data, 0o644); err == nil || !strings.Contains(err.Error(), "sha256sum failed") {
			t.Fatalf("expected sha256sum failed error, got %v", err)
		}
		s.mu.Lock()
		seen := strings.Join(s.seen, "\n")
		_, exists := s.files["/tmp/bb-err.xz"]
		s.mu.Unlock()
		if strings.Contains(seen, "md5sum") {
			t.Fatalf("must not fall back to md5sum on busybox runtime error:\n%s", seen)
		}
		if exists {
			t.Fatal("file renamed despite sha256sum runtime error")
		}
	})

	t.Run("path_sha256sum_runtime_error", func(t *testing.T) {
		s := newTestServer(t, []ssh.PublicKey{kp.PublicKey})
		c := dialTest(t, s, kp)
		tmp := "/tmp/path-err.xz.tmp"
		s.mu.Lock()
		s.commands["/lxc/lxclower/bin/busybox sha256sum '"+tmp+"' 2>/dev/null"] = testResult{code: 127}
		s.commands["sha256sum '"+tmp+"' 2>/dev/null"] = testResult{code: 1}
		s.commands["md5sum '"+tmp+"' 2>/dev/null"] = testResult{stdout: md5Hex(data) + "  " + tmp + "\n", code: 0}
		s.mu.Unlock()
		if err := c.UploadBytes(context.Background(), "/tmp/path-err.xz", data, 0o644); err == nil || !strings.Contains(err.Error(), "sha256sum failed") {
			t.Fatalf("expected sha256sum failed error, got %v", err)
		}
		s.mu.Lock()
		seen := strings.Join(s.seen, "\n")
		s.mu.Unlock()
		if strings.Contains(seen, "md5sum") {
			t.Fatalf("must not fall back to md5sum on PATH sha256sum runtime error:\n%s", seen)
		}
	})

	t.Run("sha256sum_present_exits_127", func(t *testing.T) {
		s := newTestServer(t, []ssh.PublicKey{kp.PublicKey})
		c := dialTest(t, s, kp)
		tmp := "/tmp/present-127.xz.tmp"
		s.mu.Lock()
		s.commands["/lxc/lxclower/bin/busybox sha256sum '"+tmp+"' 2>/dev/null"] = testResult{code: 127}
		s.commands["sha256sum '"+tmp+"' 2>/dev/null"] = testResult{code: 127}
		s.commands["command -v sha256sum >/dev/null 2>&1"] = testResult{code: 0}
		s.commands["md5sum '"+tmp+"' 2>/dev/null"] = testResult{stdout: md5Hex(data) + "  " + tmp + "\n", code: 0}
		s.mu.Unlock()
		if err := c.UploadBytes(context.Background(), "/tmp/present-127.xz", data, 0o644); err == nil || !strings.Contains(err.Error(), "sha256sum exists") {
			t.Fatalf("expected sha256sum exists error, got %v", err)
		}
		s.mu.Lock()
		seen := strings.Join(s.seen, "\n")
		s.mu.Unlock()
		if strings.Contains(seen, "md5sum") {
			t.Fatalf("must not downgrade to md5sum when command -v sha256sum succeeds:\n%s", seen)
		}
	})

	t.Run("md5sum_nonzero_exit_rejected", func(t *testing.T) {
		s := newTestServer(t, []ssh.PublicKey{kp.PublicKey})
		c := dialTest(t, s, kp)
		tmp := "/tmp/md5-rc.xz.tmp"
		s.mu.Lock()
		s.commands["/lxc/lxclower/bin/busybox sha256sum '"+tmp+"' 2>/dev/null"] = testResult{code: 127}
		s.commands["sha256sum '"+tmp+"' 2>/dev/null"] = testResult{code: 127}
		s.commands["command -v sha256sum >/dev/null 2>&1"] = testResult{code: 1}
		s.commands["md5sum '"+tmp+"' 2>/dev/null"] = testResult{stdout: md5Hex(data) + "  " + tmp + "\n", code: 1}
		s.mu.Unlock()
		if err := c.UploadBytes(context.Background(), "/tmp/md5-rc.xz", data, 0o644); err == nil || !strings.Contains(err.Error(), "md5sum failed") {
			t.Fatalf("expected md5sum failed error, got %v", err)
		}
		s.mu.Lock()
		_, exists := s.files["/tmp/md5-rc.xz"]
		s.mu.Unlock()
		if exists {
			t.Fatal("file renamed despite non-zero md5sum exit code")
		}
	})
}

func TestDownloadBytes(t *testing.T) {
	kp, _ := GenerateEd25519Keypair("download")
	s := newTestServer(t, []ssh.PublicKey{kp.PublicKey})
	data := []byte("config-json-content\n")
	s.mu.Lock()
	s.files["/Plugin/zteplus/config/config.json"] = data
	s.mu.Unlock()
	c := dialTest(t, s, kp)

	got, err := c.DownloadBytes(context.Background(), "/Plugin/zteplus/config/config.json")
	if err != nil {
		t.Fatalf("DownloadBytes: %v", err)
	}
	if !bytes.Equal(got, data) {
		t.Fatalf("downloaded %q, want %q", got, data)
	}
	if _, err := c.DownloadBytes(context.Background(), "/missing"); err == nil {
		t.Fatal("DownloadBytes succeeded for a missing file")
	}
}

func TestRunAfterClose(t *testing.T) {
	kp, _ := GenerateEd25519Keypair("close")
	s := newTestServer(t, []ssh.PublicKey{kp.PublicKey})
	c := dialTest(t, s, kp)
	if err := c.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if _, _, _, err := c.Run(context.Background(), "id"); !errors.Is(err, ErrNotConnected) {
		t.Fatalf("error = %v, want ErrNotConnected", err)
	}
	if err := c.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
	if _, err := c.DownloadBytes(context.Background(), "/x"); !errors.Is(err, ErrNotConnected) {
		t.Fatalf("DownloadBytes after close = %v", err)
	}
}

func TestInvalidBindAddress(t *testing.T) {
	kp, _ := GenerateEd25519Keypair("bind")
	s := newTestServer(t, []ssh.PublicKey{kp.PublicKey})
	host, port := s.addr()
	_, err := Dial(context.Background(), Config{
		Host: host, Port: port, Signer: kp.Signer, BindAddr: "not-an-ip", Timeout: 2 * time.Second,
	})
	if err == nil {
		t.Fatal("Dial accepted an invalid bind address")
	}
}

func TestBindAddressAccepted(t *testing.T) {
	kp, _ := GenerateEd25519Keypair("bind-ok")
	s := newTestServer(t, []ssh.PublicKey{kp.PublicKey})
	host, port := s.addr()
	c, err := Dial(context.Background(), Config{
		Host: host, Port: port, Signer: kp.Signer, BindAddr: "127.0.0.1", Timeout: 3 * time.Second,
	})
	if err != nil {
		t.Fatalf("Dial with a bind address: %v", err)
	}
	_ = c.Close()
}

func firstLine(b []byte) string {
	if i := bytes.IndexByte(b, '\n'); i >= 0 {
		return string(b[:i])
	}
	return string(b)
}

func TestMarshalSSHString(t *testing.T) {
	got := marshalSSHString([]byte("abc"))
	want := []byte{0, 0, 0, 3, 'a', 'b', 'c'}
	if !bytes.Equal(got, want) {
		t.Fatalf("marshalSSHString = % x", got)
	}
}

func newTestServerWithHostKeys(t *testing.T, authorized []ssh.PublicKey, hostKeys ...ssh.Signer) *testServer {
	t.Helper()
	if len(hostKeys) == 0 {
		t.Fatal("hostKeys must not be empty")
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	s := &testServer{
		t:            t,
		ln:           ln,
		hostKey:      hostKeys[0],
		hostKeys:     append([]ssh.Signer(nil), hostKeys...),
		authorized:   map[string]bool{},
		files:        map[string][]byte{},
		commands:     map[string]testResult{},
		allowUsers:   map[string]bool{"root": true, "Z500_w9bZ": true},
		streams:      map[string][]byte{},
		hangCommands: map[string]bool{},
	}
	for _, key := range authorized {
		s.authorized[string(key.Marshal())] = true
	}
	go s.serve()
	t.Cleanup(func() { _ = ln.Close() })
	return s
}

func generateTestRSAHostKey(t *testing.T) ssh.Signer {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa.GenerateKey: %v", err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatalf("ssh.NewSignerFromKey(rsa): %v", err)
	}
	return signer
}

func generateTestECDSAHostKey(t *testing.T) ssh.Signer {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa.GenerateKey: %v", err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatalf("ssh.NewSignerFromKey(ecdsa): %v", err)
	}
	return signer
}

// brokenRSASigner advertises RSA host-key algorithms (rsa-sha2-256, rsa-sha2-512,
// ssh-rsa) via ssh.AlgorithmSigner, but fails immediately if chosen to sign —
// reproducing Dropbear 2022.83's `Failed assertion (rsa.c:164): key != NULL`
// disconnect when only an Ed25519 host key is loaded.
type brokenRSASigner struct {
	pub       ssh.PublicKey
	signCalls atomic.Int32
}

func (b *brokenRSASigner) PublicKey() ssh.PublicKey { return b.pub }

func (b *brokenRSASigner) Sign(_ io.Reader, _ []byte) (*ssh.Signature, error) {
	b.signCalls.Add(1)
	return nil, errors.New("simulated dropbear NULL rsa host key")
}

func (b *brokenRSASigner) SignWithAlgorithm(_ io.Reader, _ []byte, _ string) (*ssh.Signature, error) {
	b.signCalls.Add(1)
	return nil, errors.New("simulated dropbear NULL rsa host key")
}

func TestDialHostKeyAlgorithmsPreferEd25519OverBrokenRSA(t *testing.T) {
	kp, err := GenerateEd25519Keypair("dropbear-compat")
	if err != nil {
		t.Fatalf("keygen: %v", err)
	}
	edHost, err := GenerateEd25519Keypair("host-ed25519")
	if err != nil {
		t.Fatalf("ed25519 host key: %v", err)
	}
	rsaHost := generateTestRSAHostKey(t)
	brokenRSA := &brokenRSASigner{pub: rsaHost.PublicKey()}

	// Register broken RSA first and valid Ed25519 second so the server
	// advertises rsa-sha2-256, rsa-sha2-512, ssh-rsa, ssh-ed25519.
	s := newTestServerWithHostKeys(t, []ssh.PublicKey{kp.PublicKey}, brokenRSA, edHost.Signer)
	host, port := s.addr()
	addr := net.JoinHostPort(host, fmt.Sprintf("%d", port))

	// Sanity-check: default golang.org/x/crypto/ssh without HostKeyAlgorithms
	// picks rsa-sha2-256 over ssh-ed25519 and hits the broken RSA signer.
	rawCfg := &ssh.ClientConfig{
		User:            "root",
		Auth:            []ssh.AuthMethod{ssh.PublicKeys(kp.Signer)},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         3 * time.Second,
	}
	if rawClient, rawErr := ssh.Dial("tcp", addr, rawCfg); rawErr == nil {
		_ = rawClient.Close()
		t.Fatal("expected default x/crypto/ssh HostKeyAlgorithms to fail against broken RSA")
	}
	if brokenRSA.signCalls.Load() == 0 {
		t.Fatal("expected raw x/crypto/ssh dial to select broken RSA signer")
	}

	// Reset counter: sshclient.Dial must negotiate ssh-ed25519 without touching RSA.
	brokenRSA.signCalls.Store(0)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	c, err := Dial(ctx, Config{Host: host, Port: port, Signer: kp.Signer, Timeout: 3 * time.Second})
	if err != nil {
		t.Fatalf("Dial against Dropbear-style broken-RSA + Ed25519 server failed: %v", err)
	}
	defer c.Close()

	if brokenRSA.signCalls.Load() != 0 {
		t.Fatalf("broken RSA signer called %d times, want 0", brokenRSA.signCalls.Load())
	}
	if c.HostKeyFingerprint() != edHost.Fingerprint {
		t.Fatalf("HostKeyFingerprint = %q, want Ed25519 %q", c.HostKeyFingerprint(), edHost.Fingerprint)
	}
}

func TestDialHostKeyAlgorithmsPreferEd25519AndFallbackRSAECDSA(t *testing.T) {
	kp, err := GenerateEd25519Keypair("multi-algo")
	if err != nil {
		t.Fatalf("keygen: %v", err)
	}
	edHost, err := GenerateEd25519Keypair("host-ed25519")
	if err != nil {
		t.Fatalf("ed25519 host key: %v", err)
	}
	rsaHost := generateTestRSAHostKey(t)
	ecdsaHost := generateTestECDSAHostKey(t)
	rsaFP := ssh.FingerprintSHA256(rsaHost.PublicKey())
	ecdsaFP := ssh.FingerprintSHA256(ecdsaHost.PublicKey())

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	t.Run("dual_valid_prefers_ed25519", func(t *testing.T) {
		s := newTestServerWithHostKeys(t, []ssh.PublicKey{kp.PublicKey}, ecdsaHost, rsaHost, edHost.Signer)
		host, port := s.addr()
		c, err := Dial(ctx, Config{Host: host, Port: port, Signer: kp.Signer, Timeout: 3 * time.Second})
		if err != nil {
			t.Fatalf("Dial: %v", err)
		}
		defer c.Close()
		if c.HostKeyFingerprint() != edHost.Fingerprint {
			t.Fatalf("HostKeyFingerprint = %q, want Ed25519 %q", c.HostKeyFingerprint(), edHost.Fingerprint)
		}
	})

	t.Run("rsa_only_fallback", func(t *testing.T) {
		s := newTestServerWithHostKeys(t, []ssh.PublicKey{kp.PublicKey}, rsaHost)
		host, port := s.addr()
		c, err := Dial(ctx, Config{Host: host, Port: port, Signer: kp.Signer, Timeout: 3 * time.Second})
		if err != nil {
			t.Fatalf("Dial RSA-only: %v", err)
		}
		defer c.Close()
		if c.HostKeyFingerprint() != rsaFP {
			t.Fatalf("HostKeyFingerprint = %q, want RSA %q", c.HostKeyFingerprint(), rsaFP)
		}
	})

	t.Run("ecdsa_only_fallback", func(t *testing.T) {
		s := newTestServerWithHostKeys(t, []ssh.PublicKey{kp.PublicKey}, ecdsaHost)
		host, port := s.addr()
		c, err := Dial(ctx, Config{Host: host, Port: port, Signer: kp.Signer, Timeout: 3 * time.Second})
		if err != nil {
			t.Fatalf("Dial ECDSA-only: %v", err)
		}
		defer c.Close()
		if c.HostKeyFingerprint() != ecdsaFP {
			t.Fatalf("HostKeyFingerprint = %q, want ECDSA %q", c.HostKeyFingerprint(), ecdsaFP)
		}
	})
}

func TestDialLegacyPinnedHostKeyFallback(t *testing.T) {
	kp, err := GenerateEd25519Keypair("legacy-pin")
	if err != nil {
		t.Fatalf("keygen: %v", err)
	}
	edHost, err := GenerateEd25519Keypair("host-ed25519")
	if err != nil {
		t.Fatalf("ed25519 host key: %v", err)
	}
	rsaHost := generateTestRSAHostKey(t)
	rsaFP := ssh.FingerprintSHA256(rsaHost.PublicKey())

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	t.Run("pinned_rsa_on_dual_key_server_with_user_fallback", func(t *testing.T) {
		s := newTestServerWithHostKeys(t, []ssh.PublicKey{kp.PublicKey}, rsaHost, edHost.Signer)
		s.mu.Lock()
		s.allowUsers = map[string]bool{"root": true}
		s.mu.Unlock()
		host, port := s.addr()

		var observed []string
		c, err := Dial(ctx, Config{
			Host:               host,
			Port:               port,
			Signer:             kp.Signer,
			HostKeyFingerprint: rsaFP,
			Timeout:            3 * time.Second,
			OnHostKey: func(fp string) {
				observed = append(observed, fp)
			},
		})
		if err != nil {
			t.Fatalf("Dial with legacy pinned RSA fingerprint failed: %v", err)
		}
		defer c.Close()
		if c.User() != "root" {
			t.Fatalf("User = %q, want root", c.User())
		}
		if c.HostKeyFingerprint() != rsaFP {
			t.Fatalf("HostKeyFingerprint = %q, want %q", c.HostKeyFingerprint(), rsaFP)
		}
		if len(observed) != 1 || observed[0] != rsaFP {
			t.Fatalf("OnHostKey = %v, want [%q]", observed, rsaFP)
		}
	})

	t.Run("wrong_pin_on_dual_key_server_still_rejected", func(t *testing.T) {
		s := newTestServerWithHostKeys(t, []ssh.PublicKey{kp.PublicKey}, rsaHost, edHost.Signer)
		host, port := s.addr()
		callbacks := 0
		_, err := Dial(ctx, Config{
			Host:               host,
			Port:               port,
			Signer:             kp.Signer,
			HostKeyFingerprint: "SHA256:BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB",
			Timeout:            3 * time.Second,
			OnHostKey:          func(string) { callbacks++ },
		})
		if !errors.Is(err, ErrHostKeyChanged) {
			t.Fatalf("Dial with wrong pin = %v, want ErrHostKeyChanged", err)
		}
		if callbacks != 0 {
			t.Fatalf("OnHostKey invoked %d times on mismatch, want 0", callbacks)
		}
	})

	t.Run("wrong_pin_on_broken_rsa_server_preserves_host_key_changed", func(t *testing.T) {
		brokenRSA := &brokenRSASigner{pub: rsaHost.PublicKey()}
		s := newTestServerWithHostKeys(t, []ssh.PublicKey{kp.PublicKey}, brokenRSA, edHost.Signer)
		host, port := s.addr()
		_, err := Dial(ctx, Config{
			Host:               host,
			Port:               port,
			Signer:             kp.Signer,
			HostKeyFingerprint: "SHA256:CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC",
			Timeout:            3 * time.Second,
		})
		if !errors.Is(err, ErrHostKeyChanged) {
			t.Fatalf("Dial with wrong pin on broken-RSA server = %v, want ErrHostKeyChanged", err)
		}
	})
}

func TestDialStalledBannerTimesOutPromptly(t *testing.T) {
	kp, err := GenerateEd25519Keypair("stall")
	if err != nil {
		t.Fatalf("keygen: %v", err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			// Hold connection open silently without sending an SSH banner.
			go func(c net.Conn) {
				defer c.Close()
				_, _ = io.Copy(io.Discard, c)
			}(conn)
		}
	}()

	addr := ln.Addr().(*net.TCPAddr)
	start := time.Now()
	_, err = Dial(context.Background(), Config{
		Host:    addr.IP.String(),
		Port:    addr.Port,
		Signer:  kp.Signer,
		Timeout: 150 * time.Millisecond,
	})
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("Dial succeeded against a stalled TCP listener")
	}
	if elapsed >= time.Second {
		t.Fatalf("Dial took %s against stalled banner, want < 1s", elapsed)
	}

	// Confirm the handshake deadline is cleared once established so live sessions outlive Timeout.
	s := newTestServer(t, []ssh.PublicKey{kp.PublicKey})
	s.mu.Lock()
	s.commands["id -u"] = testResult{stdout: "0\n"}
	s.mu.Unlock()
	host, port := s.addr()
	c, err := Dial(context.Background(), Config{
		Host:    host,
		Port:    port,
		Signer:  kp.Signer,
		Timeout: 100 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("Dial healthy server with short Timeout: %v", err)
	}
	defer c.Close()
	time.Sleep(200 * time.Millisecond)
	if out, _, code, err := c.Run(context.Background(), "id -u"); err != nil || code != 0 || out != "0\n" {
		t.Fatalf("session failed after Timeout elapsed: out=%q code=%d err=%v", out, code, err)
	}
}
