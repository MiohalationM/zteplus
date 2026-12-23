package webclient

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeRouter is a deterministic stand-in for the stock ZTE admin server.
type fakeRouter struct {
	t *testing.T

	mu sync.Mutex
	// password is the plaintext admin password.
	password string
	// logintoken is the per-session salt handed to the client.
	logintoken string
	// sessionToken is issued on the login token call.
	sessionToken string
	// issuedToken is the token returned by login_entry.
	issuedToken string
	// cookies are set on the first GET.
	cookies map[string]string

	// configBlob is what do_download_usercfg returns.
	configBlob []byte
	// uploadBody records the last do_restore_usrcfg payload.
	uploadBody []byte
	// restoreErrorID is what do_restore_usrcfg reports.
	restoreErrorID int
	// restoreRaw, when set, is returned verbatim by do_restore_usrcfg.
	restoreRaw string
	// downloadRaw, when set, is returned verbatim by do_download_usercfg.
	downloadRaw []byte
	// requireToken makes every POST fail without a matching sessToken.
	requireToken bool

	// requests records method+path for assertions.
	requests []string
	// prepareTags records which preparation tags were hit.
	prepareTags []string
	// loginPasswordSeen is the digest the client sent.
	loginPasswordSeen string
	// loginUsernameSeen is the Username field.
	loginUsernameSeen string
	// cookieSeen is the Cookie header sent on the login POST.
	cookieSeen string
	// originSeen is the Origin header sent on the login POST.
	originSeen string
}

func newFakeRouter(t *testing.T, password string) *fakeRouter {
	t.Helper()
	return &fakeRouter{
		t:            t,
		password:     password,
		logintoken:   "salt-abc-123",
		sessionToken: "session-token-1",
		issuedToken:  "issued-token-2",
		cookies:      map[string]string{"SESSIONID": "cookie-xyz"},
		configBlob:   append([]byte{0x01, 0x02, 0x03, 0x04, 0x00, 0x00, 0x00, 0x04}, bytes.Repeat([]byte{0x11}, 64)...),
	}
}

func (f *fakeRouter) record(r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.requests = append(f.requests, r.Method+" "+r.URL.RequestURI())
}

func (f *fakeRouter) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.record(r)
	q := r.URL.Query()
	kind, tag := q.Get("_type"), q.Get("_tag")

	switch {
	case r.Method == http.MethodGet && tag == "login_token_json":
		if c, ok := f.cookies["SESSIONID"]; ok {
			http.SetCookie(w, &http.Cookie{Name: "SESSIONID", Value: c, Path: "/"})
		}
		w.Header().Set("x-xsrf-token", f.sessionToken)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"_sessionToken": f.sessionToken,
			"logintoken":    f.logintoken,
		})

	case r.Method == http.MethodGet && r.URL.Path == "/" && r.URL.RawQuery == "":
		for name, value := range f.cookies {
			http.SetCookie(w, &http.Cookie{Name: name, Value: value, Path: "/"})
		}
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte("<html>login</html>"))

	case r.Method == http.MethodPost && tag == "login_entry":
		body, _ := io.ReadAll(r.Body)
		form, _ := url.ParseQuery(string(body))
		f.mu.Lock()
		f.loginUsernameSeen = form.Get("Username")
		f.loginPasswordSeen = form.Get("Password")
		f.cookieSeen = r.Header.Get("Cookie")
		f.originSeen = r.Header.Get("Origin")
		f.mu.Unlock()
		if form.Get("action") != "login" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		want := sha256.Sum256([]byte(f.password + f.logintoken))
		if form.Get("Password") != hex.EncodeToString(want[:]) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"loginErrMsg":"bad password","login_need_refresh":false}`))
			return
		}
		if f.requireToken && form.Get("sessToken") != f.sessionToken {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"loginErrMsg":"bad session token"}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"sess_token":         f.issuedToken,
			"login_need_refresh": false,
			"loginErrMsg":        "",
			"login_success":      true,
			"LoginResult":        "0",
		})

	case r.Method == http.MethodGet && (tag == "vue_nowversion_lua" || tag == "vueinfo_data" || tag == "vue_dev_info_data"):
		w.Header().Set("Content-Type", "text/xml")
		_, _ = w.Write([]byte(fakeInfoXML(tag)))

	case r.Method == http.MethodGet && kind == "vueData" && tag == "security_globalctl_data":
		w.Header().Set("Content-Type", "text/xml")
		_, _ = w.Write([]byte(`<DB><Tbl name="X"><Row No="0"><DM name="A" val="1"/></Row></Tbl></DB>`))

	case r.Method == http.MethodPost && (tag == "vue_loadprevent_data" || tag == "vue_cloudupload_data" || tag == "vue_dereset_data"):
		f.mu.Lock()
		f.prepareTags = append(f.prepareTags, tag)
		f.mu.Unlock()
		_, _ = w.Write([]byte("SUCC"))

	case r.Method == http.MethodPost && tag == "do_download_usercfg":
		if !strings.HasPrefix(r.Header.Get("Content-Type"), "multipart/form-data") {
			f.t.Errorf("download request is not multipart: %q", r.Header.Get("Content-Type"))
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if err := assertMultipartField(r, "config"); err != nil {
			f.t.Errorf("download multipart: %v", err)
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		if f.downloadRaw != nil {
			_, _ = w.Write(f.downloadRaw)
			return
		}
		_, _ = w.Write(f.configBlob)

	case r.Method == http.MethodPost && tag == "do_restore_usrcfg":
		if !strings.HasPrefix(r.Header.Get("Content-Type"), "multipart/form-data") {
			f.t.Errorf("restore request is not multipart: %q", r.Header.Get("Content-Type"))
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		payload, err := readMultipartFile(r, "ConfigUpload", "config.bin")
		if err != nil {
			f.t.Errorf("restore multipart: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		f.mu.Lock()
		f.uploadBody = payload
		code := f.restoreErrorID
		raw := f.restoreRaw
		f.mu.Unlock()
		if raw != "" {
			_, _ = w.Write([]byte(raw))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"IF_ERRORID": code, "IF_ERRORTYPE": "0"})

	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func fakeInfoXML(tag string) string {
	switch tag {
	case "vue_nowversion_lua":
		return `<ajax_response_xml_root>
<OBJ_VER Instance="1">
<ParaName>SoftwareVer</ParaName><ParaValue>V1.0.0.4B8.8000</ParaValue>
<ParaName>HardwareVer</ParaName><ParaValue>V1.0</ParaValue>
</OBJ_VER>
</ajax_response_xml_root>`
	case "vueinfo_data":
		return `<ajax_response_xml_root>
<OBJ_INFO Instance="1">
<ParaName>ModelName</ParaName><ParaValue>ZXSLC SR7100</ParaValue>
<ParaName>SerialNumber</ParaName><ParaValue>SN-0001</ParaValue>
</OBJ_INFO>
</ajax_response_xml_root>`
	default:
		return `<ajax_response_xml_root><OBJ_DEV Instance="1">
<ParaName>DevModel</ParaName><ParaValue>BE5100</ParaValue>
</OBJ_DEV></ajax_response_xml_root>`
	}
}

func assertMultipartField(r *http.Request, field string) error {
	mediaType, params, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil {
		return err
	}
	if mediaType != "multipart/form-data" {
		return fmt.Errorf("media type %q", mediaType)
	}
	reader := multipart.NewReader(r.Body, params["boundary"])
	for {
		part, err := reader.NextPart()
		if errors.Is(err, io.EOF) {
			return fmt.Errorf("field %q not found", field)
		}
		if err != nil {
			return err
		}
		if part.FormName() == field {
			return nil
		}
	}
}

func readMultipartFile(r *http.Request, field, filename string) ([]byte, error) {
	mediaType, params, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil {
		return nil, err
	}
	if mediaType != "multipart/form-data" {
		return nil, fmt.Errorf("media type %q", mediaType)
	}
	reader := multipart.NewReader(r.Body, params["boundary"])
	for {
		part, err := reader.NextPart()
		if errors.Is(err, io.EOF) {
			return nil, fmt.Errorf("part %q not found", field)
		}
		if err != nil {
			return nil, err
		}
		if part.FormName() != field {
			continue
		}
		if part.FileName() != filename {
			return nil, fmt.Errorf("filename = %q, want %q", part.FileName(), filename)
		}
		return io.ReadAll(part)
	}
}

func startFake(t *testing.T, f *fakeRouter) (*Client, *httptest.Server) {
	t.Helper()
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatalf("parse server url: %v", err)
	}
	port, _ := strconv.Atoi(u.Port())
	c, err := New(Config{Host: u.Hostname(), Port: port, Timeout: 5 * time.Second})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return c, srv
}

func TestLoginSaltedSHA256(t *testing.T) {
	f := newFakeRouter(t, "Admin-Pass-1")
	c, srv := startFake(t, f)
	ctx := context.Background()

	if err := c.Login(ctx, "Admin-Pass-1"); err != nil {
		t.Fatalf("Login: %v", err)
	}
	if !c.Authenticated() {
		t.Fatal("Authenticated() false after a successful login")
	}
	want := sha256.Sum256([]byte("Admin-Pass-1" + f.logintoken))
	if f.loginPasswordSeen != hex.EncodeToString(want[:]) {
		t.Fatalf("password digest = %q, want %q", f.loginPasswordSeen, hex.EncodeToString(want[:]))
	}
	if f.loginUsernameSeen != "admin" {
		t.Fatalf("username = %q, want admin", f.loginUsernameSeen)
	}
	if !strings.Contains(f.cookieSeen, "SESSIONID=cookie-xyz") {
		t.Fatalf("login POST did not carry the session cookie: %q", f.cookieSeen)
	}
	if f.originSeen != srv.URL {
		t.Fatalf("Origin = %q, want %q", f.originSeen, srv.URL)
	}
	if c.token != f.issuedToken {
		t.Fatalf("client token = %q, want %q", c.token, f.issuedToken)
	}
}

func TestLoginRejected(t *testing.T) {
	f := newFakeRouter(t, "right-password")
	c, _ := startFake(t, f)
	err := c.Login(context.Background(), "wrong-password")
	if err == nil {
		t.Fatal("Login accepted a wrong password")
	}
	if !errors.Is(err, ErrLoginRejected) {
		t.Fatalf("error = %v, want ErrLoginRejected", err)
	}
	if c.Authenticated() {
		t.Fatal("Authenticated() true after a failed login")
	}
}

func TestLoginRequiresPassword(t *testing.T) {
	c, _ := startFake(t, newFakeRouter(t, "x"))
	if err := c.Login(context.Background(), "   "); err == nil {
		t.Fatal("Login accepted an empty password")
	}
}

func TestLoginSessionTokenPropagation(t *testing.T) {
	f := newFakeRouter(t, "pw")
	f.requireToken = true
	c, _ := startFake(t, f)
	if err := c.Login(context.Background(), "pw"); err != nil {
		t.Fatalf("Login with token propagation: %v", err)
	}
}

func TestDeviceInfo(t *testing.T) {
	c, _ := startFake(t, newFakeRouter(t, "pw"))
	ctx := context.Background()
	if err := c.Login(ctx, "pw"); err != nil {
		t.Fatalf("Login: %v", err)
	}
	info, err := c.DeviceInfo(ctx)
	if err != nil {
		t.Fatalf("DeviceInfo: %v", err)
	}
	if info.Firmware != "V1.0.0.4B8.8000" {
		t.Fatalf("firmware = %q", info.Firmware)
	}
	if info.Model == "" {
		t.Fatal("model is empty")
	}
	if info.Hardware != "V1.0" {
		t.Fatalf("hardware = %q", info.Hardware)
	}
	if info.Serial != "SN-0001" {
		t.Fatalf("serial = %q", info.Serial)
	}
}

func TestDeviceInfoRequiresAuth(t *testing.T) {
	c, _ := startFake(t, newFakeRouter(t, "pw"))
	if _, err := c.DeviceInfo(context.Background()); !errors.Is(err, ErrNotAuthenticated) {
		t.Fatalf("error = %v, want ErrNotAuthenticated", err)
	}
}

func TestDownloadConfig(t *testing.T) {
	f := newFakeRouter(t, "pw")
	c, _ := startFake(t, f)
	ctx := context.Background()
	if err := c.Login(ctx, "pw"); err != nil {
		t.Fatalf("Login: %v", err)
	}
	blob, err := c.DownloadConfig(ctx)
	if err != nil {
		t.Fatalf("DownloadConfig: %v", err)
	}
	if !bytes.Equal(blob, f.configBlob) {
		t.Fatalf("downloaded %d bytes, want %d", len(blob), len(f.configBlob))
	}
	// The documented preparation tag must have been posted first.
	found := false
	for _, tag := range f.prepareTags {
		if tag == "vue_loadprevent_data" {
			found = true
		}
	}
	if !found {
		t.Fatalf("vue_loadprevent_data was not prepared: %v", f.prepareTags)
	}
	// Ordering: the prepare POST must precede the download POST.
	var prepareIdx, downloadIdx = -1, -1
	for i, r := range f.requests {
		if strings.Contains(r, "vue_loadprevent_data") && prepareIdx < 0 {
			prepareIdx = i
		}
		if strings.Contains(r, "do_download_usercfg") {
			downloadIdx = i
		}
	}
	if prepareIdx < 0 || downloadIdx < 0 || prepareIdx > downloadIdx {
		t.Fatalf("unexpected request order: %v", f.requests)
	}
}

func TestDownloadConfigRejectsNonType4(t *testing.T) {
	f := newFakeRouter(t, "pw")
	f.downloadRaw = []byte("<html>not a config</html>")
	c, _ := startFake(t, f)
	ctx := context.Background()
	if err := c.Login(ctx, "pw"); err != nil {
		t.Fatalf("Login: %v", err)
	}
	if _, err := c.DownloadConfig(ctx); !errors.Is(err, ErrUnexpectedPayload) {
		t.Fatalf("error = %v, want ErrUnexpectedPayload", err)
	}
}

func TestUploadConfig(t *testing.T) {
	f := newFakeRouter(t, "pw")
	c, _ := startFake(t, f)
	ctx := context.Background()
	if err := c.Login(ctx, "pw"); err != nil {
		t.Fatalf("Login: %v", err)
	}
	blob := append([]byte{0x01, 0x02, 0x03, 0x04, 0, 0, 0, 4}, bytes.Repeat([]byte{0x22}, 128)...)
	if err := c.UploadConfig(ctx, blob); err != nil {
		t.Fatalf("UploadConfig: %v", err)
	}
	if !bytes.Equal(f.uploadBody, blob) {
		t.Fatalf("uploaded %d bytes, want %d", len(f.uploadBody), len(blob))
	}
	// vue_loadprevent_data must precede the restore POST.
	var prepIdx, uploadIdx = -1, -1
	for i, r := range f.requests {
		if strings.Contains(r, "vue_loadprevent_data") && prepIdx < 0 {
			prepIdx = i
		}
		if strings.Contains(r, "do_restore_usrcfg") {
			uploadIdx = i
		}
	}
	if prepIdx < 0 || uploadIdx < 0 || prepIdx > uploadIdx {
		t.Fatalf("unexpected request order: %v", f.requests)
	}
}

func TestUploadConfigRejectsNonZeroErrorID(t *testing.T) {
	f := newFakeRouter(t, "pw")
	f.restoreErrorID = 7
	c, _ := startFake(t, f)
	ctx := context.Background()
	if err := c.Login(ctx, "pw"); err != nil {
		t.Fatalf("Login: %v", err)
	}
	blob := append([]byte{0x01, 0x02, 0x03, 0x04, 0, 0, 0, 4}, bytes.Repeat([]byte{0x33}, 64)...)
	err := c.UploadConfig(ctx, blob)
	if err == nil {
		t.Fatal("UploadConfig accepted IF_ERRORID=7")
	}
	if !errors.Is(err, ErrRestoreRejected) {
		t.Fatalf("error = %v, want ErrRestoreRejected", err)
	}
	if !strings.Contains(err.Error(), "7") {
		t.Fatalf("error does not mention the error id: %v", err)
	}
}

func TestUploadConfigRejectsNonType4Payload(t *testing.T) {
	c, _ := startFake(t, newFakeRouter(t, "pw"))
	ctx := context.Background()
	if err := c.Login(ctx, "pw"); err != nil {
		t.Fatalf("Login: %v", err)
	}
	if err := c.UploadConfig(ctx, []byte("nope")); !errors.Is(err, ErrUnexpectedPayload) {
		t.Fatalf("error = %v, want ErrUnexpectedPayload", err)
	}
}

func TestUploadConfigXMLReply(t *testing.T) {
	f := newFakeRouter(t, "pw")
	f.restoreRaw = `<ajax_response_xml_root><IF_ERRORID>0</IF_ERRORID></ajax_response_xml_root>`
	c, _ := startFake(t, f)
	ctx := context.Background()
	if err := c.Login(ctx, "pw"); err != nil {
		t.Fatalf("Login: %v", err)
	}
	blob := append([]byte{0x01, 0x02, 0x03, 0x04, 0, 0, 0, 4}, bytes.Repeat([]byte{0x44}, 32)...)
	if err := c.UploadConfig(ctx, blob); err != nil {
		t.Fatalf("UploadConfig with XML reply: %v", err)
	}

	f.restoreRaw = `<ajax_response_xml_root><IF_ERRORID>3</IF_ERRORID></ajax_response_xml_root>`
	if err := c.UploadConfig(ctx, blob); !errors.Is(err, ErrRestoreRejected) {
		t.Fatalf("error = %v, want ErrRestoreRejected", err)
	}
}

func TestUploadConfigMissingErrorID(t *testing.T) {
	f := newFakeRouter(t, "pw")
	f.restoreRaw = "SUCC"
	c, _ := startFake(t, f)
	ctx := context.Background()
	if err := c.Login(ctx, "pw"); err != nil {
		t.Fatalf("Login: %v", err)
	}
	blob := append([]byte{0x01, 0x02, 0x03, 0x04, 0, 0, 0, 4}, bytes.Repeat([]byte{0x55}, 32)...)
	if err := c.UploadConfig(ctx, blob); !errors.Is(err, ErrRestoreRejected) {
		t.Fatalf("error = %v, want ErrRestoreRejected", err)
	}
}

func TestUploadConfigRequiresAuth(t *testing.T) {
	c, _ := startFake(t, newFakeRouter(t, "pw"))
	blob := append([]byte{0x01, 0x02, 0x03, 0x04, 0, 0, 0, 4}, bytes.Repeat([]byte{0x66}, 32)...)
	if err := c.UploadConfig(context.Background(), blob); !errors.Is(err, ErrNotAuthenticated) {
		t.Fatalf("error = %v, want ErrNotAuthenticated", err)
	}
}

func TestParseErrorID(t *testing.T) {
	cases := []struct {
		in   string
		want int
		ok   bool
	}{
		{`{"IF_ERRORID":0}`, 0, true},
		{`{"IF_ERRORID": 12 }`, 12, true},
		{`{"IF_ERRORID":"-3"}`, -3, true},
		{`<ajax><IF_ERRORID>0</IF_ERRORID></ajax>`, 0, true},
		{`<ajax><IF_ERRORID>-1</IF_ERRORID></ajax>`, -1, true},
		{`SUCC`, 0, false},
		{``, 0, false},
	}
	for _, tc := range cases {
		got, ok := parseErrorID([]byte(tc.in))
		if ok != tc.ok || (ok && got != tc.want) {
			t.Errorf("parseErrorID(%q) = (%d,%v), want (%d,%v)", tc.in, got, ok, tc.want, tc.ok)
		}
	}
}

func TestWaitForReboot(t *testing.T) {
	// Reserve a free port, then keep it closed: WaitForReboot sees the port down
	// immediately and returns as soon as the test brings it back up.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	addr := ln.Addr().(*net.TCPAddr)
	_ = ln.Close()

	var mu sync.Mutex
	var progress []string
	c, err := New(Config{
		Host:               "127.0.0.1",
		Port:               addr.Port,
		Timeout:            time.Second,
		RebootDownWindow:   2 * time.Second,
		RebootUpWindow:     20 * time.Second,
		RebootPollInterval: 100 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	stop := make(chan struct{})
	defer close(stop)
	go func() {
		time.Sleep(200 * time.Millisecond)
		l2, err := net.Listen("tcp", addr.String())
		if err != nil {
			return
		}
		defer l2.Close()
		for {
			select {
			case <-stop:
				return
			default:
			}
			conn, err := l2.Accept()
			if err != nil {
				return
			}
			_ = conn.Close()
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	err = c.WaitForReboot(ctx, addr.Port, func(msg string) {
		mu.Lock()
		progress = append(progress, msg)
		mu.Unlock()
	})
	if err != nil {
		t.Fatalf("WaitForReboot: %v", err)
	}
	mu.Lock()
	n := len(progress)
	mu.Unlock()
	if n == 0 {
		t.Fatal("WaitForReboot emitted no progress")
	}
}

func TestWaitForRebootHonoursCancel(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	defer ln.Close()

	c, err := New(Config{Host: "127.0.0.1", Port: port, Timeout: time.Second})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(150 * time.Millisecond)
		cancel()
	}()
	err = c.WaitForReboot(ctx, port, nil)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("error = %v, want context.Canceled", err)
	}
}

func TestNewNormalizesHostPort(t *testing.T) {
	c, err := New(Config{Host: "192.168.5.1:8080"})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if c.Host() != "192.168.5.1" {
		t.Fatalf("host = %q", c.Host())
	}
	if c.Origin() != "http://192.168.5.1:8080" {
		t.Fatalf("origin = %q", c.Origin())
	}
	c2, err := New(Config{})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if c2.Host() != "192.168.5.1" || c2.Origin() != "http://192.168.5.1" {
		t.Fatalf("defaults = %q / %q", c2.Host(), c2.Origin())
	}
}

func TestNoSecretsInErrors(t *testing.T) {
	f := newFakeRouter(t, "SuperSecret-PW")
	c, _ := startFake(t, f)
	err := c.Login(context.Background(), "SuperSecret-PW-wrong")
	if err == nil {
		t.Fatal("expected a login failure")
	}
	if strings.Contains(err.Error(), "SuperSecret") {
		t.Fatalf("login error leaked a password: %v", err)
	}
}

func TestXMLPairs(t *testing.T) {
	doc := []byte(`<root>
<OBJ_A Instance="1">
  <ParaName>Alpha</ParaName><ParaValue>1</ParaValue>
  <ParaName>Beta</ParaName><ParaValue>2</ParaValue>
</OBJ_A>
<Instance>
  <ParaName>Gamma</ParaName><ParaValue>3</ParaValue>
</Instance>
<Tbl name="Ignored"><Row No="0"><DM name="X" val="9"/></Row></Tbl>
</root>`)
	pairs, err := xmlPairs(doc)
	if err != nil {
		t.Fatalf("xmlPairs: %v", err)
	}
	for k, want := range map[string]string{"Alpha": "1", "Beta": "2", "Gamma": "3"} {
		if pairs[k] != want {
			t.Errorf("pairs[%q] = %q, want %q", k, pairs[k], want)
		}
	}
	if len(pairs) != 3 {
		t.Errorf("unexpected extra pairs: %v", pairs)
	}
	if _, err := xmlPairs([]byte(`<a><b></a>`)); err == nil {
		t.Error("xmlPairs accepted malformed xml")
	}
}

func TestFirstFieldFallback(t *testing.T) {
	fields := map[string]string{"some_SoftwareVer_field": "V9"}
	if got := firstField(fields, "SoftwareVer"); got != "V9" {
		t.Fatalf("firstField substring fallback = %q", got)
	}
	if got := firstField(fields, "Missing"); got != "" {
		t.Fatalf("firstField = %q, want empty", got)
	}
}

func TestLoginPreemptHandshake(t *testing.T) {
	var (
		mu             sync.Mutex
		preempted      bool
		seenPreemptID  string
		seenPreemptTok string
	)
	const (
		pw          = "test-admin-pw"
		loginSalt   = "salt-preempt-1"
		preToken    = "tok-before-preempt"
		preemptSess = "sess-from-other-tab"
	)
	configBlob := append([]byte{0x01, 0x02, 0x03, 0x04, 0x00, 0x00, 0x00, 0x04}, bytes.Repeat([]byte{0x22}, 64)...)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tag := r.URL.Query().Get("_tag")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/" && r.URL.RawQuery == "":
			http.SetCookie(w, &http.Cookie{Name: "SID", Value: "sid-preempt", Path: "/"})
			_, _ = w.Write([]byte("<html>login</html>"))
		case r.Method == http.MethodGet && tag == "login_token_json":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"_sessionToken": "tok-0",
				"logintoken":    loginSalt,
			})
		case r.Method == http.MethodPost && tag == "login_entry":
			body, _ := io.ReadAll(r.Body)
			form, _ := url.ParseQuery(string(body))
			want := sha256.Sum256([]byte(pw + loginSalt))
			if form.Get("Password") != hex.EncodeToString(want[:]) {
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"sess_token":"pre-tok","login_need_refresh":false,"loginErrMsg":"bad pw"}`))
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"login_need_refresh": true,
				"sess_token":         preToken,
				"loginErrType":       "e_exceed_max_user_preempt",
			})
		case r.Method == http.MethodGet && tag == "vue_userif_data":
			w.Header().Set("Content-Type", "text/xml")
			_, _ = w.Write([]byte(`<ajax_response_xml_root><LOGIN_PREEMPT_ID><Instance>` +
				`<ParaName>preempt_sessid</ParaName><ParaValue>` + preemptSess + `</ParaValue>` +
				`</Instance></LOGIN_PREEMPT_ID></ajax_response_xml_root>`))
		case r.Method == http.MethodPost && tag == "login_preempt":
			body, _ := io.ReadAll(r.Body)
			form, _ := url.ParseQuery(string(body))
			mu.Lock()
			seenPreemptID = form.Get("preempt_sessid")
			seenPreemptTok = form.Get("_sessionTOKEN")
			if form.Get("action") == "preempt" && seenPreemptID == preemptSess {
				preempted = true
			}
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"loginErrType":"","login_need_refresh":true}`))
		case r.Method == http.MethodPost && (tag == "vue_loadprevent_data" || tag == "vue_cloudupload_data" || tag == "vue_dereset_data"):
			_, _ = w.Write([]byte("SUCC"))
		case r.Method == http.MethodPost && tag == "do_download_usercfg":
			mu.Lock()
			ok := preempted
			mu.Unlock()
			if !ok {
				_, _ = w.Write([]byte("<!DOCTYPE HTML><html>login</html>"))
				return
			}
			_, _ = w.Write(configBlob)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	u, _ := url.Parse(srv.URL)
	host, portStr, _ := net.SplitHostPort(u.Host)
	port, _ := strconv.Atoi(portStr)
	c, err := New(Config{Host: host, Port: port, Timeout: 3 * time.Second})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	// Wrong password that still echoes a sess_token must be rejected.
	if err := c.Login(context.Background(), "wrong"); !errors.Is(err, ErrLoginRejected) {
		t.Fatalf("wrong password err = %v, want ErrLoginRejected", err)
	}

	// Correct password triggers preempt flow and allows subsequent DownloadConfig.
	if err := c.Login(context.Background(), pw); err != nil {
		t.Fatalf("Login with preempt: %v", err)
	}
	mu.Lock()
	gotID, gotTok, gotPreempted := seenPreemptID, seenPreemptTok, preempted
	mu.Unlock()
	if !gotPreempted || gotID != preemptSess || gotTok != preToken {
		t.Fatalf("preempt state = (%v, %q, %q), want (true, %q, %q)", gotPreempted, gotID, gotTok, preemptSess, preToken)
	}
	blob, err := c.DownloadConfig(context.Background())
	if err != nil {
		t.Fatalf("DownloadConfig after preempt: %v", err)
	}
	if !bytes.Equal(blob, configBlob) {
		t.Fatalf("downloaded blob mismatch")
	}
}

func TestLoginPreemptRejectsHTMLAndUnconfirmedReplies(t *testing.T) {
	const (
		pw          = "test-admin-pw"
		loginSalt   = "salt-preempt-neg"
		preToken    = "stale-pre-preempt-token"
		preemptSess = "sess-other"
	)

	cases := []struct {
		name        string
		preemptBody string
		contentType string
		wantOK      bool
		wantToken   string
	}{
		{
			name:        "html_login_page_rejected_despite_stale_token",
			preemptBody: "<!DOCTYPE HTML><html><body>login</body></html>",
			contentType: "text/html",
			wantOK:      false,
		},
		{
			name:        "empty_body_rejected_despite_stale_token",
			preemptBody: "   ",
			contentType: "text/plain",
			wantOK:      false,
		},
		{
			name:        "need_refresh_false_without_new_token_rejected",
			preemptBody: `{"login_need_refresh":false}`,
			contentType: "application/json",
			wantOK:      false,
		},
		{
			name:        "fresh_sess_token_accepted",
			preemptBody: `{"sess_token":"fresh-post-preempt-token","login_need_refresh":false}`,
			contentType: "application/json",
			wantOK:      true,
			wantToken:   "fresh-post-preempt-token",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				tag := r.URL.Query().Get("_tag")
				switch {
				case r.Method == http.MethodGet && r.URL.Path == "/" && r.URL.RawQuery == "":
					http.SetCookie(w, &http.Cookie{Name: "SID", Value: "sid-neg", Path: "/"})
					_, _ = w.Write([]byte("<html>login</html>"))
				case r.Method == http.MethodGet && tag == "login_token_json":
					w.Header().Set("Content-Type", "application/json")
					_ = json.NewEncoder(w).Encode(map[string]any{
						"_sessionToken": "tok-0",
						"logintoken":    loginSalt,
					})
				case r.Method == http.MethodPost && tag == "login_entry":
					w.Header().Set("Content-Type", "application/json")
					_ = json.NewEncoder(w).Encode(map[string]any{
						"login_need_refresh": true,
						"sess_token":         preToken,
						"loginErrType":       "e_exceed_max_user_preempt",
					})
				case r.Method == http.MethodGet && tag == "vue_userif_data":
					w.Header().Set("Content-Type", "text/xml")
					_, _ = w.Write([]byte(`<ajax_response_xml_root><LOGIN_PREEMPT_ID><Instance>` +
						`<ParaName>preempt_sessid</ParaName><ParaValue>` + preemptSess + `</ParaValue>` +
						`</Instance></LOGIN_PREEMPT_ID></ajax_response_xml_root>`))
				case r.Method == http.MethodPost && tag == "login_preempt":
					w.Header().Set("Content-Type", tc.contentType)
					_, _ = w.Write([]byte(tc.preemptBody))
				default:
					w.WriteHeader(http.StatusNotFound)
				}
			}))
			defer srv.Close()

			u, _ := url.Parse(srv.URL)
			host, portStr, _ := net.SplitHostPort(u.Host)
			port, _ := strconv.Atoi(portStr)
			c, err := New(Config{Host: host, Port: port, Timeout: 3 * time.Second})
			if err != nil {
				t.Fatalf("New: %v", err)
			}
			// Simulate a previously authenticated client re-running Login():
			// Login() must reset c.logged=false at entry so a rejected preempt
			// never leaves c.Authenticated()==true.
			c.logged = true

			err = c.Login(context.Background(), pw)
			if tc.wantOK {
				if err != nil {
					t.Fatalf("Login() unexpected err = %v", err)
				}
				if !c.Authenticated() {
					t.Fatal("Authenticated() = false, want true")
				}
				if tc.wantToken != "" && c.token != tc.wantToken {
					t.Fatalf("token = %q, want %q", c.token, tc.wantToken)
				}
				return
			}
			if !errors.Is(err, ErrLoginRejected) {
				t.Fatalf("Login() err = %v, want ErrLoginRejected", err)
			}
			if c.Authenticated() {
				t.Fatal("Authenticated() remained true after rejected preempt")
			}
		})
	}
}
