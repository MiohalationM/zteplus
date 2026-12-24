package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"html"
	"io"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf8"

	"zteplus/internal/rpkg"
)

// Precomputed minimal .xz stream (xz -9 --lzma2=dict=2MiB --check=crc32 -c) containing:
// #!/bin/sh
// echo "ZTEPlus runtime placeholder: replace bin/<id>.xz with your static ARM64 binary"
//
// Embedded so `rpkg init -template runtime` passes `rpkg lint -dir <out>` on any OS
// without requiring an external `xz` binary at scaffold time.
var placeholderRuntimeXZ = []byte{
	0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00, 0x00, 0x01, 0x69, 0x22, 0xde, 0x36, 0x04, 0xc0, 0x63, 0x60,
	0x21, 0x01, 0x12, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x3a, 0xe5, 0xf8, 0x23,
	0xe0, 0x00, 0x5f, 0x00, 0x5b, 0x5d, 0x00, 0x11, 0x88, 0x42, 0x46, 0x3d, 0xf4, 0x16, 0x34, 0x73,
	0x0a, 0x0d, 0xa4, 0x36, 0x9d, 0xe6, 0x72, 0x08, 0xbc, 0x22, 0x89, 0xa1, 0xb9, 0x85, 0xb0, 0x01,
	0x20, 0x6d, 0x09, 0x9b, 0x9e, 0x9c, 0x84, 0x58, 0x67, 0x7d, 0xb6, 0x49, 0x54, 0xbc, 0x78, 0x00,
	0x21, 0x11, 0x1f, 0xb3, 0xf4, 0x7a, 0xda, 0x48, 0x90, 0xc2, 0xed, 0xba, 0xf3, 0x37, 0xf5, 0xbb,
	0x81, 0xd5, 0xac, 0x0f, 0xac, 0xaa, 0xc0, 0x76, 0x8b, 0x95, 0x38, 0x81, 0xd0, 0x26, 0x92, 0x53,
	0x17, 0x3b, 0x2a, 0x76, 0xbd, 0x9b, 0xbb, 0x23, 0x17, 0x9f, 0xd2, 0x2f, 0x5e, 0xef, 0x1e, 0x1a,
	0x00, 0x00, 0x00, 0x00, 0x0a, 0xc4, 0x9b, 0xe2, 0x00, 0x01, 0x7b, 0x60, 0x4e, 0x74, 0xff, 0xa1,
	0x90, 0x42, 0x99, 0x0d, 0x01, 0x00, 0x00, 0x00, 0x00, 0x01, 0x59, 0x5a,
}

type scaffoldFile struct {
	rel  string
	data []byte
	mode os.FileMode
}

func cmdInit(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("init", flag.ContinueOnError)
	tmpl := fs.String("template", "", "starter template: script | go | page | runtime")
	id := fs.String("id", "", "plugin slug id (lowercase letters, digits, hyphens)")
	name := fs.String("name", "", "display title (optional, defaults to title-cased id)")
	out := fs.String("out", "", "output directory (optional, defaults to ./<id>)")
	force := fs.Bool("force", false, "overwrite files in a non-empty -out directory")
	if err := fs.Parse(args); err != nil {
		return err
	}
	template := strings.ToLower(strings.TrimSpace(*tmpl))
	switch template {
	case "script", "go", "page", "runtime":
	default:
		return errors.New("init requires -template script|go|page|runtime")
	}
	slug := strings.TrimSpace(*id)
	if !rpkg.ValidID(slug) {
		return fmt.Errorf("invalid plugin id %q (want lowercase a-z/0-9/hyphen, 2..32 chars)", slug)
	}
	title := strings.TrimSpace(*name)
	if title == "" {
		title = defaultTitleFromID(slug)
	}
	if utf8.RuneCountInString(title) > 64 {
		return errors.New("plugin name exceeds 64 characters")
	}
	outDir := strings.TrimSpace(*out)
	if outDir == "" {
		outDir = slug
	}
	if err := prepareInitDir(outDir, *force); err != nil {
		return err
	}

	files, err := buildTemplateFiles(template, slug, title)
	if err != nil {
		return err
	}
	written := make([]string, 0, len(files))
	for _, f := range files {
		dest := filepath.Join(outDir, filepath.FromSlash(f.rel))
		if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(dest, f.data, f.mode); err != nil {
			return err
		}
		written = append(written, f.rel)
	}
	return writeJSON(stdout, map[string]any{
		"template": template,
		"id":       slug,
		"name":     title,
		"dir":      outDir,
		"files":    written,
	})
}

func defaultTitleFromID(id string) string {
	parts := strings.Split(id, "-")
	for i, p := range parts {
		if p != "" {
			parts[i] = strings.ToUpper(p[:1]) + p[1:]
		}
	}
	return strings.Join(parts, " ")
}

func prepareInitDir(outDir string, force bool) error {
	fi, err := os.Stat(outDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return os.MkdirAll(outDir, 0o755)
		}
		return err
	}
	if !fi.IsDir() {
		return fmt.Errorf("output path %q exists and is not a directory", outDir)
	}
	entries, err := os.ReadDir(outDir)
	if err != nil {
		return err
	}
	if len(entries) > 0 && !force {
		return fmt.Errorf("output directory %q is not empty (pass -force to overwrite)", outDir)
	}
	return nil
}

func marshalIndented(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func buildTemplateFiles(template, id, name string) ([]scaffoldFile, error) {
	switch template {
	case "script":
		return buildScriptTemplate(id, name)
	case "go":
		return buildGoTemplate(id, name)
	case "page":
		return buildPageTemplate(id, name)
	case "runtime":
		return buildRuntimeTemplate(id, name)
	default:
		return nil, fmt.Errorf("unsupported template %q", template)
	}
}

func buildScriptTemplate(id, name string) ([]scaffoldFile, error) {
	manifest := rpkg.Manifest{
		Format:         rpkg.FormatVersion,
		ID:             id,
		Name:           name,
		Version:        "0.1.0",
		MinHostVersion: "2.1.0",
		Description:    "Scheduled shell task plugin for ZTEPlus.",
		Arch:           rpkg.ArchAny,
		Kind:           rpkg.KindTask,
		Entry:          "bin/run.sh",
		Schedule:       "@every 5m",
		HostAPI:        []string{rpkg.ScopeNotify, rpkg.ScopeNetworkRead, rpkg.ScopeSummaryWrite},
	}
	mBytes, err := marshalIndented(manifest)
	if err != nil {
		return nil, err
	}
	schema := map[string]any{
		"version": 1,
		"sections": []map[string]any{
			{
				"id":    "general",
				"title": "General",
				"fields": []map[string]any{
					{
						"key":     "interface",
						"label":   "LAN Interface",
						"type":    "interface",
						"default": "br-lan",
						"help":    "Bridge or interface observed by this scheduled task.",
					},
					{
						"key":         "label",
						"label":       "Summary Label",
						"type":        "text",
						"default":     "OK",
						"placeholder": "OK",
					},
				},
			},
		},
	}
	sBytes, err := marshalIndented(schema)
	if err != nil {
		return nil, err
	}
	runSH := `#!/bin/sh
set -eu

echo "[` + id + `] running on bridge=${RPKG_LAN_BRIDGE:-br-lan} ip=${RPKG_LAN_IP:-192.168.5.1}"

if [ -n "${RPKG_HOST_API:-}" ] && [ -n "${RPKG_HOST_TOKEN:-}" ]; then
  if command -v curl >/dev/null 2>&1; then
    net_json=$(curl -fsS -H "Authorization: Bearer ${RPKG_HOST_TOKEN}" "${RPKG_HOST_API}/v1/network" || echo "{}")
    echo "[` + id + `] network=${net_json}"
    curl -fsS -X POST \
      -H "Authorization: Bearer ${RPKG_HOST_TOKEN}" \
      -H "Content-Type: application/json" \
      -d "{\"text\":\"Last run OK\",\"metrics\":{\"bridge\":\"${RPKG_LAN_BRIDGE:-br-lan}\"}}" \
      "${RPKG_HOST_API}/v1/summary" >/dev/null || true
  else
    echo "[` + id + `] curl not found; skipping host API demo call"
  fi
fi
`
	readme := fmt.Sprintf(`# %s (%s)

Scheduled shell task plugin for ZTEPlus (`+"`kind: task`"+`, `+"`schedule: \"@every 5m\"`"+`).

## Local Workflow

`+"```sh"+`
rpkg lint -dir .
rpkg dev -dir .
rpkg pack -dir . -out %s.rpkg
`+"```"+`

## Host API Scopes

- `+"`notify`"+`: POST `+"`$RPKG_HOST_API/notify`"+`
- `+"`network:read`"+`: GET `+"`$RPKG_HOST_API/v1/network`"+`
- `+"`summary:write`"+`: POST `+"`$RPKG_HOST_API/v1/summary`"+`

Authenticate requests with `+"`Authorization: Bearer $RPKG_HOST_TOKEN`"+`.
`, name, id, id)

	return []scaffoldFile{
		{rel: "manifest.json", data: mBytes, mode: 0o644},
		{rel: "ui-schema.json", data: sBytes, mode: 0o644},
		{rel: "bin/run.sh", data: []byte(runSH), mode: 0o755},
		{rel: "README.md", data: []byte(readme), mode: 0o644},
	}, nil
}

func buildGoTemplate(id, name string) ([]scaffoldFile, error) {
	manifest := rpkg.Manifest{
		Format:         rpkg.FormatVersion,
		ID:             id,
		Name:           name,
		Version:        "0.1.0",
		MinHostVersion: "2.1.0",
		Description:    "Pure Go stdlib service plugin with native Web UI.",
		Arch:           rpkg.ArchARM64,
		Kind:           rpkg.KindService,
		Entry:          "bin/run.sh",
		Reload:         "sighup",
		WebUI: &rpkg.WebUISpec{
			AutoPort: true,
			Mount:    "panel",
		},
		Healthcheck: &rpkg.HealthcheckSpec{
			HTTPPath: "/health",
		},
		HostAPI: []string{rpkg.ScopeNotify, rpkg.ScopeDevicesRead, rpkg.ScopeNetworkRead, rpkg.ScopeSummaryWrite},
	}
	mBytes, err := marshalIndented(manifest)
	if err != nil {
		return nil, err
	}
	modPath := "example.com/zteplus-plugin-" + id
	goMod := fmt.Sprintf("module %s\n\ngo 1.22\n", modPath)
	mainGo := fmt.Sprintf("package main\n\nimport %q\n\nfunc main() { applet.Main() }\n", modPath+"/applet")
	appletGo := fmt.Sprintf(`// Package applet implements the %s plugin service.
// It exports Main() so the plugin can run standalone or inside tools/multicall_box.
package applet

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"time"
)

// Main starts the plugin HTTP service and blocks until termination signal.
func Main() {
	var reloads atomic.Int64

	hostAPI := os.Getenv("RPKG_HOST_API")
	hostToken := os.Getenv("RPKG_HOST_TOKEN")
	pkgDir := os.Getenv("RPKG_PKG_DIR")
	if pkgDir == "" {
		pkgDir = "."
	}
	webDir := filepath.Join(pkgDir, "web")
	client := &http.Client{Timeout: 5 * time.Second}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /health", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":      true,
			"id":      %q,
			"reloads": reloads.Load(),
		})
	})
	mux.HandleFunc("GET /api/status", func(w http.ResponseWriter, r *http.Request) {
		devCount := 0
		if hostAPI != "" && hostToken != "" {
			var devResp struct {
				Devices []json.RawMessage `+"`json:\"devices\"`"+`
			}
			if err := hostGetJSON(r.Context(), client, hostAPI+"/v1/devices", hostToken, &devResp); err == nil {
				devCount = len(devResp.Devices)
			}
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":           true,
			"id":           %q,
			"reloads":      reloads.Load(),
			"device_count": devCount,
			"lan_bridge":   os.Getenv("RPKG_LAN_BRIDGE"),
			"lan_ip":       os.Getenv("RPKG_LAN_IP"),
			"vendor":       os.Getenv("RPKG_HOST_VENDOR"),
			"hw_tier":      os.Getenv("RPKG_HW_TIER"),
		})
	})
	mux.HandleFunc("POST /api/summary", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Text string `+"`json:\"text\"`"+`
		}
		_ = json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&body)
		if body.Text == "" {
			body.Text = fmt.Sprintf("Running (reloads=%%d)", reloads.Load())
		}
		if err := postSummary(r.Context(), client, hostAPI, hostToken, body.Text, map[string]string{
			"reloads": fmt.Sprintf("%%d", reloads.Load()),
		}); err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	})
	fileSrv := http.FileServer(http.Dir(webDir))
	mux.HandleFunc("GET /", func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(strings.ToLower(r.URL.Path), ".js") {
			w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
		}
		fileSrv.ServeHTTP(w, r)
	})

	ln, err := openListener()
	if err != nil {
		log.Printf("%s: listen failed: %%v", err)
		return
	}
	srv := &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		WriteTimeout:      15 * time.Second,
	}

	go func() {
		log.Printf("%s: listening on %%s", ln.Addr())
		_ = postSummary(context.Background(), client, hostAPI, hostToken, "Service ready", map[string]string{"reloads": "0"})
		if err := srv.Serve(ln); err != nil && err != http.ErrServerClosed {
			log.Printf("%s: serve error: %%v", err)
		}
	}()

	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer signal.Stop(sigCh)
	for sig := range sigCh {
		if sig == syscall.SIGHUP {
			n := reloads.Add(1)
			log.Printf("%s: reloaded via SIGHUP (count=%%d)", n)
			_ = postSummary(context.Background(), client, hostAPI, hostToken, fmt.Sprintf("Reloaded #%%d", n), map[string]string{
				"reloads": fmt.Sprintf("%%d", n),
			})
			continue
		}
		break
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_ = srv.Shutdown(ctx)
}

func openListener() (net.Listener, error) {
	if sock := os.Getenv("RPKG_ADMIN_SOCKET"); sock != "" {
		_ = os.Remove(sock)
		return net.Listen("unix", sock)
	}
	port := os.Getenv("RPKG_ADMIN_PORT")
	if port == "" {
		port = "8080"
	}
	return net.Listen("tcp", net.JoinHostPort("127.0.0.1", port))
}

func hostGetJSON(ctx context.Context, client *http.Client, target, token string, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP %%d", resp.StatusCode)
	}
	return json.NewDecoder(resp.Body).Decode(out)
}

func postSummary(ctx context.Context, client *http.Client, hostAPI, token, text string, metrics map[string]string) error {
	if hostAPI == "" || token == "" {
		return nil
	}
	payload, err := json.Marshal(map[string]any{"text": text, "metrics": metrics})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, hostAPI+"/v1/summary", bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("HTTP %%d", resp.StatusCode)
	}
	return nil
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}
`, id, id, id, id, id, id, id)

	runShim := fmt.Sprintf(`#!/bin/sh
set -eu

SELF_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
BIN="${RPKG_PKG_DIR:-$(dirname "$SELF_DIR")}/bin/%s"

if [ -x "$BIN" ]; then
  exec "$BIN" "$@"
fi
if [ -f "$BIN" ] && [ -n "${RPKG_RUNTIME_DIR:-}" ]; then
  STAGE="${RPKG_RUNTIME_DIR}/%s"
  TMP="${STAGE}.tmp.$$"
  mkdir -p "$RPKG_RUNTIME_DIR"
  if cp "$BIN" "$TMP" && chmod 0755 "$TMP" && mv -f "$TMP" "$STAGE"; then
    exec "$STAGE" "$@"
  fi
  rm -f "$TMP"
fi
echo "Build the Go binary first: go build -o bin/%s ./cmd/%s" >&2
exit 1
`, id, id, id, id)
	indexHTML := buildGoWebHTML(id, name)
	appJS := buildGoWebJS()
	readme := fmt.Sprintf(`# %s (%s)

Pure Go stdlib service plugin for ZTEPlus (`+"`kind: service`"+`, `+"`web_ui.auto_port: true`"+`, `+"`reload: sighup`"+`).

`+"`applet/applet.go`"+` exports `+"`func Main()`"+` for compatibility with `+"`tools/multicall_box`"+`.

## Local Preview

`+"```sh"+`
go build -o bin/%s ./cmd/%s
rpkg dev -dir .
`+"```"+`

## Cross-compile & Pack for Router (ARM64)

`+"```sh"+`
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -ldflags="-s -w -buildid=" -o bin/%s ./cmd/%s
rpkg pack -dir . -out %s.rpkg
`+"```"+`
`, name, id, id, id, id, id, id)

	return []scaffoldFile{
		{rel: "manifest.json", data: mBytes, mode: 0o644},
		{rel: "go.mod", data: []byte(goMod), mode: 0o644},
		{rel: "applet/applet.go", data: []byte(appletGo), mode: 0o644},
		{rel: "cmd/" + id + "/main.go", data: []byte(mainGo), mode: 0o644},
		{rel: "bin/run.sh", data: []byte(runShim), mode: 0o755},
		{rel: "web/index.html", data: []byte(indexHTML), mode: 0o644},
		{rel: "web/app.js", data: []byte(appJS), mode: 0o644},
		{rel: "README.md", data: []byte(readme), mode: 0o644},
	}, nil
}

func buildGoWebHTML(id, name string) string {
	escName := html.EscapeString(name)
	escID := html.EscapeString(id)
	return `<!doctype html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <title>` + escName + `</title>
  <link rel="stylesheet" href="/api/v1/rpkg-sdk/theme.css">
  <script src="/api/v1/rpkg-sdk/bridge.js"></script>
</head>
<body>
  <div class="stack">
    <div class="card">
      <div class="card-head">
        <div>
          <h2>` + escName + `</h2>
          <div class="muted">` + escID + `</div>
        </div>
        <span class="badge green" id="status-badge">Loading</span>
      </div>
      <div class="metrics">
        <div class="metric"><small>Devices</small><strong id="m-devices">-</strong></div>
        <div class="metric"><small>Reloads</small><strong id="m-reloads">-</strong></div>
        <div class="metric"><small>Bridge</small><strong id="m-bridge">-</strong></div>
        <div class="metric"><small>Tier</small><strong id="m-tier">-</strong></div>
      </div>
      <div class="row wrap" style="margin-top:14px">
        <button class="btn primary" id="btn-summary" type="button">Push Summary</button>
        <button class="btn" id="btn-refresh" type="button">Refresh</button>
      </div>
    </div>
  </div>
  <script src="app.js" defer></script>
</body>
</html>
`
}

func buildGoWebJS() string {
	return `(function () {
  var sdk = window.ZTEPlusSDK;
  function load() {
    Promise.all([sdk.context(), sdk.api('api/status')]).then(function (res) {
      var ctx = res[0] || {}, st = res[1] || {};
      document.getElementById('status-badge').textContent = 'Running';
      document.getElementById('m-devices').textContent = String(st.device_count || 0);
      document.getElementById('m-reloads').textContent = String(st.reloads || 0);
      document.getElementById('m-bridge').textContent = st.lan_bridge || ctx.lan_bridge || '-';
      document.getElementById('m-tier').textContent = st.hw_tier || ctx.hw_tier || '-';
      sdk.syncHeight();
    }).catch(function (err) {
      document.getElementById('status-badge').textContent = 'Error';
      sdk.toast(err.message || 'Load failed', 'err');
    });
  }
  document.getElementById('btn-refresh').addEventListener('click', load);
  document.getElementById('btn-summary').addEventListener('click', function () {
    sdk.api('api/summary', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ text: 'Updated from plugin UI' })
    }).then(function () {
      sdk.toast('Summary pushed', 'ok');
    }).catch(function (err) {
      sdk.toast(err.message || 'Summary failed', 'err');
    });
  });
  load();
})();
`
}

func buildPageTemplate(id, name string) ([]scaffoldFile, error) {
	manifest := rpkg.Manifest{
		Format:         rpkg.FormatVersion,
		ID:             id,
		Name:           name,
		Version:        "0.1.0",
		MinHostVersion: "2.1.0",
		Description:    "Static Web UI page plugin for ZTEPlus.",
		Arch:           rpkg.ArchAny,
		Kind:           rpkg.KindPage,
		WebUI: &rpkg.WebUISpec{
			StaticDir: "web",
			Mount:     "menu",
		},
	}
	mBytes, err := marshalIndented(manifest)
	if err != nil {
		return nil, err
	}
	escName := html.EscapeString(name)
	escID := html.EscapeString(id)
	indexHTML := `<!doctype html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <title>` + escName + `</title>
  <link rel="stylesheet" href="/api/v1/rpkg-sdk/theme.css">
  <script src="/api/v1/rpkg-sdk/bridge.js"></script>
</head>
<body>
  <div class="stack">
    <div class="card">
      <div class="card-head">
        <div>
          <h2>` + escName + `</h2>
          <div class="muted">` + escID + ` · static page plugin</div>
        </div>
        <span class="badge blue" id="ctx-vendor">Host</span>
      </div>
      <div class="metrics">
        <div class="metric"><small>Host Version</small><strong id="ctx-version">-</strong></div>
        <div class="metric"><small>LAN Bridge</small><strong id="ctx-bridge">-</strong></div>
        <div class="metric"><small>LAN CIDR</small><strong id="ctx-cidr">-</strong></div>
        <div class="metric"><small>Hardware Tier</small><strong id="ctx-tier">-</strong></div>
      </div>
      <div class="row wrap" style="margin-top:14px">
        <button class="btn primary" id="btn-toast" type="button">Send Toast</button>
        <button class="btn" id="btn-refresh" type="button">Refresh Context</button>
      </div>
    </div>
  </div>
  <script src="app.js" defer></script>
</body>
</html>
`
	appJS := `(function () {
  var sdk = window.ZTEPlusSDK;
  var pluginID = ` + jsonStringLiteral(id) + `;
  function render(force) {
    sdk.context(!!force).then(function (ctx) {
      document.getElementById('ctx-vendor').textContent = ctx.vendor || 'host';
      document.getElementById('ctx-version').textContent = ctx.version || '-';
      document.getElementById('ctx-bridge').textContent = ctx.lan_bridge || '-';
      document.getElementById('ctx-cidr').textContent = ctx.lan_cidr || '-';
      document.getElementById('ctx-tier').textContent = ctx.hw_tier || '-';
      sdk.syncHeight();
    }).catch(function (err) {
      sdk.toast(err.message || 'Context unavailable', 'err');
    });
  }
  document.getElementById('btn-refresh').addEventListener('click', function () { render(true); });
  document.getElementById('btn-toast').addEventListener('click', function () {
    sdk.toast('Hello from ' + pluginID, 'ok');
  });
  render(false);
})();
`
	readme := fmt.Sprintf(`# %s (%s)

Static Web UI page plugin for ZTEPlus (`+"`kind: page`"+`, `+"`web_ui.static_dir: \"web\"`"+`, `+"`mount: \"menu\"`"+`).

## Local Preview & Packaging

`+"```sh"+`
rpkg lint -dir .
rpkg dev -dir .
rpkg pack -dir . -out %s.rpkg
`+"```"+`
`, name, id, id)

	return []scaffoldFile{
		{rel: "manifest.json", data: mBytes, mode: 0o644},
		{rel: "web/index.html", data: []byte(indexHTML), mode: 0o644},
		{rel: "web/app.js", data: []byte(appJS), mode: 0o644},
		{rel: "README.md", data: []byte(readme), mode: 0o644},
	}, nil
}

func jsonStringLiteral(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

func buildRuntimeTemplate(id, name string) ([]scaffoldFile, error) {
	manifest := rpkg.Manifest{
		Format:         rpkg.FormatVersion,
		ID:             id,
		Name:           name,
		Version:        "0.1.0",
		MinHostVersion: "2.1.0",
		Description:    "Shared ARM64 runtime package compressed with xz_runtime.",
		Arch:           rpkg.ArchARM64,
		Kind:           rpkg.KindRuntime,
		Entry:          "bin/" + id,
		EntryMode:      rpkg.EntryModeXZRuntime,
	}
	mBytes, err := marshalIndented(manifest)
	if err != nil {
		return nil, err
	}
	buildSH := fmt.Sprintf(`#!/bin/sh
set -eu

# Replace bin/%s.xz with your compressed static ARM64 binary:
#   xz -9 --lzma2=dict=2MiB --check=crc32 -c /path/to/%s-arm64 > bin/%s.xz
# Or pack directly from an uncompressed binary:
#   rpkg pack -dir . -main /path/to/%s-arm64 -xz-entry -out %s.rpkg

echo "Starter runtime script for %s (entry_mode=xz_runtime)."
echo "Consumers declare requires_pkg.id=\"%s\" and read \$RPKG_DEP_BIN."
`, id, id, id, id, id, id, id)
	readme := fmt.Sprintf(`# %s (%s)

Shared ARM64 runtime package (`+"`kind: runtime`"+`, `+"`entry_mode: \"xz_runtime\"`"+`).

## Why `+"`xz_runtime`"+`?

The binary remains compressed as `+"`bin/%s.xz`"+` on flash and is unpacked into tmpfs only when invoked, keeping internal router storage headroom intact.

## Consuming This Runtime from Another Plugin

Declare a flat single-level dependency in the consumer plugin's `+"`manifest.json`"+`:

`+"```json"+`
{
  "requires_pkg": {
    "id": "%s",
    "min_version": "0.1.0",
    "optional": true
  }
}
`+"```"+`

When installed, ZTEPlus injects these environment variables into the consumer process:

- `+"`RPKG_DEP_BIN`"+`: absolute path to the unpacked runtime binary (preferred when present)
- `+"`RPKG_DEP_DIR`"+`: absolute path to the runtime package directory

## Lint & Pack

`+"```sh"+`
rpkg lint -dir .
rpkg pack -dir . -out %s.rpkg
# Replace with a real static ARM64 binary:
rpkg pack -dir . -main /path/to/%s-arm64 -xz-entry -out %s.rpkg
`+"```"+`
`, name, id, id, id, id, id, id)

	return []scaffoldFile{
		{rel: "manifest.json", data: mBytes, mode: 0o644},
		{rel: "bin/" + id + ".xz", data: append([]byte(nil), placeholderRuntimeXZ...), mode: 0o755},
		{rel: "scripts/build-runtime.sh", data: []byte(buildSH), mode: 0o755},
		{rel: "README.md", data: []byte(readme), mode: 0o644},
	}, nil
}
