package rpkghost

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"path"
	"path/filepath"
	"strings"
	"time"
)

var (
	pluginUIWriteTimeout      = 60 * time.Second
	pluginUIDownloadTimeout   = 10 * time.Minute
	pluginUIErrorWriteTimeout = 15 * time.Second
)

func isPluginUIUpgradeRequest(r *http.Request) bool {
	if r == nil {
		return false
	}
	return strings.EqualFold(strings.TrimSpace(r.Header.Get("Upgrade")), "websocket")
}

func pluginUIResponseWriteTimeout(req *http.Request, res *http.Response) (time.Duration, bool) {
	if res == nil {
		return pluginUIWriteTimeout, false
	}
	if res.StatusCode == http.StatusSwitchingProtocols {
		return 0, true
	}
	ct := strings.ToLower(strings.TrimSpace(res.Header.Get("Content-Type")))
	if strings.HasPrefix(ct, "text/event-stream") {
		return 0, true
	}
	if !isPluginUIUpgradeRequest(req) {
		disp := strings.ToLower(res.Header.Get("Content-Disposition"))
		if strings.Contains(disp, "attachment") || strings.HasPrefix(ct, "application/octet-stream") {
			return pluginUIDownloadTimeout, false
		}
	}
	return pluginUIWriteTimeout, false
}

// ServeUI serves a plugin's declared Web UI either by reverse-proxying to its
// local HTTP port (static or dynamically allocated) / Unix domain socket, or
// by serving static files from pkg/<static_dir>.
func (m *Manager) ServeUI(w http.ResponseWriter, r *http.Request, id, restPath string) {
	m.mu.Lock()
	p := m.plugins[id]
	if p == nil || p.rec.Manifest.WebUI == nil {
		m.mu.Unlock()
		http.Error(w, "plugin web ui not found", http.StatusNotFound)
		return
	}
	ui := *p.rec.Manifest.WebUI
	ports := p.ports
	running := p.rec.Manifest.Kind == "page" || (p.proc != nil && p.proc.alive())
	isUSB := isUSBRecord(p.rec)
	quarantined := p.usbQuarantined
	var (
		usbMount        string
		usbVolID        string
		usbEjected      bool
		expectedDigests map[string]string
		gen             uint64
	)
	if isUSB {
		gen = p.gen
		if mnt, vid, _, ok := m.usbActiveForLocked(p.rec); ok {
			usbMount, usbVolID = mnt, vid
			usbEjected = m.isVolumeEjectedLocked(vid) || m.isVolumeEjectingLocked(vid)
		} else {
			usbEjected = m.isVolumeEjectedLocked(p.rec.USBVolumeID) || m.isVolumeEjectingLocked(p.rec.USBVolumeID)
		}
		expectedDigests = maps.Clone(p.rec.InstalledFileDigests)
	}
	pkgDir, pkgOK := m.pkgDirForLocked(p.rec)
	m.mu.Unlock()

	if ui.UnixSocket || ui.AutoPort || ui.Port > 0 {
		if !running {
			http.Error(w, "插件尚未运行，请先启动插件后再打开界面", http.StatusServiceUnavailable)
			return
		}
		var (
			target    *url.URL
			transport http.RoundTripper
			err       error
		)
		if ui.UnixSocket {
			sock := ports.adminSocket
			if sock == "" {
				http.Error(w, "插件界面套接字尚未就绪", http.StatusServiceUnavailable)
				return
			}
			target, err = url.Parse("http://unix")
			ut := &http.Transport{
				DisableKeepAlives: true,
				DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
					var d net.Dialer
					return d.DialContext(ctx, "unix", sock)
				},
			}
			defer ut.CloseIdleConnections()
			transport = ut
		} else {
			port := ports.adminPort
			if port == 0 {
				port = ui.Port
			}
			if port <= 0 {
				http.Error(w, "插件动态端口尚未就绪", http.StatusServiceUnavailable)
				return
			}
			target, err = url.Parse(fmt.Sprintf("http://127.0.0.1:%d", port))
		}
		if err != nil {
			http.Error(w, "invalid plugin ui target", http.StatusBadGateway)
			return
		}
		// Clear the outer http.Server WriteTimeout before proxying so SSE,
		// WebSocket upgrades, and slow uploads are not cut short prematurely.
		// ModifyResponse restores a finite deadline for regular HTTP responses
		// so stalled slow consumers cannot pin host goroutines indefinitely.
		rc := http.NewResponseController(w)
		_ = rc.SetWriteDeadline(time.Time{})

		proxy := httputil.NewSingleHostReverseProxy(target)
		proxy.FlushInterval = -1
		if transport != nil {
			proxy.Transport = transport
		}
		origDirector := proxy.Director
		basePrefix := "/api/v1/rpkg-ui/" + id
		proxy.Director = func(req *http.Request) {
			origDirector(req)
			// Never forward ZTEPlus console session cookies to third-party plugin backends.
			req.Header.Del("Cookie")
			req.Header.Del("X-CSRF-Token")
			sub := strings.TrimPrefix(req.URL.Path, basePrefix)
			if sub == "" {
				sub = "/"
			}
			base := ui.Path
			if base == "" {
				base = "/"
			}
			req.URL.Path = singleJoiningSlash(base, sub)
			req.Host = target.Host
			req.Header.Set("Origin", target.String())
		}
		proxy.ModifyResponse = func(res *http.Response) error {
			if len(res.Header.Values("Set-Cookie")) > 0 {
				res.Header.Set("Cache-Control", "no-store")
			}
			res.Header.Del("Set-Cookie")
			if loc := res.Header.Get("Location"); strings.HasPrefix(loc, "/") && !strings.HasPrefix(loc, "//") {
				if prefix := strings.TrimSuffix(ui.Path, "/"); prefix != "" && strings.HasPrefix(loc, prefix+"/") {
					loc = strings.TrimPrefix(loc, prefix)
				}
				res.Header.Set("Location", basePrefix+loc)
			}
			if d, unlimited := pluginUIResponseWriteTimeout(r, res); !unlimited && d > 0 {
				_ = rc.SetWriteDeadline(time.Now().Add(d))
			}
			return nil
		}
		proxy.ErrorHandler = func(rw http.ResponseWriter, _ *http.Request, _ error) {
			_ = http.NewResponseController(rw).SetWriteDeadline(time.Now().Add(pluginUIErrorWriteTimeout))
			http.Error(rw, "无法连接插件后台界面，请稍候重试或查看插件日志", http.StatusBadGateway)
		}
		proxy.ServeHTTP(w, r)
		return
	}

	if ui.StaticDir == "" {
		http.Error(w, "plugin web ui unavailable", http.StatusNotFound)
		return
	}
	if !pkgOK {
		http.Error(w, "USB 存储卷未挂载，暂无法访问插件静态界面", http.StatusServiceUnavailable)
		return
	}
	if isUSB && quarantined {
		http.Error(w, ErrUSBIntegrity.Error(), http.StatusForbidden)
		return
	}
	cleanRest := path.Clean("/" + restPath)
	if cleanRest == "/" {
		cleanRest = "/index.html"
	}
	rel := strings.TrimPrefix(cleanRest, "/")
	if isUSB {
		if usbEjected || usbMount == "" || usbVolID == "" {
			http.Error(w, "USB 存储卷未挂载，暂无法访问插件静态界面", http.StatusServiceUnavailable)
			return
		}
		fullRel := path.Clean(path.Join(ui.StaticDir, rel))
		data, modTime, err := verifyAndReadSingleUSBFile(usbMount, usbVolID, id, expectedDigests, fullRel, maxUSBStaticAssetBytes)
		if err != nil {
			if errors.Is(err, ErrUSBIntegrity) {
				m.quarantineUSB(id, gen)
				http.Error(w, ErrUSBIntegrity.Error(), http.StatusForbidden)
				return
			}
			http.Error(w, "plugin web ui file not found", http.StatusNotFound)
			return
		}
		w.Header().Set("X-Content-Type-Options", "nosniff")
		http.ServeContent(w, r, path.Base(rel), modTime, bytes.NewReader(data))
		return
	}
	rootDir := filepath.Join(pkgDir, filepath.FromSlash(ui.StaticDir))
	full := filepath.Join(rootDir, filepath.FromSlash(rel))
	if !strings.HasPrefix(full, rootDir+string(filepath.Separator)) && full != rootDir {
		http.Error(w, "invalid path", http.StatusBadRequest)
		return
	}
	w.Header().Set("X-Content-Type-Options", "nosniff")
	http.ServeFile(w, r, full)
}

func singleJoiningSlash(a, b string) string {
	aslash := strings.HasSuffix(a, "/")
	bslash := strings.HasPrefix(b, "/")
	switch {
	case aslash && bslash:
		return a + b[1:]
	case !aslash && !bslash:
		return a + "/" + b
	default:
		return a + b
	}
}
