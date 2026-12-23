package rpkghost

import (
	"fmt"
	"net/http"
	"net/http/httputil"
	"net/url"
	"path"
	"path/filepath"
	"strings"
)

// ServeUI serves a plugin's declared Web UI either by reverse-proxying to its
// local HTTP port (127.0.0.1:<port>) or by serving static files from pkg/<static_dir>.
func (m *Manager) ServeUI(w http.ResponseWriter, r *http.Request, id, restPath string) {
	m.mu.Lock()
	p := m.plugins[id]
	if p == nil || p.rec.Manifest.WebUI == nil {
		m.mu.Unlock()
		http.Error(w, "plugin web ui not found", http.StatusNotFound)
		return
	}
	ui := *p.rec.Manifest.WebUI
	running := p.rec.Manifest.Kind == "page" || (p.proc != nil && p.proc.alive())
	pkgDir := m.pkgDir(id)
	m.mu.Unlock()

	if ui.Port > 0 {
		if !running {
			http.Error(w, "插件尚未运行，请先启动插件后再打开界面", http.StatusServiceUnavailable)
			return
		}
		target, err := url.Parse(fmt.Sprintf("http://127.0.0.1:%d", ui.Port))
		if err != nil {
			http.Error(w, "invalid plugin ui port", http.StatusBadGateway)
			return
		}
		proxy := httputil.NewSingleHostReverseProxy(target)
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
			res.Header.Del("Set-Cookie")
			if loc := res.Header.Get("Location"); strings.HasPrefix(loc, "/") && !strings.HasPrefix(loc, "//") {
				if prefix := strings.TrimSuffix(ui.Path, "/"); prefix != "" && strings.HasPrefix(loc, prefix+"/") {
					loc = strings.TrimPrefix(loc, prefix)
				}
				res.Header.Set("Location", basePrefix+loc)
			}
			return nil
		}
		proxy.ErrorHandler = func(rw http.ResponseWriter, _ *http.Request, _ error) {
			http.Error(rw, "无法连接插件后台界面，请稍候重试或查看插件日志", http.StatusBadGateway)
		}
		proxy.ServeHTTP(w, r)
		return
	}

	if ui.StaticDir == "" {
		http.Error(w, "plugin web ui unavailable", http.StatusNotFound)
		return
	}
	rootDir := filepath.Join(pkgDir, filepath.FromSlash(ui.StaticDir))
	cleanRest := path.Clean("/" + restPath)
	if cleanRest == "/" {
		cleanRest = "/index.html"
	}
	rel := strings.TrimPrefix(cleanRest, "/")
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
