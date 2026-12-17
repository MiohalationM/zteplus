package server

import (
	"io"
	"mime"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strings"

	"zteplus/web"
)

// handleSPA serves the embedded SPA with history fallback.  /api/* and /panel/*
// never fall through to index.html.
func (s *Server) handleSPA(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "only GET/HEAD is supported")
		return
	}
	p := strings.TrimPrefix(path.Clean(r.URL.Path), "/")
	if strings.HasPrefix(p, "api/") || strings.HasPrefix(p, "panel/") {
		http.NotFound(w, r)
		return
	}
	dist := web.Dist()
	serve := func(name string) bool {
		f, err := dist.Open(name)
		if err != nil {
			return false
		}
		defer f.Close()
		st, err := f.Stat()
		if err != nil || st.IsDir() {
			return false
		}
		w.Header().Set("Content-Type", contentType(name))
		if strings.HasPrefix(name, "assets/") {
			w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
		} else {
			w.Header().Set("Cache-Control", "no-cache")
		}
		http.ServeContent(w, r, name, st.ModTime(), f.(io.ReadSeeker))
		return true
	}
	if p == "" {
		if !serve("index.html") {
			http.NotFound(w, r)
		}
		return
	}
	if serve(p) {
		return
	}
	// History fallback: unknown non-asset path returns the SPA shell.
	if serve("index.html") {
		return
	}
	http.NotFound(w, r)
}

func contentType(name string) string {
	ext := strings.ToLower(filepath.Ext(name))
	switch ext {
	case ".js", ".mjs":
		return "text/javascript; charset=utf-8"
	case ".css":
		return "text/css; charset=utf-8"
	case ".svg":
		return "image/svg+xml"
	case ".json":
		return "application/json; charset=utf-8"
	case ".wasm":
		return "application/wasm"
	case ".woff2":
		return "font/woff2"
	}
	if ct := mime.TypeByExtension(ext); ct != "" {
		return ct
	}
	return "application/octet-stream"
}

// handlePanel serves pre-gzipped zashboard assets directly from --panel-dir.
// A ".gz" sibling is preferred and streamed with Content-Encoding: gzip, which
// keeps tmpfs usage at zero (zashboard dist-no-fonts: ~2.75 MiB pre-gzipped).
func (s *Server) handlePanel(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "only GET/HEAD is supported")
		return
	}
	dir := s.cfg.PanelDir
	if dir == "" {
		writeError(w, http.StatusNotFound, "panel_disabled", "zashboard panel is not installed (--panel-dir is empty)")
		return
	}
	rel := strings.TrimPrefix(path.Clean("/"+strings.TrimPrefix(r.URL.Path, "/panel/")), "/")
	if rel == "" || rel == "." {
		rel = "index.html"
	}
	if strings.Contains(rel, "..") {
		writeError(w, http.StatusBadRequest, "invalid_path", "path traversal rejected")
		return
	}
	acceptsGzip := strings.Contains(r.Header.Get("Accept-Encoding"), "gzip")
	base := filepath.Join(dir, filepath.FromSlash(rel))

	tryFile := func(name string, gz bool) bool {
		st, err := os.Stat(name)
		if err != nil || st.IsDir() {
			return false
		}
		f, err := os.Open(name)
		if err != nil {
			return false
		}
		defer f.Close()
		if gz {
			w.Header().Set("Content-Encoding", "gzip")
			w.Header().Set("Vary", "Accept-Encoding")
		}
		w.Header().Set("Content-Type", contentType(strings.TrimSuffix(rel, ".gz")))
		if strings.HasPrefix(rel, "assets/") {
			w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
		} else {
			w.Header().Set("Cache-Control", "no-cache")
		}
		http.ServeContent(w, r, rel, st.ModTime(), f)
		return true
	}
	if acceptsGzip && tryFile(base+".gz", true) {
		return
	}
	if tryFile(base, false) {
		return
	}
	// SPA fallback for zashboard's history routes.
	if acceptsGzip && tryFile(filepath.Join(dir, "index.html.gz"), true) {
		return
	}
	if tryFile(filepath.Join(dir, "index.html"), false) {
		return
	}
	http.NotFound(w, r)
}

// handleCoreProxy reverse-proxies /api/core/* to the loopback core API,
// including WebSocket upgrades.  Only session-authenticated same-origin
// callers reach this handler (see coreProxyAuth).
func (s *Server) handleCoreProxy(w http.ResponseWriter, r *http.Request) {
	if s.cfg.CoreAPIBase == "" {
		writeError(w, http.StatusServiceUnavailable, "core_api_disabled", "core API is not configured")
		return
	}
	target, err := url.Parse(s.cfg.CoreAPIBase)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "bad_core_api", err.Error())
		return
	}
	if isWebSocket(r) && !s.wsOriginAllowed(r) {
		writeError(w, http.StatusForbidden, "origin_invalid", "WebSocket Origin rejected")
		return
	}
	rp := &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.Out.URL.Scheme = target.Scheme
			pr.Out.URL.Host = target.Host
			pr.Out.URL.Path = strings.TrimPrefix(pr.In.URL.Path, "/api/core")
			pr.Out.URL.RawPath = strings.TrimPrefix(pr.In.URL.RawPath, "/api/core")
			if pr.Out.URL.Path == "" {
				pr.Out.URL.Path = "/"
			}
			pr.Out.Host = target.Host
			pr.Out.Header.Del("Cookie")
			if s.cfg.CoreAPISecret != "" {
				pr.Out.Header.Set("Authorization", "Bearer "+s.cfg.CoreAPISecret)
				if q := pr.Out.URL.Query(); q.Has("token") {
					q.Set("token", s.cfg.CoreAPISecret)
					pr.Out.URL.RawQuery = q.Encode()
				}
			} else {
				pr.Out.Header.Del("Authorization")
			}
		},
		Transport:     s.coreTransport,
		FlushInterval: -1, // immediate flush for streams/WebSocket
		ErrorHandler: func(w http.ResponseWriter, req *http.Request, err error) {
			writeError(w, http.StatusBadGateway, "core_unreachable", err.Error())
		},
	}
	rp.ServeHTTP(w, r)
}

func isWebSocket(r *http.Request) bool {
	if !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
		return false
	}
	return headerContainsToken(r.Header.Get("Connection"), "upgrade")
}

func headerContainsToken(h, token string) bool {
	for _, part := range strings.Split(h, ",") {
		if strings.EqualFold(strings.TrimSpace(part), token) {
			return true
		}
	}
	return false
}

func (s *Server) wsOriginAllowed(r *http.Request) bool {
	origin := r.Header.Get("Origin")
	if origin == "" {
		return false // browsers always send Origin for WebSocket
	}
	u, err := url.Parse(origin)
	if err != nil {
		return false
	}
	for _, t := range s.cfg.TrustedOrigins {
		if strings.EqualFold(t, origin) {
			return true
		}
	}
	return strings.EqualFold(u.Host, r.Host)
}
