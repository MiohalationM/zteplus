package server

import (
	"io"
	"mime"
	"net/http"
	"path"
	"path/filepath"
	"strings"

	"zteplus/web"
)

// handleSPA serves the embedded SPA with history fallback.  /api/* never falls
// through to index.html.
func (s *Server) handleSPA(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "only GET/HEAD is supported")
		return
	}
	p := strings.TrimPrefix(path.Clean(r.URL.Path), "/")
	if strings.HasPrefix(p, "api/") {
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
