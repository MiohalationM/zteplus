package server

import (
	_ "embed"
	"net/http"
)

//go:embed assets/rpkg-theme.css
var rpkgSDKThemeCSS []byte

//go:embed assets/rpkg-bridge.js
var rpkgSDKBridgeJS []byte

func (s *Server) handleRPKGSDKTheme(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/css; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "private, max-age=300")
	_, _ = w.Write(rpkgSDKThemeCSS)
}

func (s *Server) handleRPKGSDKBridge(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "private, max-age=300")
	_, _ = w.Write(rpkgSDKBridgeJS)
}
