package server

import (
	_ "embed"
	"net/http"

	"zteplus/internal/model"
)

//go:embed assets/rpkg-theme.css
var rpkgSDKThemeCSS []byte

//go:embed assets/rpkg-bridge.js
var rpkgSDKBridgeJS []byte

type rpkgSDKContextBackend interface {
	RPKGSDKContext() map[string]any
}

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

func (s *Server) handleRPKGSDKContext(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if b, ok := s.be.(rpkgSDKContextBackend); ok {
		writeJSON(w, http.StatusOK, b.RPKGSDKContext())
		return
	}
	hw := s.be.Hardware()
	vendor := "zte"
	if capBe, ok := s.be.(interface{ StockTuningSupported() bool }); ok && !capBe.StockTuningSupported() {
		vendor = "generic"
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"version":       model.Version,
		"lan_bridge":    "br0",
		"lan_cidr":      s.be.Security().LanCIDR,
		"hw_tier":       hw.Tier,
		"vendor":        vendor,
		"usb_present":   hw.USB.Present,
		"usb_connected": hw.USB.ConnectedDevices,
	})
}
