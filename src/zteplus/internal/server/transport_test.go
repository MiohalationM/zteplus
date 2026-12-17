package server

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestPanelRequestsReuseCoreConnection(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Test-Connection", r.RemoteAddr)
		_, _ = w.Write([]byte(`{}`))
	}))
	defer upstream.Close()
	s := New(nil, Config{CoreAPIBase: upstream.URL})
	defer s.coreTransport.CloseIdleConnections()
	var first string
	for _, endpoint := range []string{"version", "configs", "proxies"} {
		w := httptest.NewRecorder()
		s.handleCoreProxy(w, httptest.NewRequest(http.MethodGet, "/api/core/"+endpoint, nil))
		addr := w.Header().Get("X-Test-Connection")
		if w.Code != 200 || addr == "" || (first != "" && first != addr) {
			t.Fatalf("%s returned %d on %q, first connection %q", endpoint, w.Code, addr, first)
		}
		first = addr
	}
}
