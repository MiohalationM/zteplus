package server

import (
	"net/http"
)

// DNSUpstreamView is one configured resolver as shown by the console.
type DNSUpstreamView struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Address string `json:"address"`
	Role    string `json:"role"`
	Enabled bool   `json:"enabled"`
}

// DNSHostView is one LAN custom-domain override.
type DNSHostView struct {
	Domain  string `json:"domain"`
	IP      string `json:"ip"`
	Enabled bool   `json:"enabled"`
	Note    string `json:"note,omitempty"`
}

// DNSView is the editable DNS block.
type DNSView struct {
	Strategy       string            `json:"strategy"`
	Upstreams      []DNSUpstreamView `json:"upstreams"`
	Hosts          []DNSHostView     `json:"hosts"`
	StockFallback  bool              `json:"stock_fallback"`
	CacheEnabled   bool              `json:"cache_enabled"`
	CacheSize      int               `json:"cache_size"`
	MinTTL         int               `json:"min_ttl"`
	MaxTTL         int               `json:"max_ttl"`
	AntiPollution  bool              `json:"anti_pollution"`
	AntiDOT        bool              `json:"anti_dot"`
	QuicReject     bool              `json:"quic_reject"`
	AutoProbeHours int               `json:"auto_probe_hours"`
	AutoApply      bool              `json:"auto_apply"`
}

// DNSStatus is the GET /api/v1/dns response.
type DNSStatus struct {
	Config               DNSView             `json:"config"`
	Presets              []DNSViewPreset     `json:"presets"`
	UpstreamsHealth      []DNSUpstreamHealth `json:"upstreams_health"`
	Cache                DNSCacheStatus      `json:"cache"`
	CacheCeiling         int                 `json:"cache_ceiling,omitempty"`
	EffectiveStock       string              `json:"effective_stock"`
	Running              bool                `json:"running"`
	SmartRunning         bool                `json:"smart_running"`
	AppliedStrategy      string              `json:"applied_strategy"`
	ResolverActive       bool                `json:"resolver_active"`
	ProxyReady           bool                `json:"proxy_ready"`
	ProxyMode            string              `json:"proxy_mode,omitempty"`
	ActiveScope          string              `json:"active_scope,omitempty"`
	DNSCaptureActive     bool                `json:"dns_capture_active"`
	LastError            string              `json:"last_error,omitempty"`
	LastAutoProbeAt      string              `json:"last_auto_probe_at,omitempty"`
	NextAutoProbeAt      string              `json:"next_auto_probe_at,omitempty"`
	LastAutoApplyAt      string              `json:"last_auto_apply_at,omitempty"`
	LastAutoApplyStatus  string              `json:"last_auto_apply_status,omitempty"`
	LastAutoApplySummary string              `json:"last_auto_apply_summary,omitempty"`
	AutoProbeRunning     bool                `json:"auto_probe_running,omitempty"`
}

// DNSViewPreset is one built-in recommended upstream.
type DNSViewPreset struct {
	ID       string   `json:"id"`
	Name     string   `json:"name"`
	Address  string   `json:"address"`
	Role     string   `json:"role"`
	Note     string   `json:"note,omitempty"`
	Protocol string   `json:"protocol,omitempty"`
	Group    string   `json:"group,omitempty"`
	Provider string   `json:"provider,omitempty"`
	Tags     []string `json:"tags,omitempty"`
}

// DNSUpstreamHealth is the per-candidate runtime view.
type DNSUpstreamHealth struct {
	ID               string  `json:"id"`
	Name             string  `json:"name"`
	Address          string  `json:"address"`
	Role             string  `json:"role"`
	Queries          int64   `json:"queries"`
	Errors           int64   `json:"errors"`
	ConsecutiveFails int     `json:"consecutive_fails"`
	EWMAMS           float64 `json:"ewma_ms"`
	LastRTTMS        int64   `json:"last_rtt_ms"`
	LastError        string  `json:"last_error,omitempty"`
	LastOK           string  `json:"last_ok,omitempty"`
	CooldownUntil    string  `json:"cooldown_until,omitempty"`
	Tripped          bool    `json:"tripped"`
	SuccessRate      float64 `json:"success_rate"`
	Stock            bool    `json:"stock,omitempty"`
}

// DNSCacheStatus is the in-memory LRU view.
type DNSCacheStatus struct {
	Entries  int     `json:"entries"`
	Capacity int     `json:"capacity"`
	Hits     int64   `json:"hits"`
	Misses   int64   `json:"misses"`
	HitRate  float64 `json:"hit_rate"`
}

// DNSPatch is the PATCH /api/v1/dns body.  A nil field is unchanged.
type DNSPatch struct {
	Strategy       *string            `json:"strategy,omitempty"`
	Upstreams      *[]DNSUpstreamView `json:"upstreams,omitempty"`
	Hosts          *[]DNSHostView     `json:"hosts,omitempty"`
	StockFallback  *bool              `json:"stock_fallback,omitempty"`
	CacheEnabled   *bool              `json:"cache_enabled,omitempty"`
	CacheSize      *int               `json:"cache_size,omitempty"`
	MinTTL         *int               `json:"min_ttl,omitempty"`
	MaxTTL         *int               `json:"max_ttl,omitempty"`
	AntiPollution  *bool              `json:"anti_pollution,omitempty"`
	AntiDOT        *bool              `json:"anti_dot,omitempty"`
	QuicReject     *bool              `json:"quic_reject,omitempty"`
	AutoProbeHours *int               `json:"auto_probe_hours,omitempty"`
	AutoApply      *bool              `json:"auto_apply,omitempty"`
}

// DNSProbeRequest is the POST /api/v1/dns/probe body.
type DNSProbeRequest struct {
	Upstreams []DNSUpstreamView `json:"upstreams,omitempty"`
	Domain    string            `json:"domain,omitempty"`
}

// DNSProbeEntry is one measured candidate.
type DNSProbeEntry struct {
	ID       string   `json:"id,omitempty"`
	Name     string   `json:"name,omitempty"`
	Address  string   `json:"address"`
	Role     string   `json:"role,omitempty"`
	Protocol string   `json:"protocol,omitempty"`
	Group    string   `json:"group,omitempty"`
	OK       bool     `json:"ok"`
	RTTMS    int64    `json:"rtt_ms"`
	ColdMS   int64    `json:"cold_ms,omitempty"`
	RCode    int      `json:"rcode"`
	Answers  []string `json:"answers,omitempty"`
	Error    string   `json:"error,omitempty"`
	ViaProxy bool     `json:"via_proxy,omitempty"`
	Skipped  bool     `json:"skipped,omitempty"`
	Stock    bool     `json:"stock,omitempty"`
}

// DNSProbeResult is the POST /api/v1/dns/probe response.
type DNSProbeResult struct {
	Results                []DNSProbeEntry `json:"results"`
	RecommendedDomestic    []string        `json:"recommended_domestic"`
	RecommendedDomesticUDP []string        `json:"recommended_domestic_udp"`
	RecommendedOverseas    []string        `json:"recommended_overseas"`
	ProxyReady             bool            `json:"proxy_ready"`
}

func (s *Server) handleDNS(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.be.DNS())
}

func (s *Server) handleDNSPatch(w http.ResponseWriter, r *http.Request) {
	var patch DNSPatch
	if !decodeJSON(w, r, &patch, 64*1024) {
		return
	}
	if err := s.be.UpdateDNS(r.Context(), patch); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_dns", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, s.be.DNS())
}

func (s *Server) handleDNSProbe(w http.ResponseWriter, r *http.Request) {
	var req DNSProbeRequest
	if r.Body != nil && r.ContentLength != 0 {
		if !decodeJSON(w, r, &req, 64*1024) {
			return
		}
	}
	result, err := s.be.ProbeDNS(r.Context(), req)
	if err != nil {
		writeError(w, http.StatusBadRequest, "probe_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, result)
}

func (s *Server) handleDNSCacheClear(w http.ResponseWriter, r *http.Request) {
	cleared := s.be.ClearDNSCache()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "cleared": cleared})
}
