package server

import (
	"encoding/json"
	"net/http"

	"zteplus/internal/config"
	"zteplus/internal/core"
)

type SpeedResult struct {
	Name    string `json:"name"`
	Bytes   int64  `json:"bytes"`
	FirstMS int64  `json:"first_ms"`
	TotalMS int64  `json:"total_ms"`
	BPS     int64  `json:"bps"`
	Error   string `json:"error,omitempty"`
}
type SpeedStatus struct {
	ID      string        `json:"id"`
	Running bool          `json:"running"`
	Current string        `json:"current,omitempty"`
	Results []SpeedResult `json:"results"`
}
type RouteState struct {
	Front string `json:"front"`
	Exit  string `json:"exit"`
	State string `json:"state"`
	Delay int    `json:"delay_ms"`
}
type OutletRequest struct {
	Resolve       bool                     `json:"resolve,omitempty"`
	Slot          int                      `json:"slot"`
	Chain         *config.Chain            `json:"chain,omitempty"`
	PreviousChain *config.Chain            `json:"previous_chain,omitempty"`
	Size          int                      `json:"size,omitempty"`
	Names         []string                 `json:"names,omitempty"`
	Region        *string                  `json:"region,omitempty"`
	Disabled      *bool                    `json:"disabled,omitempty"`
	Source        *config.SourcePreference `json:"source,omitempty"`
	Policy        *config.OutletPolicy     `json:"policy,omitempty"`
	Action        string                   `json:"action"`
	Name          string                   `json:"name,omitempty"`
	Sites         *config.SiteRules        `json:"sites,omitempty"`
	Previous      *config.SiteRules        `json:"previous,omitempty"`
}

type SwitchEvent struct {
	Time   int64  `json:"time"`
	Reason string `json:"reason"`
	From   string `json:"from"`
	To     string `json:"to"`
}

type OutletStatus struct {
	DNSAnswers         []string               `json:"dns_answers,omitempty"`
	DNSError           string                 `json:"dns_error,omitempty"`
	DeviceRoutes       map[string]string      `json:"device_routes,omitempty"`
	Connections        *[]json.RawMessage     `json:"connections,omitempty"`
	Filter             *FeedStatus            `json:"filter,omitempty"`
	Chains             [4]config.Chain        `json:"chains,omitzero"`
	Routes             [4]RouteState          `json:"routes,omitzero"`
	Speed              *SpeedStatus           `json:"speed,omitempty"`
	Recent             []SwitchEvent          `json:"-"`
	Issue              string                 `json:"issue,omitempty"`
	Policy             config.OutletPolicy    `json:"policy"`
	Busy               bool                   `json:"busy,omitempty"`
	Nodes              map[string]NodeQuality `json:"-"`
	Retried            bool                   `json:"retried,omitempty"`
	Custom             bool                   `json:"custom"`
	Daily              bool                   `json:"daily"`
	Automatic          bool                   `json:"automatic"`
	ChinaIPRulesReady  bool                   `json:"china_ip_rules_ready"`
	ChinaIPRulesLoaded *int                   `json:"china_ip_rules_loaded,omitempty"`
	Delay              int                    `json:"delay_ms"`
	Checked            int64                  `json:"checked"`
	Failures           int                    `json:"failures"`
	Switches           int                    `json:"switches"`
	Sites              config.SiteRules       `json:"-"` // Only expose private domains to the signed-in console.
}

type NodeQuality struct {
	SpeedBPS     int64  `json:"speed_bps,omitempty"`
	Grade        string `json:"grade,omitempty"`
	Source       string `json:"source,omitempty"`
	Corrected    bool   `json:"corrected,omitempty"`
	Disabled     bool   `json:"disabled,omitempty"`
	Region       string `json:"region,omitempty"`
	Samples      int    `json:"samples,omitempty"`
	Passed       int    `json:"passed,omitempty"`
	Median       int    `json:"median,omitempty"`
	P90          int    `json:"p90,omitempty"`
	Slow         int    `json:"slow,omitempty"`
	DownBPS      uint64 `json:"down_bps,omitempty"`
	UpBPS        uint64 `json:"up_bps,omitempty"`
	TrafficReady bool   `json:"traffic_ready,omitempty"`
}

// Share the same hints between the console picker and automatic failover.
func NoticeMarkers() []string {
	return []string{"剩余流量", "流量剩余", "重置", "到期", "过期时间", "traffic left", "next reset", "expire:"}
}

func (s *Server) handleOutlet(w http.ResponseWriter, r *http.Request) {
	var req OutletRequest
	if r.Method == http.MethodPost && !decodeJSON(w, r, &req, 128<<10) {
		return
	}
	if r.URL.Path == "/api/v1/proxy/nodes" && r.Method == http.MethodPost {
		req.Action = "nodes"
	}
	if r.URL.Path == "/api/v1/proxy/speedtest" {
		if r.Method == http.MethodGet {
			req.Action = "speed"
		} else if req.Action != "cancel" {
			req.Action = "download"
		}
	}
	if r.URL.Path == "/api/v1/proxy/chains" && r.Method == http.MethodPost && req.Action != "test-chain" {
		req.Action = "chain"
	}
	st, err := s.be.Outlet(r.Context(), req)
	if err != nil {
		writeError(w, 400, "outlet_failed", err.Error())
		return
	}
	writeJSON(w, 200, struct {
		OutletStatus
		Recent        []SwitchEvent          `json:"recent,omitempty"`
		Nodes         map[string]NodeQuality `json:"nodes,omitempty"`
		Domains       []string               `json:"domains"`
		LocalDomains  []string               `json:"local_domains,omitempty"`
		Sites         config.SiteRules       `json:"sites"`
		SceneRules    []SceneRuleView        `json:"scene_rules"`
		NoticeMarkers []string               `json:"notice_markers"`
	}{st, st.Recent, st.Nodes, core.DailyDomains(), core.LocalDomains(), st.Sites,
		SceneRuleViews(st.Sites.Scenes), NoticeMarkers()})
}

// SceneRuleView is one active grey-zone rule group, served so the console's
// site preview never has to duplicate the backend domain lists.
type SceneRuleView struct {
	ID      string   `json:"id"`
	Label   string   `json:"label"`
	Mode    string   `json:"mode"`
	Target  string   `json:"target"`
	Domains []string `json:"domains"`
}

// SceneRuleViews converts the persisted scene choice into API descriptors.
func SceneRuleViews(sc config.SiteScenes) []SceneRuleView {
	rules := core.SceneDescriptors(core.Scenes{
		Apple: sc.Apple, Microsoft: sc.Microsoft, Steam: sc.Steam,
	})
	out := make([]SceneRuleView, 0, len(rules))
	for _, rule := range rules {
		out = append(out, SceneRuleView{
			ID: rule.ID, Label: rule.Label, Mode: rule.Mode, Target: rule.Target,
			Domains: rule.Domains,
		})
	}
	return out
}
