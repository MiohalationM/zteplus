package server

import (
	"net/http"

	"zteplus/internal/config"
	"zteplus/internal/rpkghost"
)

type HealthSample struct {
	HostNetwork      int      `json:"host_network"`
	PluginBootFailed bool     `json:"plugin_boot_failed"`
	AutomationPause  string   `json:"automation_pause,omitempty"`
	Skipped          int      `json:"skipped"`
	LastSkip         string   `json:"last_skip,omitempty"`
	DNSState         string   `json:"dns_state"`
	Queries          int      `json:"recent_queries"`
	QueryFailures    int      `json:"recent_failures"`
	QueryRetries     int      `json:"recent_retries"`
	TaskDelay        string   `json:"task_delay,omitempty"`
	LastFeedUpdate   int64    `json:"last_feed_update,omitempty"`
	AccessV4         string   `json:"access_ipv4,omitempty"`
	AccessV6         string   `json:"access_ipv6,omitempty"`
	RollbackFile     bool     `json:"rollback_file"`
	SharedAccess     int      `json:"shared_access"`
	Epoch            string   `json:"epoch"`
	Sequence         uint64   `json:"sequence"`
	Time             int64    `json:"time"`
	Uptime           int64    `json:"uptime"`
	CPU              *float64 `json:"cpu,omitempty"`
	Memory           uint64   `json:"memory,omitempty"`
	Flash            *int64   `json:"flash,omitempty"`
	Floor            int64    `json:"floor"`
	Conditions       []string `json:"conditions"`
	Checked          int64    `json:"checked"`
	Safe             bool     `json:"safe"`
	Pending          bool     `json:"pending"`
	DNS              bool     `json:"dns"`
	Domains          int      `json:"domains"`
	Errors           int      `json:"errors"`
	Installed        int      `json:"installed"`
	Running          int      `json:"running"`
	Issues           *int     `json:"issues,omitempty"`
	Snapshots        *int     `json:"snapshots,omitempty"`
	Baseline         bool     `json:"baseline"`
	PasswordSet      bool     `json:"admin_set"`
	AIWrite          bool     `json:"ai_write"`
}
type RuleRun struct {
	Trigger string `json:"trigger"`
	Action  string `json:"action"`
	Result  string `json:"result"`
	Time    int64  `json:"time"`
}
type AutomationView struct {
	Rules    []config.Rule          `json:"rules"`
	Targets  []rpkghost.EventTarget `json:"targets,omitempty"`
	History  []RuleRun              `json:"history,omitempty"`
	Current  HealthSample           `json:"current"`
	Previous *HealthSample          `json:"previous,omitempty"`
	Revision string                 `json:"revision"`
}
type automationBackend interface {
	Automation() AutomationView
	SaveAutomation(string, []config.Rule) error
}

func (s *Server) handleAutomation(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	be, ok := s.be.(automationBackend)
	if !ok {
		writeError(w, 503, "unavailable", "此宿主不支持自动化")
		return
	}
	if r.Method == http.MethodPut {
		var req struct {
			Revision string         `json:"revision"`
			Rules    *[]config.Rule `json:"rules"`
		}
		if !decodeJSON(w, r, &req, 8192) {
			return
		}
		if req.Rules == nil || config.ValidateRules(*req.Rules, true) != nil {
			writeError(w, 400, "invalid_rules", "请检查事件、动作、时间和重复规则")
			return
		}
		if err := be.SaveAutomation(req.Revision, *req.Rules); err != nil {
			writeError(w, 409, "rules_changed", "保存失败，请刷新并核对插件运行状态、版本及存储空间")
			return
		}
	}
	writeJSON(w, 200, be.Automation())
}
