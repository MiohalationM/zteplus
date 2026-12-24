package server

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"

	"zteplus/internal/mcp"
	"zteplus/internal/rpkghost"
)

const (
	pluginLogTailMaxLines = 30
	pluginLogTailMaxBytes = 4096
)

type pluginToolStatus struct {
	ID        string `json:"id"`
	Name      string `json:"name,omitempty"`
	Revision  int64  `json:"revision"`
	Publisher string `json:"publisher"`
	Tool      string `json:"tool,omitempty"`
	Enabled   bool   `json:"enabled"`
	Available bool   `json:"available"`
	State     string `json:"state,omitempty"`
}

type pluginToolOutput struct {
	ID             string                   `json:"id"`
	Name           string                   `json:"name,omitempty"`
	Revision       int64                    `json:"revision"`
	Publisher      string                   `json:"publisher"`
	State          string                   `json:"state,omitempty"`
	Available      bool                     `json:"available"`
	RSSBytes       int64                    `json:"rss_bytes"`
	CgroupActive   bool                     `json:"cgroup_active"`
	CPUAffinity    string                   `json:"cpu_affinity,omitempty"`
	CrashCount     int                      `json:"crash_count"`
	LastError      string                   `json:"last_error,omitempty"`
	HealthState    string                   `json:"health_state,omitempty"`
	RuntimeSummary *rpkghost.RuntimeSummary `json:"runtime_summary,omitempty"`
	Network        rpkghost.NetworkStatus   `json:"network"`
	LogTail        *string                  `json:"log_tail,omitempty"`
}

func (s *Server) pluginStatus() []rpkghost.MCPStatus {
	if b, ok := s.be.(interface{ RPKGMCP() []rpkghost.MCPStatus }); ok {
		return b.RPKGMCP()
	}
	return nil
}

func (s *Server) writeAIStatus(w http.ResponseWriter, st AIStatus) {
	st.PluginTools = nil
	for _, p := range s.pluginStatus() {
		st.PluginTools = append(st.PluginTools, pluginToolStatus{ID: p.ID, Name: p.Name, Revision: p.Revision, Publisher: p.Publisher, Tool: p.Tool, Enabled: p.Enabled, Available: p.Available, State: p.State})
	}
	writeJSON(w, http.StatusOK, st)
}

func (s *Server) pluginTools() []mcp.ToolDef {
	var tools []mcp.ToolDef
	for _, p := range s.pluginStatus() {
		if !p.Enabled || p.Tool == "" {
			continue
		}
		name := p.Tool
		tools = append(tools, mcp.ToolDef{
			Name: name, Title: "Plugin status · " + p.ID,
			Description: "Read one separately approved plugin's host-observed state, memory, network hooks, crash/error details, and optional redacted log tail. No commands or configuration.",
			ReadOnly:    true, Idempotent: true,
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"include_logs": map[string]any{
						"type":        "boolean",
						"description": "Set true to include up to the last 30 lines (<= 4 KiB) of secret-redacted in-memory stdout/stderr logs for diagnosis.",
					},
				},
				"additionalProperties": false,
			},
			Handler: func(ctx context.Context, raw json.RawMessage) (mcp.ToolResult, error) {
				var args struct {
					IncludeLogs bool `json:"include_logs"`
				}
				if trimmed := bytes.TrimSpace(raw); len(trimmed) > 0 {
					dec := json.NewDecoder(bytes.NewReader(trimmed))
					dec.DisallowUnknownFields()
					if err := dec.Decode(&args); err != nil {
						return mcp.ErrorResult("参数无效：仅支持可选布尔字段 include_logs"), nil
					}
					if err := dec.Decode(&struct{}{}); err != io.EOF {
						return mcp.ErrorResult("参数无效：仅支持可选布尔字段 include_logs"), nil
					}
				}
				// Re-check the active authorization at invocation, including within a batch.
				for _, current := range s.pluginStatus() {
					if current.Enabled && current.Tool == name {
						out := pluginToolOutput{
							ID:             current.ID,
							Name:           current.Name,
							Revision:       current.Revision,
							Publisher:      current.Publisher,
							State:          current.State,
							Available:      current.Available,
							RSSBytes:       current.RSSBytes,
							CgroupActive:   current.CgroupActive,
							CPUAffinity:    current.CPUAffinity,
							CrashCount:     current.CrashCount,
							LastError:      rpkghost.SanitizeMCPError(current.LastError),
							HealthState:    current.HealthState,
							RuntimeSummary: rpkghost.SanitizeMCPSummary(current.RuntimeSummary),
							Network:        current.Network,
						}
						if args.IncludeLogs {
							if lb, ok := s.be.(rpkgLogTailBackend); ok {
								if tail, err := lb.RPKGRedactedLogTail(current.ID, pluginLogTailMaxLines, pluginLogTailMaxBytes); err == nil {
									out.LogTail = &tail
								}
							}
						}
						return mcp.JSONResult(out, "plugin status"), nil
					}
				}
				return mcp.ErrorResult("插件已停用或授权已变更"), nil
			},
		})
	}
	return tools
}
