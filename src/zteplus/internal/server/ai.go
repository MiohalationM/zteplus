package server

import (
	"context"
	"crypto/subtle"
	_ "embed"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"zteplus/internal/mcp"
	"zteplus/internal/stocktune"
	"zteplus/internal/stockweb"
)

//go:embed assets/zteplus-router-SKILL.md
var aiRouterSkillMarkdown string

const (
	// AIEndpointPath is the Streamable HTTP MCP path served by the LAN console.
	AIEndpointPath = "/api/v1/mcp"

	// Tool catalog counts exposed in AIStatus.
	AIToolCount         = 33
	AIReadToolCount     = 20
	AIWriteToolCount    = 13
	AIStockToolCount    = 6
	AIStockWebToolCount = 2
)

// AIToolItem describes one selectable MCP tool in the admin UI and status API.
type AIToolItem struct {
	Name        string `json:"name"`
	Category    string `json:"category"` // system | stock_diagnostics | network | dns_adblock | devices_config | stock_tuning | stock_web
	Label       string `json:"label"`
	Description string `json:"description"`
	Write       bool   `json:"write"`
	StockTuning bool   `json:"stock_tuning,omitempty"`
	StockWeb    bool   `json:"stock_web,omitempty"`
	Enabled     bool   `json:"enabled"`
}

var aiToolCatalog = []AIToolItem{
	// 1. System & Logs (6 read-only)
	{Name: "router_status", Category: "system", Label: "路由器状态总览", Description: "查看运行状态、流量、存储、插件与告警", Write: false},
	{Name: "router_digest", Category: "system", Label: "紧凑全局诊断摘要", Description: "一次性聚合健康、流量/PCDN 怀疑、设备速率来源、DNS 统计、异常快照、Wi-Fi 质量与错误摘要", Write: false},
	{Name: "router_doctor", Category: "system", Label: "四项网络体检", Description: "检测系统时钟、WAN、DNS 与闪存健康", Write: false},
	{Name: "router_logs", Category: "system", Label: "系统与操作日志", Description: "读取脱敏后的主程序/启动/内核/U盘归档日志、操作时间线与告警事件", Write: false},
	{Name: "router_iptables_stats", Category: "system", Label: "防火墙与连接追踪", Description: "查看 ZTEPLUS 防火墙链计数、conntrack 明细及按设备聚合摘要", Write: false},
	{Name: "traffic_stats", Category: "system", Label: "实时流量与负载趋势", Description: "查看 WAN 速率、历史趋势、15 分钟遥测桶、异常快照与分设备流量统计", Write: false},

	// 2. Capture & Active Probe (2 read-only)
	{Name: "net_capture", Category: "network", Label: "实时轻量抓包", Description: "抓取局域网 DNS、TLS SNI、TCP 握手与 ICMP 异常包", Write: false},
	{Name: "net_probe", Category: "network", Label: "主动连通性探测", Description: "对比多组 DNS 解析及直连 TCP/TLS/HTTP 耗时", Write: false},

	// 3. DNS & Adblock (5 read-only + 2 write)
	{Name: "dns_status", Category: "dns_adblock", Label: "查看 DNS 优选配置", Description: "获取上游列表、测速策略、内网 Hosts 与自动优选状态", Write: false},
	{Name: "dns_probe", Category: "dns_adblock", Label: "测速 DNS 上游", Description: "并发测试当前与候选 DNS 上游延迟与可用性", Write: false},
	{Name: "dns_logs", Category: "dns_adblock", Label: "查询实时 DNS 日志", Description: "按域名、设备、动作或监听端口筛选最近 500 条解析记录", Write: false},
	{Name: "adblock_status", Category: "dns_adblock", Label: "查看去广告列表与预算", Description: "查看 16 个规则槽位、合并规则数、闪存预算、黑白名单及预设目录", Write: false},
	{Name: "adblock_lookup", Category: "dns_adblock", Label: "去广告与 Hosts 反查", Description: "检查域名是否命中广告规则、黑白名单或内网 Hosts", Write: false},
	{Name: "dns_update", Category: "dns_adblock", Label: "修改 DNS 配置", Description: "调整上游服务器、测速策略、自动优选、缓存与内网 Hosts", Write: true},
	{Name: "adblock_control", Category: "dns_adblock", Label: "控制去广告规则", Description: "开关去广告、增删单个预设/自定义列表、黑白名单与立即刷新", Write: true},

	// 4. Devices, Utilities & Bulk Config Push (3 read-only + 4 write)
	{Name: "devices_list", Category: "devices_config", Label: "联网设备与工具状态", Description: "查看局域网设备列表、上网方式及实用工具开关状态", Write: false},
	{Name: "config_export", Category: "devices_config", Label: "导出脱敏配置快照", Description: "导出不含密码与密钥的完整可移植配置", Write: false},
	{Name: "config_backups_list", Category: "devices_config", Label: "查看内置配置快照", Description: "查看路由器闪存中的内置配置快照、基线标记与硬件自适应存储预算", Write: false},
	{Name: "device_update", Category: "devices_config", Label: "修改设备策略", Description: "为指定设备设置域名过滤、游戏直连、上网暂停或备注名", Write: true},
	{Name: "utilities_manage", Category: "devices_config", Label: "控制实用工具", Description: "管理 SideStore 局域网续签、WOL 唤醒、IPv6 与时钟同步", Write: true},
	{Name: "config_push", Category: "devices_config", Label: "批量配置预览与下发", Description: "支持 dry_run 差异预览与自动保护快照后一键下发多模块配置", Write: true},
	{Name: "config_backup", Category: "devices_config", Label: "管理与恢复配置快照", Description: "创建/锁定基线、预览差异、热恢复或删除内置配置快照", Write: true},

	// 5. Stock router diagnostics (Level 1, no write or tuning permission).
	{Name: "stock_wifi_status", Category: "stock_diagnostics", Label: "原厂 Wi-Fi 射频与客户端遥测", Description: "按频段汇总信号和速率，也可查看无线终端明细、信道与频宽", Write: false},
	{Name: "stock_hardware_perf", Category: "stock_diagnostics", Label: "原厂网口与硬件状态", Description: "网口、IPv4/IPv6 路由、DHCP 地址池、无线链路、校时、硬件转发与温度", Write: false},
	{Name: "stock_csp_inspect", Category: "stock_diagnostics", Label: "原厂配置表只读检查", Description: "只读查询原厂白名单表，WAN 检测、IP 和 PPP 表仅返回各自允许的状态字段", Write: false},

	// 6. Controlled Level-3 tuning.
	{Name: "stock_runtime_tune", Category: "stock_tuning", Label: "原厂内核网络运行时调优", Description: "内存态调整 conntrack 上限、TCP/UDP 超时与网卡 RPS 多核分发（重启自动还原）", Write: true, StockTuning: true},
	{Name: "stock_wifi_tune", Category: "stock_tuning", Label: "原厂 Wi-Fi 射频参数调优", Description: "修改合法信道、频宽与功率档位（两阶段就绪感知自动回滚，绝不修改密码/SSID）", Write: true, StockTuning: true},
	{Name: "stock_dhcp_leases", Category: "stock_tuning", Label: "原厂 DHCP 静态 IP 绑定", Description: "查看、新增或删除局域网 MAC-IP 静态绑定（带自动回滚与网段校验）", Write: true, StockTuning: true},
	{Name: "stock_port_forward", Category: "stock_tuning", Label: "原厂端口转发与 UPnP", Description: "管理外网端口映射与 UPnP（永久禁止暴露 22/80/9099 等管理端口）", Write: true, StockTuning: true},
	{Name: "stock_system_prefs", Category: "stock_tuning", Label: "原厂指示灯与动态 QoS 偏好", Description: "控制面板指示灯开关与原厂动态 QoS 带宽偏好", Write: true, StockTuning: true},
	{Name: "stock_tuning_control", Category: "stock_tuning", Label: "底层调优事务确认与一键回滚", Description: "查询待确认事务状态、确认保留、立即撤回或一键还原全部底层调优至出厂基线", Write: true, StockTuning: true},

	// 7. Stock :80 web admin bridge (verified isolated 0600 credential, on-demand login/logout).
	{Name: "stock_web_status", Category: "stock_web", Label: "原厂网页高级设置查询", Description: "按需登录原厂后台查询 NAT 类型、防火墙防攻击、定时重启、Mesh 漫游阈值、DMZ、按 MAC 限速与 Samba 开关（绝不读取密码）", Write: false, StockWeb: true},
	{Name: "stock_web_manage", Category: "stock_web", Label: "原厂网页高级设置修改", Description: "修改 NAT 类型、防火墙、定时重启、Mesh 漫游阈值、DMZ、按 MAC 限速与 Samba 开关（默认 dry_run 预览，用完即退，绝不改密码/拨号）", Write: true, StockWeb: true},
}

var aiToolIndex = func() map[string]AIToolItem {
	m := make(map[string]AIToolItem, len(aiToolCatalog))
	for _, item := range aiToolCatalog {
		m[item.Name] = item
	}
	return m
}()

// AIToolCatalog returns a copy of the ordered 30-tool catalog.
func AIToolCatalog() []AIToolItem {
	return slices.Clone(aiToolCatalog)
}

// IsKnownAITool reports whether name is a registered ZTEPlus MCP tool.
func IsKnownAITool(name string) bool {
	_, ok := aiToolIndex[strings.TrimSpace(name)]
	return ok
}

// NormalizeDisabledTools validates, deduplicates, and sorts a disabled_tools list.
func NormalizeDisabledTools(raw []string) ([]string, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	seen := make(map[string]struct{}, len(raw))
	out := make([]string, 0, len(raw))
	for _, item := range raw {
		name := strings.TrimSpace(item)
		if name == "" {
			continue
		}
		if !IsKnownAITool(name) {
			return nil, fmt.Errorf("未知的 MCP 工具名: %s", name)
		}
		if _, dup := seen[name]; dup {
			continue
		}
		seen[name] = struct{}{}
		out = append(out, name)
	}
	slices.Sort(out)
	if len(out) == 0 {
		return nil, nil
	}
	return out, nil
}

// BuildAIToolStates computes effective per-tool enablement and live enabled counts.
func BuildAIToolStates(allowWrite, allowStockTuning bool, disabled []string) (tools []AIToolItem, cleanDisabled []string, enabledRead, enabledWrite int) {
	return BuildAIToolStatesWithStockWeb(allowWrite, allowStockTuning, false, disabled)
}

// BuildAIToolStatesWithStockWeb computes per-tool enablement including stock :80 web tools.
func BuildAIToolStatesWithStockWeb(allowWrite, allowStockTuning, allowStockWeb bool, disabled []string) (tools []AIToolItem, cleanDisabled []string, enabledRead, enabledWrite int) {
	disSet := make(map[string]bool, len(disabled))
	for _, item := range disabled {
		name := strings.TrimSpace(item)
		if _, ok := aiToolIndex[name]; ok && !disSet[name] {
			disSet[name] = true
			cleanDisabled = append(cleanDisabled, name)
		}
	}
	slices.Sort(cleanDisabled)
	if cleanDisabled == nil {
		cleanDisabled = []string{}
	}

	tools = make([]AIToolItem, len(aiToolCatalog))
	for i, item := range aiToolCatalog {
		item.Enabled = (!item.Write || allowWrite) &&
			(!item.StockTuning || (allowWrite && allowStockTuning)) &&
			(!item.StockWeb || allowStockWeb) &&
			!disSet[item.Name]
		if item.Enabled {
			if item.Write {
				enabledWrite++
			} else {
				enabledRead++
			}
		}
		tools[i] = item
	}
	return tools, cleanDisabled, enabledRead, enabledWrite
}

// AIAuthConfig is the lightweight auth snapshot queried on every /api/v1/mcp call.
type AIAuthConfig struct {
	Enabled                 bool
	AllowWrite              bool
	AllowStockTuning        bool
	StockTuningLockedReason string
	AllowStockWeb           bool
	StockWebLockedReason    string
	Token                   string
	DisabledTools           []string
}

// AIAuditEvent records one MCP tools/call invocation in the in-memory ring.
type AIAuditEvent struct {
	Time       string `json:"time"`
	Tool       string `json:"tool"`
	Write      bool   `json:"write"`
	ClientIP   string `json:"client_ip,omitempty"`
	OK         bool   `json:"ok"`
	Summary    string `json:"summary,omitempty"`
	Error      string `json:"error,omitempty"`
	DurationMS int64  `json:"duration_ms,omitempty"`
}

// AIStatus is returned by GET/PATCH /api/v1/ai and token management endpoints.
type AIStatus struct {
	PluginTools       []pluginToolStatus  `json:"plugin_tools,omitempty"`
	Enabled           bool                `json:"enabled"`
	AllowWrite        bool                `json:"allow_write"`
	AllowStockTuning  bool                `json:"allow_stock_tuning"`
	AllowStockWeb     bool                `json:"allow_stock_web"`
	Configured        bool                `json:"configured"`
	Token             string              `json:"token,omitempty"`
	MaskedToken       string              `json:"masked_token,omitempty"`
	EndpointPath      string              `json:"endpoint_path"`
	ToolCount         int                 `json:"tool_count"`
	ReadTools         int                 `json:"read_tools"`
	WriteTools        int                 `json:"write_tools"`
	StockTools        int                 `json:"stock_tools"`
	StockWebTools     int                 `json:"stock_web_tools"`
	EnabledToolCount  int                 `json:"enabled_tool_count"`
	EnabledReadTools  int                 `json:"enabled_read_tools"`
	EnabledWriteTools int                 `json:"enabled_write_tools"`
	DisabledTools     []string            `json:"disabled_tools"`
	Tools             []AIToolItem        `json:"tools"`
	StockTuning       stocktune.Status    `json:"stock_tuning"`
	StockWeb          stockweb.StatusView `json:"stock_web"`
	LastUsedAt        string              `json:"last_used_at,omitempty"`
	LastClientIP      string              `json:"last_client_ip,omitempty"`
	TotalCalls        int64               `json:"total_calls"`
	WriteCalls        int64               `json:"write_calls"`
	RecentCalls       []AIAuditEvent      `json:"recent_calls"`
}

// AIPatch is the PATCH /api/v1/ai request payload.
type AIPatch struct {
	Enabled          *bool     `json:"enabled,omitempty"`
	AllowWrite       *bool     `json:"allow_write,omitempty"`
	AllowStockTuning *bool     `json:"allow_stock_tuning,omitempty"`
	AllowStockWeb    *bool     `json:"allow_stock_web,omitempty"`
	DisabledTools    *[]string `json:"disabled_tools,omitempty"`
}

// ---- Admin AI endpoints (session + CSRF only; never AI Bearer auth) ----

func (s *Server) handleAIGet(w http.ResponseWriter, r *http.Request) {
	s.writeAIStatus(w, s.be.AIStatus())
}

func (s *Server) handleAISkillGet(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if r.URL.Query().Get("download") == "1" {
		w.Header().Set("Content-Disposition", `attachment; filename="SKILL.md"`)
	}
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(aiRouterSkillMarkdown))
}

func (s *Server) handleAIPatch(w http.ResponseWriter, r *http.Request) {
	var patch AIPatch
	if !decodeJSON(w, r, &patch, 8192) {
		return
	}
	if patch.Enabled == nil && patch.AllowWrite == nil && patch.AllowStockTuning == nil && patch.AllowStockWeb == nil && patch.DisabledTools == nil {
		writeError(w, http.StatusBadRequest, "invalid_ai_patch", "请提供 enabled、allow_write、allow_stock_tuning、allow_stock_web 或 disabled_tools 字段")
		return
	}
	st, err := s.be.UpdateAI(patch)
	if err != nil {
		writeError(w, http.StatusBadRequest, "ai_update_failed", err.Error())
		return
	}
	s.writeAIStatus(w, st)
}

func (s *Server) handleAITokenRotate(w http.ResponseWriter, r *http.Request) {
	st, err := s.be.RotateAIToken()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "ai_token_rotate_failed", err.Error())
		return
	}
	s.writeAIStatus(w, st)
}

func (s *Server) handleAITokenDelete(w http.ResponseWriter, r *http.Request) {
	st, err := s.be.DeleteAIToken()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "ai_token_delete_failed", err.Error())
		return
	}
	s.writeAIStatus(w, st)
}

type stockTuningTxRequest struct {
	TransactionID string `json:"transaction_id,omitempty"`
	TxID          string `json:"tx_id,omitempty"`
}

func (r stockTuningTxRequest) resolvedID() (string, error) {
	a := strings.TrimSpace(r.TransactionID)
	b := strings.TrimSpace(r.TxID)
	if a != "" && b != "" && a != b {
		return "", errors.New("transaction_id 与 tx_id 不一致")
	}
	if a != "" {
		return a, nil
	}
	return b, nil
}

func (s *Server) handleStockTuningGet(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.be.StockTuningStatus())
}

func (s *Server) handleStockTuningConfirm(w http.ResponseWriter, r *http.Request) {
	var req stockTuningTxRequest
	if !decodeOptionalJSON(w, r, &req, 4096) {
		return
	}
	txID, err := req.resolvedID()
	if err != nil {
		writeError(w, http.StatusBadRequest, "stock_tuning_confirm_failed", err.Error())
		return
	}
	res, err := s.be.StockTuningConfirm(r.Context(), txID)
	if err != nil {
		writeError(w, http.StatusBadRequest, "stock_tuning_confirm_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleStockTuningCancel(w http.ResponseWriter, r *http.Request) {
	var req stockTuningTxRequest
	if !decodeOptionalJSON(w, r, &req, 4096) {
		return
	}
	txID, err := req.resolvedID()
	if err != nil {
		writeError(w, http.StatusBadRequest, "stock_tuning_cancel_failed", err.Error())
		return
	}
	res, err := s.be.StockTuningCancel(r.Context(), txID)
	if err != nil {
		writeError(w, http.StatusBadRequest, "stock_tuning_cancel_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleStockTuningRollbackAll(w http.ResponseWriter, r *http.Request) {
	res, err := s.be.StockTuningRollbackAll(r.Context())
	if err != nil {
		writeError(w, http.StatusBadRequest, "stock_tuning_rollback_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}

type stockWebBackend interface {
	StockWebStatus() stockweb.StatusView
	VerifyStockWeb(ctx context.Context, password string, useSaved, enable bool) (AIStatus, error)
	ClearStockWebCredential() (AIStatus, error)
	ReadStockWeb(ctx context.Context, sections []string) (stockweb.Snapshot, error)
	ManageStockWeb(ctx context.Context, req stockweb.ManageRequest) (stockweb.ManageResult, error)
}

type stockWebVerifyRequest struct {
	Password string `json:"password,omitempty"`
	UseSaved bool   `json:"use_saved,omitempty"`
	Enable   *bool  `json:"enable,omitempty"`
}

func (s *Server) handleStockWebVerify(w http.ResponseWriter, r *http.Request) {
	sw, ok := s.be.(stockWebBackend)
	if !ok {
		writeError(w, http.StatusNotImplemented, "stock_web_unsupported", "当前平台不支持原厂网页接口控制")
		return
	}
	var req stockWebVerifyRequest
	if !decodeJSON(w, r, &req, 4096) {
		return
	}
	enable := true
	if req.Enable != nil {
		enable = *req.Enable
	}
	st, err := sw.VerifyStockWeb(r.Context(), req.Password, req.UseSaved, enable)
	if err != nil {
		writeError(w, http.StatusBadRequest, "stock_web_verify_failed", err.Error())
		return
	}
	s.writeAIStatus(w, st)
}

func (s *Server) handleStockWebCredDelete(w http.ResponseWriter, r *http.Request) {
	sw, ok := s.be.(stockWebBackend)
	if !ok {
		writeError(w, http.StatusNotImplemented, "stock_web_unsupported", "当前平台不支持原厂网页接口控制")
		return
	}
	st, err := sw.ClearStockWebCredential()
	if err != nil {
		writeError(w, http.StatusBadRequest, "stock_web_clear_failed", err.Error())
		return
	}
	s.writeAIStatus(w, st)
}

// ---- /api/v1/mcp Bearer auth & Streamable HTTP entrypoint ----

func (s *Server) aiAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		cfg := s.be.AIAuthConfig()
		if !cfg.Enabled || cfg.Token == "" {
			writeError(w, http.StatusForbidden, "ai_disabled", "AI / MCP 接口未启用")
			return
		}
		// Reject cross-site browser origins (DNS rebinding / CSRF guard);
		// CLI and IDE MCP clients omit Origin and pass cleanly.
		if r.Header.Get("Origin") != "" && !s.originAllowed(r) {
			writeError(w, http.StatusForbidden, "origin_invalid", "cross-origin request rejected")
			return
		}
		// Never accept tokens via query string (avoid leaks in logs/history).
		if r.URL.Query().Has("token") {
			w.Header().Set("WWW-Authenticate", `Bearer realm="zteplus-mcp"`)
			writeError(w, http.StatusUnauthorized, "unauthorized", "query-string token is not allowed; send Authorization: Bearer header")
			return
		}
		got, ok := parseBearerToken(r.Header.Get("Authorization"))
		if !ok || subtle.ConstantTimeCompare([]byte(got), []byte(cfg.Token)) != 1 {
			w.Header().Set("WWW-Authenticate", `Bearer realm="zteplus-mcp"`)
			writeError(w, http.StatusUnauthorized, "unauthorized", "invalid AI bearer token")
			return
		}
		next(w, r)
	}
}

func parseBearerToken(header string) (string, bool) {
	header = strings.TrimSpace(header)
	if len(header) < 7 || !strings.EqualFold(header[:7], "bearer ") {
		return "", false
	}
	tok := strings.TrimSpace(header[7:])
	if tok == "" {
		return "", false
	}
	return tok, true
}

func applyAIAuthToCallContext(base mcp.CallContext, cfg AIAuthConfig) mcp.CallContext {
	var disabledMap map[string]bool
	if len(cfg.DisabledTools) > 0 {
		disabledMap = make(map[string]bool, len(cfg.DisabledTools))
		for _, name := range cfg.DisabledTools {
			disabledMap[name] = true
		}
	}
	base.AllowWrite = cfg.AllowWrite
	base.AllowStockTuning = cfg.AllowStockTuning
	base.StockTuningLockedReason = cfg.StockTuningLockedReason
	base.AllowStockWeb = cfg.AllowStockWeb
	base.StockWebLockedReason = cfg.StockWebLockedReason
	base.DisabledTools = disabledMap
	return base
}

func (s *Server) handleMCP(w http.ResponseWriter, r *http.Request) {
	cfg := s.be.AIAuthConfig()
	opts := applyAIAuthToCallContext(mcp.CallContext{
		PluginTools: s.pluginTools,
		ClientIP:    clientIP(r),
		RefreshAuth: func(cur mcp.CallContext) (mcp.CallContext, *mcp.HTTPStatusError) {
			live := s.be.AIAuthConfig()
			if !live.Enabled {
				return cur, &mcp.HTTPStatusError{
					Status:  http.StatusForbidden,
					Code:    "ai_disabled",
					Message: "AI MCP interface is disabled",
				}
			}
			return applyAIAuthToCallContext(cur, live), nil
		},
		OnToolCall: func(ev mcp.ToolAudit) {
			if s.be == nil {
				return
			}
			s.be.RecordAICall(AIAuditEvent{
				Time:       time.Now().UTC().Format(time.RFC3339),
				Tool:       ev.Tool,
				Write:      ev.Write && !ev.DryRun && !ev.NoMutation,
				ClientIP:   ev.ClientIP,
				OK:         ev.OK,
				Summary:    ev.Summary,
				Error:      ev.Error,
				DurationMS: ev.DurationMS,
			})
		},
	}, cfg)
	s.mcpSrv.ServeHTTP(w, r, opts)
}

// MCPServer exposes the configured MCP server for direct dispatch tests.
func (s *Server) MCPServer() *mcp.Server { return s.mcpSrv }
