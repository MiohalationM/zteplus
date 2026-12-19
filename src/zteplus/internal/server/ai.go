package server

import (
	"crypto/subtle"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"zteplus/internal/mcp"
	"zteplus/internal/stocktune"
)

const (
	// AIEndpointPath is the Streamable HTTP MCP path served by the LAN console.
	AIEndpointPath = "/api/v1/mcp"

	// Tool catalog counts exposed in AIStatus.
	AIToolCount      = 38
	AIReadToolCount  = 21
	AIWriteToolCount = 17
	AIStockToolCount = 6
)

// AIToolItem describes one selectable MCP tool in the admin UI and status API.
type AIToolItem struct {
	Name        string `json:"name"`
	Category    string `json:"category"` // system | network | dns_adblock | proxy | devices_config | stock_tuning
	Label       string `json:"label"`
	Description string `json:"description"`
	Write       bool   `json:"write"`
	StockTuning bool   `json:"stock_tuning,omitempty"`
	Enabled     bool   `json:"enabled"`
}

var aiToolCatalog = []AIToolItem{
	// 1. System & Logs (5 read-only)
	{Name: "router_status", Category: "system", Label: "路由器状态总览", Description: "查看运行模式、核心状态、流量、存储与告警", Write: false},
	{Name: "router_doctor", Category: "system", Label: "五项网络体检", Description: "检测系统时钟、WAN、DNS、代理核心与闪存健康", Write: false},
	{Name: "router_logs", Category: "system", Label: "系统与核心日志", Description: "读取脱敏后的守护进程、代理核心日志与告警事件", Write: false},
	{Name: "router_iptables_stats", Category: "system", Label: "防火墙与连接追踪", Description: "查看 ZTEPLUS 防火墙链计数与 conntrack 表", Write: false},
	{Name: "traffic_stats", Category: "system", Label: "实时流量与负载趋势", Description: "查看 WAN 上下行速率、CPU/内存/连接数采样与历史流量趋势", Write: false},

	// 2. Capture & Active Probe (2 read-only)
	{Name: "net_capture", Category: "network", Label: "实时轻量抓包", Description: "抓取局域网 DNS、TLS SNI、TCP 握手与 ICMP 异常包", Write: false},
	{Name: "net_probe", Category: "network", Label: "主动连通性探测", Description: "对比多组 DNS 解析及直连/代理 TCP/TLS/HTTP 耗时", Write: false},

	// 3. DNS & Adblock (5 read-only + 2 write)
	{Name: "dns_status", Category: "dns_adblock", Label: "查看 DNS 优选配置", Description: "获取上游列表、测速策略、内网 Hosts 与自动优选状态", Write: false},
	{Name: "dns_probe", Category: "dns_adblock", Label: "测速 DNS 上游", Description: "并发测试当前与候选 DNS 上游延迟与可用性", Write: false},
	{Name: "dns_logs", Category: "dns_adblock", Label: "查询实时 DNS 日志", Description: "按域名、设备、动作或监听端口筛选最近 500 条解析记录", Write: false},
	{Name: "adblock_status", Category: "dns_adblock", Label: "查看去广告列表与预算", Description: "查看 16 个规则槽位、合并规则数、闪存预算、黑白名单及预设目录", Write: false},
	{Name: "adblock_lookup", Category: "dns_adblock", Label: "去广告与 Hosts 反查", Description: "检查域名是否命中广告规则、黑白名单或内网 Hosts", Write: false},
	{Name: "dns_update", Category: "dns_adblock", Label: "修改 DNS 配置", Description: "调整上游服务器、测速策略、自动优选、缓存与内网 Hosts", Write: true},
	{Name: "adblock_control", Category: "dns_adblock", Label: "控制去广告规则", Description: "开关去广告、增删单个预设/自定义列表、黑白名单与立即刷新", Write: true},

	// 4. Proxy Split-Routing & Feeds (3 read-only + 5 write)
	{Name: "proxy_status", Category: "proxy", Label: "查看代理与分流状态", Description: "查看当前模式、出口节点、规则集与订阅健康状态", Write: false},
	{Name: "proxy_connections", Category: "proxy", Label: "活动连接与规则命中", Description: "查看代理核心活跃连接、匹配规则与流量统计", Write: false},
	{Name: "proxy_core_config", Category: "proxy", Label: "代理核心配置预览", Description: "查看渲染后的脱敏核心 YAML 配置", Write: false},
	{Name: "proxy_mode_set", Category: "proxy", Label: "控制代理模式与核心", Description: "切换分流模式、启停/重载核心或断开指定连接", Write: true},
	{Name: "proxy_outlet_set", Category: "proxy", Label: "切换出口节点与代理链", Description: "选择出口节点、触发测速、配置地区策略或双跳代理链", Write: true},
	{Name: "proxy_sites_update", Category: "proxy", Label: "修改网站分流例外", Description: "编辑直连/代理站点例外与常用服务分流微调", Write: true},
	{Name: "proxy_rulesets_manage", Category: "proxy", Label: "管理分流规则集", Description: "增删自定义 .mrs 规则集、绑定出口或刷新规则库", Write: true},
	{Name: "proxy_feeds_manage", Category: "proxy", Label: "管理节点订阅", Description: "启停订阅源、配置更新策略或立即刷新订阅", Write: true},

	// 5. Devices, Utilities & Bulk Config Push (3 read-only + 4 write)
	{Name: "devices_list", Category: "devices_config", Label: "联网设备与工具状态", Description: "查看局域网设备列表、分流角色及实用工具开关状态", Write: false},
	{Name: "config_export", Category: "devices_config", Label: "导出脱敏配置快照", Description: "导出不含密码与密钥的完整可移植配置", Write: false},
	{Name: "config_backups_list", Category: "devices_config", Label: "查看内置配置快照", Description: "查看路由器闪存中的内置配置快照、基线标记与硬件自适应存储预算", Write: false},
	{Name: "device_update", Category: "devices_config", Label: "修改设备分流策略", Description: "为指定设备切换智能/全局/仅去广告/游戏直连策略或备注名", Write: true},
	{Name: "utilities_manage", Category: "devices_config", Label: "控制实用工具", Description: "管理 SideStore 局域网续签、WOL 唤醒、IPv6 与时钟同步", Write: true},
	{Name: "config_push", Category: "devices_config", Label: "批量配置预览与下发", Description: "支持 dry_run 差异预览与自动保护快照后一键下发多模块配置", Write: true},
	{Name: "config_backup", Category: "devices_config", Label: "管理与恢复配置快照", Description: "创建/锁定基线、预览差异、热恢复或删除内置配置快照", Write: true},

	// 6. Stock Router Telemetry (3 read-only) & Controlled Level-3 Tuning (6 stock_tuning)
	{Name: "stock_wifi_status", Category: "stock_tuning", Label: "原厂 Wi-Fi 射频与客户端遥测", Description: "只读查看 2.4G/5G 信道、频宽、发射功率、合法信道列表与无线终端速率/RSSI", Write: false},
	{Name: "stock_hardware_perf", Category: "stock_tuning", Label: "原厂硬件加速与温度遥测", Description: "只读查看 FFE 硬件转发、conntrack、SoC/Wi-Fi 温度、软中断分布与闪存坏块", Write: false},
	{Name: "stock_csp_inspect", Category: "stock_tuning", Label: "原厂配置表只读检查", Description: "只读查询白名单原厂配置表（自动脱敏密码与密钥字段）", Write: false},
	{Name: "stock_runtime_tune", Category: "stock_tuning", Label: "原厂内核网络运行时调优", Description: "内存态调整 conntrack 上限、TCP/UDP 超时与网卡 RPS 多核分发（重启自动还原）", Write: true, StockTuning: true},
	{Name: "stock_wifi_tune", Category: "stock_tuning", Label: "原厂 Wi-Fi 射频参数调优", Description: "修改合法信道、频宽与功率档位（两阶段就绪感知自动回滚，绝不修改密码/SSID）", Write: true, StockTuning: true},
	{Name: "stock_dhcp_leases", Category: "stock_tuning", Label: "原厂 DHCP 静态 IP 绑定", Description: "查看、新增或删除局域网 MAC-IP 静态绑定（带自动回滚与网段校验）", Write: true, StockTuning: true},
	{Name: "stock_port_forward", Category: "stock_tuning", Label: "原厂端口转发与 UPnP", Description: "管理外网端口映射与 UPnP（永久禁止暴露 22/80/9099 等管理端口）", Write: true, StockTuning: true},
	{Name: "stock_system_prefs", Category: "stock_tuning", Label: "原厂指示灯与动态 QoS 偏好", Description: "控制面板指示灯开关与原厂动态 QoS 带宽偏好", Write: true, StockTuning: true},
	{Name: "stock_tuning_control", Category: "stock_tuning", Label: "底层调优事务确认与一键回滚", Description: "查询待确认事务状态、确认保留、立即撤回或一键还原全部底层调优至出厂基线", Write: true, StockTuning: true},
}

var aiToolIndex = func() map[string]AIToolItem {
	m := make(map[string]AIToolItem, len(aiToolCatalog))
	for _, item := range aiToolCatalog {
		m[item.Name] = item
	}
	return m
}()

// AIToolCatalog returns a copy of the ordered 38-tool catalog.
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
		item.Enabled = (!item.Write || allowWrite) && (!item.StockTuning || (allowWrite && allowStockTuning)) && !disSet[item.Name]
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
	Enabled           bool             `json:"enabled"`
	AllowWrite        bool             `json:"allow_write"`
	AllowStockTuning  bool             `json:"allow_stock_tuning"`
	Configured        bool             `json:"configured"`
	Token             string           `json:"token,omitempty"`
	MaskedToken       string           `json:"masked_token,omitempty"`
	EndpointPath      string           `json:"endpoint_path"`
	ToolCount         int              `json:"tool_count"`
	ReadTools         int              `json:"read_tools"`
	WriteTools        int              `json:"write_tools"`
	StockTools        int              `json:"stock_tools"`
	EnabledToolCount  int              `json:"enabled_tool_count"`
	EnabledReadTools  int              `json:"enabled_read_tools"`
	EnabledWriteTools int              `json:"enabled_write_tools"`
	DisabledTools     []string         `json:"disabled_tools"`
	Tools             []AIToolItem     `json:"tools"`
	StockTuning       stocktune.Status `json:"stock_tuning"`
	LastUsedAt        string           `json:"last_used_at,omitempty"`
	LastClientIP      string           `json:"last_client_ip,omitempty"`
	TotalCalls        int64            `json:"total_calls"`
	WriteCalls        int64            `json:"write_calls"`
	RecentCalls       []AIAuditEvent   `json:"recent_calls"`
}

// AIPatch is the PATCH /api/v1/ai request payload.
type AIPatch struct {
	Enabled          *bool     `json:"enabled,omitempty"`
	AllowWrite       *bool     `json:"allow_write,omitempty"`
	AllowStockTuning *bool     `json:"allow_stock_tuning,omitempty"`
	DisabledTools    *[]string `json:"disabled_tools,omitempty"`
}

// ---- Admin AI endpoints (session + CSRF only; never AI Bearer auth) ----

func (s *Server) handleAIGet(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.be.AIStatus())
}

func (s *Server) handleAIPatch(w http.ResponseWriter, r *http.Request) {
	var patch AIPatch
	if !decodeJSON(w, r, &patch, 8192) {
		return
	}
	if patch.Enabled == nil && patch.AllowWrite == nil && patch.AllowStockTuning == nil && patch.DisabledTools == nil {
		writeError(w, http.StatusBadRequest, "invalid_ai_patch", "请提供 enabled、allow_write、allow_stock_tuning 或 disabled_tools 字段")
		return
	}
	st, err := s.be.UpdateAI(patch)
	if err != nil {
		writeError(w, http.StatusBadRequest, "ai_update_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, st)
}

func (s *Server) handleAITokenRotate(w http.ResponseWriter, r *http.Request) {
	st, err := s.be.RotateAIToken()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "ai_token_rotate_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, st)
}

func (s *Server) handleAITokenDelete(w http.ResponseWriter, r *http.Request) {
	st, err := s.be.DeleteAIToken()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "ai_token_delete_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, st)
}

type stockTuningTxRequest struct {
	TransactionID string `json:"transaction_id,omitempty"`
}

func (s *Server) handleStockTuningGet(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.be.StockTuningStatus())
}

func (s *Server) handleStockTuningConfirm(w http.ResponseWriter, r *http.Request) {
	var req stockTuningTxRequest
	if !decodeOptionalJSON(w, r, &req, 4096) {
		return
	}
	res, err := s.be.StockTuningConfirm(r.Context(), req.TransactionID)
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
	res, err := s.be.StockTuningCancel(r.Context(), req.TransactionID)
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

func (s *Server) handleMCP(w http.ResponseWriter, r *http.Request) {
	cfg := s.be.AIAuthConfig()
	var disabledMap map[string]bool
	if len(cfg.DisabledTools) > 0 {
		disabledMap = make(map[string]bool, len(cfg.DisabledTools))
		for _, name := range cfg.DisabledTools {
			disabledMap[name] = true
		}
	}
	opts := mcp.CallContext{
		AllowWrite:              cfg.AllowWrite,
		AllowStockTuning:        cfg.AllowStockTuning,
		StockTuningLockedReason: cfg.StockTuningLockedReason,
		DisabledTools:           disabledMap,
		ClientIP:                clientIP(r),
		PreWriteCheck: func() error {
			if s.be != nil && s.be.UpdatePending() {
				return &mcp.HTTPStatusError{
					Status:  http.StatusLocked,
					Code:    updatePendingReadOnlyCode,
					Message: updatePendingReadOnlyMessage,
					Body: updatePendingError{
						Error:   updatePendingReadOnlyCode,
						Code:    updatePendingReadOnlyCode,
						Message: updatePendingReadOnlyMessage,
					},
				}
			}
			return nil
		},
		OnToolCall: func(ev mcp.ToolAudit) {
			if s.be == nil {
				return
			}
			s.be.RecordAICall(AIAuditEvent{
				Time:       time.Now().UTC().Format(time.RFC3339),
				Tool:       ev.Tool,
				Write:      ev.Write && !ev.DryRun,
				ClientIP:   ev.ClientIP,
				OK:         ev.OK,
				Summary:    ev.Summary,
				Error:      ev.Error,
				DurationMS: ev.DurationMS,
			})
		},
	}
	s.mcpSrv.ServeHTTP(w, r, opts)
}

// MCPServer exposes the configured MCP server for direct dispatch tests.
func (s *Server) MCPServer() *mcp.Server { return s.mcpSrv }
