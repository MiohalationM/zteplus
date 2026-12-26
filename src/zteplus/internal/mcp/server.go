package mcp

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"
)

const (
	defaultInputSchema = `{"type":"object","properties":{}}`
	maxAuditErrorRunes = 240
)

type registeredTool struct {
	def  ToolDef
	wire Tool
}

type registeredResource struct {
	def  ResourceDef
	wire Resource
}

type registeredPrompt struct {
	def  PromptDef
	wire Prompt
}

// Server is a stateless, concurrency-safe Streamable HTTP MCP server.
type Server struct {
	mu           sync.RWMutex
	info         ServerInfo
	instructions string

	tools     []registeredTool
	toolIndex map[string]int

	resources     []registeredResource
	resourceIndex map[string]int

	prompts     []registeredPrompt
	promptIndex map[string]int
}

// NewServer creates a new MCP Server with the provided server identity and optional instructions.
func NewServer(info ServerInfo, instructions string) *Server {
	if strings.TrimSpace(info.Name) == "" {
		info.Name = "zteplus"
	}
	return &Server{
		info:          info,
		instructions:  instructions,
		toolIndex:     make(map[string]int),
		resourceIndex: make(map[string]int),
		promptIndex:   make(map[string]int),
	}
}

func prepareTool(def ToolDef) registeredTool {
	schema := normalizeInputSchema(def.InputSchema)
	readOnly := def.ReadOnly
	destructive := def.Destructive
	if readOnly {
		destructive = false
	}
	ann := &ToolAnnotations{
		Title:           def.Title,
		ReadOnlyHint:    &readOnly,
		DestructiveHint: &destructive,
	}
	if def.Idempotent {
		idem := true
		ann.IdempotentHint = &idem
	}
	wire := Tool{
		Name:        def.Name,
		Title:       def.Title,
		Description: def.Description,
		InputSchema: schema,
		Annotations: ann,
	}
	return registeredTool{def: def, wire: wire}
}

func pluginTools(opts CallContext) []registeredTool {
	if opts.PluginTools == nil {
		return nil
	}
	var out []registeredTool
	seen := map[string]bool{}
	for _, d := range opts.PluginTools() {
		if !strings.HasPrefix(d.Name, "plugin_") || !d.ReadOnly || d.StockTuning || d.StockWeb || d.Handler == nil || seen[d.Name] {
			continue
		}
		seen[d.Name] = true
		out = append(out, prepareTool(d))
	}
	return out
}

// RegisterTool registers or replaces a tool while preserving registration order.
func (s *Server) RegisterTool(def ToolDef) {
	def.Name = strings.TrimSpace(def.Name)
	if def.Name == "" {
		return
	}
	entry := prepareTool(def)

	s.mu.Lock()
	defer s.mu.Unlock()
	if idx, ok := s.toolIndex[def.Name]; ok {
		s.tools[idx] = entry
		return
	}
	s.toolIndex[def.Name] = len(s.tools)
	s.tools = append(s.tools, entry)
}

// RegisterResource registers or replaces a resource URI while preserving registration order.
func (s *Server) RegisterResource(def ResourceDef) {
	def.URI = strings.TrimSpace(def.URI)
	if def.URI == "" {
		return
	}
	if strings.TrimSpace(def.Name) == "" {
		def.Name = def.URI
	}
	wire := Resource{
		URI:         def.URI,
		Name:        def.Name,
		Title:       def.Title,
		Description: def.Description,
		MimeType:    def.MimeType,
	}
	entry := registeredResource{def: def, wire: wire}

	s.mu.Lock()
	defer s.mu.Unlock()
	if idx, ok := s.resourceIndex[def.URI]; ok {
		s.resources[idx] = entry
		return
	}
	s.resourceIndex[def.URI] = len(s.resources)
	s.resources = append(s.resources, entry)
}

// RegisterPrompt registers or replaces a prompt while preserving registration order.
func (s *Server) RegisterPrompt(def PromptDef) {
	def.Name = strings.TrimSpace(def.Name)
	if def.Name == "" {
		return
	}
	var argsCopy []PromptArgument
	if len(def.Arguments) > 0 {
		argsCopy = make([]PromptArgument, len(def.Arguments))
		copy(argsCopy, def.Arguments)
	}
	def.Arguments = argsCopy
	wire := Prompt{
		Name:        def.Name,
		Title:       def.Title,
		Description: def.Description,
		Arguments:   argsCopy,
	}
	entry := registeredPrompt{def: def, wire: wire}

	s.mu.Lock()
	defer s.mu.Unlock()
	if idx, ok := s.promptIndex[def.Name]; ok {
		s.prompts[idx] = entry
		return
	}
	s.promptIndex[def.Name] = len(s.prompts)
	s.prompts = append(s.prompts, entry)
}

// ToolCounts returns the total, read-only, and write tool counts currently registered.
func (s *Server) ToolCounts() (total, readOnly, write int) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	total = len(s.tools)
	for _, t := range s.tools {
		if t.def.ReadOnly {
			readOnly++
		} else {
			write++
		}
	}
	return total, readOnly, write
}

// ServeHTTP handles a Streamable HTTP MCP request.
//
// Supported methods:
//   - POST: JSON-RPC 2.0 single request or batch array (returns 200 JSON, 202 for pure notifications, 4xx on errors/locks)
//   - GET: 405 Method Not Allowed with Allow: POST, DELETE, OPTIONS (stateless, no SSE stream)
//   - DELETE: 204 No Content (stateless session close)
//   - OPTIONS: 204 No Content
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request, opts CallContext) {
	switch r.Method {
	case http.MethodPost:
		// Handled below.
	case http.MethodGet:
		w.Header().Set("Allow", "POST, DELETE, OPTIONS")
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusMethodNotAllowed)
		_, _ = w.Write([]byte(`{"error":"method_not_allowed","message":"GET SSE stream is not supported; use POST for Streamable HTTP MCP"}`))
		return
	case http.MethodDelete:
		w.WriteHeader(http.StatusNoContent)
		return
	case http.MethodOptions:
		w.Header().Set("Allow", "POST, DELETE, OPTIONS")
		w.WriteHeader(http.StatusNoContent)
		return
	default:
		w.Header().Set("Allow", "POST, DELETE, OPTIONS")
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusMethodNotAllowed)
		_, _ = w.Write([]byte(`{"error":"method_not_allowed","message":"method not allowed; use POST or DELETE"}`))
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, MaxBodyBytes)
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			w.WriteHeader(http.StatusRequestEntityTooLarge)
			b, _ := json.Marshal(NewRPCError(nil, ErrCodeInvalidRequest, "request body exceeds 2 MiB limit", nil))
			_, _ = w.Write(b)
			return
		}
		w.WriteHeader(http.StatusBadRequest)
		b, _ := json.Marshal(NewRPCError(nil, ErrCodeParse, "failed to read request body", nil))
		_, _ = w.Write(b)
		return
	}

	status, body, initVersion, err := s.dispatch(r.Context(), raw, opts)
	if err != nil {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusInternalServerError)
		b, _ := json.Marshal(NewRPCError(nil, ErrCodeInternal, "internal marshal error", nil))
		_, _ = w.Write(b)
		return
	}
	if status == http.StatusAccepted {
		w.WriteHeader(http.StatusAccepted)
		return
	}
	if initVersion != "" {
		sid := strings.TrimSpace(r.Header.Get(HeaderSessionID))
		if !isValidSessionID(sid) {
			sid = newSessionID()
		}
		w.Header().Set(HeaderSessionID, sid)
		w.Header().Set(HeaderProtocolVersion, initVersion)
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	if len(body) > 0 {
		_, _ = w.Write(body)
	}
}

// Dispatch processes a raw JSON-RPC 2.0 payload (single request or batch array)
// and returns the HTTP status code and serialized JSON response body.
// This is the hermetic in-process seam for unit testing and internal callers.
func (s *Server) Dispatch(ctx context.Context, raw []byte, opts CallContext) (status int, body []byte, err error) {
	status, body, _, err = s.dispatch(ctx, raw, opts)
	return status, body, err
}

func (s *Server) dispatch(ctx context.Context, raw []byte, opts CallContext) (status int, body []byte, initVersion string, err error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return marshalSingleRPC(http.StatusBadRequest, NewRPCError(nil, ErrCodeParse, "empty request body", nil))
	}

	switch trimmed[0] {
	case '[':
		return s.dispatchBatch(ctx, trimmed, opts)
	case '{':
		return s.dispatchSingle(ctx, trimmed, opts)
	default:
		var probe any
		if uErr := json.Unmarshal(trimmed, &probe); uErr != nil {
			return marshalSingleRPC(http.StatusBadRequest, NewRPCError(nil, ErrCodeParse, "invalid JSON payload", nil))
		}
		return marshalSingleRPC(http.StatusBadRequest, NewRPCError(nil, ErrCodeInvalidRequest, "request must be a JSON-RPC object or batch array", nil))
	}
}

func (s *Server) dispatchSingle(ctx context.Context, trimmed []byte, opts CallContext) (int, []byte, string, error) {
	var req RPCRequest
	if err := json.Unmarshal(trimmed, &req); err != nil {
		return marshalSingleRPC(http.StatusBadRequest, NewRPCError(nil, ErrCodeParse, "invalid JSON-RPC object", nil))
	}
	if errResp, bad := validateRequestEnvelope(req); bad {
		return marshalSingleRPC(http.StatusBadRequest, errResp)
	}
	resp, initVer, httpErr := s.handleOne(ctx, req, opts)
	if httpErr != nil {
		return marshalHTTPStatusError(httpErr)
	}
	if resp == nil {
		return http.StatusAccepted, nil, "", nil
	}
	b, err := json.Marshal(resp)
	if err != nil {
		return http.StatusInternalServerError, nil, "", err
	}
	return http.StatusOK, b, initVer, nil
}

func (s *Server) dispatchBatch(ctx context.Context, trimmed []byte, opts CallContext) (int, []byte, string, error) {
	var items []json.RawMessage
	if err := json.Unmarshal(trimmed, &items); err != nil {
		return marshalSingleRPC(http.StatusBadRequest, NewRPCError(nil, ErrCodeParse, "invalid JSON batch", nil))
	}
	if len(items) == 0 {
		return marshalSingleRPC(http.StatusBadRequest, NewRPCError(nil, ErrCodeInvalidRequest, "empty batch", nil))
	}
	if len(items) > MaxBatchItems {
		return marshalSingleRPC(http.StatusBadRequest, NewRPCError(nil, ErrCodeInvalidRequest, fmt.Sprintf("batch exceeds maximum of %d items", MaxBatchItems), nil))
	}

	responses := make([]RPCResponse, 0, len(items))
	var initVersion string
	for _, item := range items {
		itemTrimmed := bytes.TrimSpace(item)
		if len(itemTrimmed) == 0 || itemTrimmed[0] != '{' {
			responses = append(responses, NewRPCError(nil, ErrCodeInvalidRequest, "batch item must be a JSON-RPC object", nil))
			continue
		}
		var req RPCRequest
		if err := json.Unmarshal(itemTrimmed, &req); err != nil {
			responses = append(responses, NewRPCError(nil, ErrCodeInvalidRequest, "invalid JSON-RPC object in batch", nil))
			continue
		}
		if errResp, bad := validateRequestEnvelope(req); bad {
			responses = append(responses, errResp)
			continue
		}
		resp, itemInitVer, httpErr := s.handleOne(ctx, req, opts)
		if httpErr != nil {
			return marshalHTTPStatusError(httpErr)
		}
		if itemInitVer != "" {
			initVersion = itemInitVer
		}
		if resp != nil {
			responses = append(responses, *resp)
		}
	}

	if len(responses) == 0 {
		return http.StatusAccepted, nil, "", nil
	}
	b, err := json.Marshal(responses)
	if err != nil {
		return http.StatusInternalServerError, nil, "", err
	}
	return http.StatusOK, b, initVersion, nil
}

func validateRequestEnvelope(req RPCRequest) (RPCResponse, bool) {
	trimmedID := bytes.TrimSpace(req.ID)
	safeID := json.RawMessage("null")
	if isValidID(trimmedID) && len(trimmedID) > 0 {
		safeID = trimmedID
	}
	if req.JSONRPC != JSONRPCVersion {
		return NewRPCError(safeID, ErrCodeInvalidRequest, "jsonrpc must be \"2.0\"", nil), true
	}
	if !isValidID(trimmedID) {
		return NewRPCError(nil, ErrCodeInvalidRequest, "id must be a string, number, or null", nil), true
	}
	if strings.TrimSpace(req.Method) == "" {
		return NewRPCError(safeID, ErrCodeInvalidRequest, "method is required", nil), true
	}
	return RPCResponse{}, false
}

func (s *Server) handleOne(ctx context.Context, req RPCRequest, opts CallContext) (*RPCResponse, string, *HTTPStatusError) {
	trimmedID := bytes.TrimSpace(req.ID)
	isNotification := len(trimmedID) == 0 || (bytes.Equal(trimmedID, []byte("null")) && strings.HasPrefix(req.Method, "notifications/"))
	if isNotification {
		// Pure JSON-RPC notifications (notifications/initialized, notifications/cancelled, etc.)
		// produce no response body (HTTP 202 Accepted when sent alone or in a notification-only batch).
		return nil, "", nil
	}

	switch req.Method {
	case "initialize":
		return s.handleInitialize(req)
	case "notifications/initialized", "notifications/cancelled":
		// Tolerate clients that accidentally include an id on lifecycle notifications.
		resp := NewRPCResult(req.ID, map[string]any{})
		return &resp, "", nil
	case "ping":
		resp := NewRPCResult(req.ID, map[string]any{})
		return &resp, "", nil
	case "tools/list":
		if opts.RefreshAuth != nil {
			fresh, httpErr := opts.RefreshAuth(opts)
			if httpErr != nil {
				return nil, "", httpErr
			}
			opts = fresh
		}
		resp := NewRPCResult(req.ID, s.listTools(opts))
		return &resp, "", nil
	case "tools/call":
		if opts.RefreshAuth != nil {
			fresh, httpErr := opts.RefreshAuth(opts)
			if httpErr != nil {
				return nil, "", httpErr
			}
			opts = fresh
		}
		resp, httpErr := s.callTool(ctx, req.ID, req.Params, opts)
		return resp, "", httpErr
	case "resources/list":
		resp := NewRPCResult(req.ID, s.listResources())
		return &resp, "", nil
	case "resources/templates/list":
		resp := NewRPCResult(req.ID, ListResourceTemplatesResult{
			ResourceTemplates: []ResourceTemplate{},
		})
		return &resp, "", nil
	case "resources/read":
		resp := s.readResource(ctx, req.ID, req.Params, opts)
		return &resp, "", nil
	case "prompts/list":
		resp := NewRPCResult(req.ID, s.listPrompts())
		return &resp, "", nil
	case "prompts/get":
		resp := s.getPrompt(ctx, req.ID, req.Params, opts)
		return &resp, "", nil
	default:
		resp := NewRPCError(req.ID, ErrCodeMethodNotFound, fmt.Sprintf("method not found: %s", req.Method), nil)
		return &resp, "", nil
	}
}

func (s *Server) handleInitialize(req RPCRequest) (*RPCResponse, string, *HTTPStatusError) {
	var params InitializeParams
	trimmed := bytes.TrimSpace(req.Params)
	if len(trimmed) > 0 && !bytes.Equal(trimmed, []byte("null")) {
		if err := json.Unmarshal(trimmed, &params); err != nil {
			resp := NewRPCError(req.ID, ErrCodeInvalidParams, "invalid initialize params", nil)
			return &resp, "", nil
		}
	}
	negotiated := NegotiateProtocolVersion(params.ProtocolVersion)
	res := InitializeResult{
		ProtocolVersion: negotiated,
		Capabilities: ServerCapabilities{
			Tools:     &ToolsCapability{},
			Resources: &ResourcesCapability{},
			Prompts:   &PromptsCapability{},
		},
		ServerInfo:   s.info,
		Instructions: s.instructions,
	}
	resp := NewRPCResult(req.ID, res)
	return &resp, negotiated, nil
}

func (s *Server) listTools(opts CallContext) ListToolsResult {
	extra := pluginTools(opts)
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]Tool, 0, len(s.tools))
	for _, entry := range s.tools {
		if !opts.AllowWrite && !entry.def.ReadOnly {
			continue
		}
		if entry.def.StockTuning && !opts.AllowStockTuning {
			continue
		}
		if entry.def.StockWeb && !opts.AllowStockWeb {
			continue
		}
		if opts.IsToolDisabled(entry.def.Name) {
			continue
		}
		out = append(out, entry.wire)
	}
	for _, entry := range extra {
		if _, reserved := s.toolIndex[entry.def.Name]; !reserved && !opts.IsToolDisabled(entry.def.Name) {
			out = append(out, entry.wire)
		}
	}
	return ListToolsResult{Tools: out}
}

func (s *Server) lookupTool(name string) (registeredTool, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	idx, ok := s.toolIndex[name]
	if !ok {
		return registeredTool{}, false
	}
	return s.tools[idx], true
}

func (s *Server) callTool(ctx context.Context, id json.RawMessage, rawParams json.RawMessage, opts CallContext) (*RPCResponse, *HTTPStatusError) {
	var params CallToolParams
	trimmed := bytes.TrimSpace(rawParams)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		resp := NewRPCError(id, ErrCodeInvalidParams, "tool name is required", nil)
		return &resp, nil
	}
	if err := json.Unmarshal(trimmed, &params); err != nil {
		resp := NewRPCError(id, ErrCodeInvalidParams, "invalid tools/call params", nil)
		return &resp, nil
	}
	params.Name = strings.TrimSpace(params.Name)
	if params.Name == "" {
		resp := NewRPCError(id, ErrCodeInvalidParams, "tool name is required", nil)
		return &resp, nil
	}

	tool, ok := s.lookupTool(params.Name)
	if !ok && strings.HasPrefix(params.Name, "plugin_") {
		for _, extra := range pluginTools(opts) {
			if extra.def.Name == params.Name {
				tool, ok = extra, true
				break
			}
		}
	}
	if !ok {
		resp := NewRPCError(id, ErrCodeInvalidParams, fmt.Sprintf("unknown tool: %s", params.Name), nil)
		return &resp, nil
	}

	args := bytes.TrimSpace(params.Arguments)
	if len(args) == 0 || bytes.Equal(args, []byte("null")) {
		args = json.RawMessage("{}")
	} else if args[0] != '{' || !json.Valid(args) {
		resp := NewRPCError(id, ErrCodeInvalidParams, "arguments must be a JSON object", nil)
		return &resp, nil
	}

	start := time.Now()
	isWrite := !tool.def.ReadOnly

	// Enforce per-tool disable switch even if a client ignores tools/list filtering.
	if opts.IsToolDisabled(tool.def.Name) {
		dur := time.Since(start)
		msg := fmt.Sprintf("工具「%s」已在管理后台「AI 调试与 MCP」中被关闭。如需使用，请在面板的「功能权限」中重新开启该工具。", tool.def.Name)
		emitToolAudit(opts.OnToolCall, ToolAudit{
			Tool:       tool.def.Name,
			Write:      isWrite,
			ClientIP:   opts.ClientIP,
			OK:         false,
			Summary:    "blocked (tool disabled)",
			Error:      "tool disabled by admin",
			Duration:   dur,
			DurationMS: dur.Milliseconds(),
		})
		resp := NewRPCResult(id, CallToolResult{
			Content: []ContentItem{{Type: "text", Text: msg}},
			IsError: true,
		})
		return &resp, nil
	}

	// PreWriteCheck runs before any write tool executes (e.g. HTTP 423 during update_pending).
	if isWrite && opts.PreWriteCheck != nil {
		preErr := runPreWriteCheck(opts.PreWriteCheck)
		if preErr != nil {
			dur := time.Since(start)
			emitToolAudit(opts.OnToolCall, ToolAudit{
				Tool:       tool.def.Name,
				Write:      true,
				ClientIP:   opts.ClientIP,
				OK:         false,
				Summary:    "blocked by pre-write check",
				Error:      truncateAuditError(preErr.Error()),
				Duration:   dur,
				DurationMS: dur.Milliseconds(),
			})
			var he *HTTPStatusError
			if errors.As(preErr, &he) {
				return nil, he
			}
			return nil, &HTTPStatusError{
				Status:  http.StatusLocked,
				Code:    "pre_write_blocked",
				Message: preErr.Error(),
			}
		}
	}

	// Enforce read-only mode even if a client ignores tools/list filtering.
	if isWrite && !opts.AllowWrite {
		dur := time.Since(start)
		msg := fmt.Sprintf("当前为只读诊断模式，禁止执行写操作工具「%s」。如需调优或修改配置，请在管理后台「AI 调试与 MCP」中开启「允许 AI 修改配置」。", tool.def.Name)
		emitToolAudit(opts.OnToolCall, ToolAudit{
			Tool:       tool.def.Name,
			Write:      true,
			ClientIP:   opts.ClientIP,
			OK:         false,
			Summary:    "blocked (read-only)",
			Error:      "read-only mode: write tool blocked",
			Duration:   dur,
			DurationMS: dur.Milliseconds(),
		})
		resp := NewRPCResult(id, CallToolResult{
			Content: []ContentItem{{Type: "text", Text: msg}},
			IsError: true,
		})
		return &resp, nil
	}

	// Enforce Level-3 stock tuning gate even if a client ignores tools/list filtering.
	if tool.def.StockTuning && !opts.AllowStockTuning {
		dur := time.Since(start)
		msg := fmt.Sprintf("原厂底层联合调优未解锁，禁止执行高权限工具「%s」。", tool.def.Name)
		if reason := strings.TrimSpace(opts.StockTuningLockedReason); reason != "" {
			msg += "原因：" + reason + "。"
		}
		msg += "请先使用 ZTEPlus 工具箱（zteplus-tool --cli unlock-stock-tuning）核验原厂冷备与 SSH 救援通道，再在管理后台「AI 调试与 MCP → 高级：原厂底层联合调优」中手动开启。"
		emitToolAudit(opts.OnToolCall, ToolAudit{
			Tool:       tool.def.Name,
			Write:      true,
			ClientIP:   opts.ClientIP,
			OK:         false,
			Summary:    "blocked (stock tuning locked)",
			Error:      "stock tuning level-3 locked",
			Duration:   dur,
			DurationMS: dur.Milliseconds(),
		})
		resp := NewRPCResult(id, CallToolResult{
			Content: []ContentItem{{Type: "text", Text: msg}},
			IsError: true,
		})
		return &resp, nil
	}

	// Enforce stock :80 web admin gate even if a client ignores tools/list filtering.
	if tool.def.StockWeb && !opts.AllowStockWeb {
		dur := time.Since(start)
		msg := fmt.Sprintf("原厂网页接口（:80）未开启，禁止调用「%s」。", tool.def.Name)
		if reason := strings.TrimSpace(opts.StockWebLockedReason); reason != "" {
			msg += "原因：" + reason + "。"
		}
		msg += "请在管理后台「AI 与 MCP」中输入并验证原厂路由器密码后开启该能力。"
		emitToolAudit(opts.OnToolCall, ToolAudit{
			Tool:       tool.def.Name,
			Write:      isWrite,
			ClientIP:   opts.ClientIP,
			OK:         false,
			Summary:    "blocked (stock web locked)",
			Error:      "stock web interface locked",
			Duration:   dur,
			DurationMS: dur.Milliseconds(),
		})
		resp := NewRPCResult(id, CallToolResult{
			Content: []ContentItem{{Type: "text", Text: msg}},
			IsError: true,
		})
		return &resp, nil
	}

	if tool.def.Handler == nil {
		dur := time.Since(start)
		msg := fmt.Sprintf("tool %s has no handler configured", tool.def.Name)
		emitToolAudit(opts.OnToolCall, ToolAudit{
			Tool:       tool.def.Name,
			Write:      isWrite,
			ClientIP:   opts.ClientIP,
			OK:         false,
			Error:      msg,
			Duration:   dur,
			DurationMS: dur.Milliseconds(),
		})
		resp := NewRPCResult(id, CallToolResult{
			Content: []ContentItem{{Type: "text", Text: msg}},
			IsError: true,
		})
		return &resp, nil
	}

	toolCtx := withCallContext(ctx, opts)
	res, handlerErr, panicked, panicVal := runToolHandler(toolCtx, tool.def.Handler, args)
	dur := time.Since(start)

	if panicked {
		errMsg := fmt.Sprintf("tool %s panicked: %v", tool.def.Name, panicVal)
		emitToolAudit(opts.OnToolCall, ToolAudit{
			Tool:       tool.def.Name,
			Write:      isWrite,
			ClientIP:   opts.ClientIP,
			OK:         false,
			Error:      truncateAuditError(errMsg),
			Duration:   dur,
			DurationMS: dur.Milliseconds(),
		})
		resp := NewRPCResult(id, CallToolResult{
			Content: []ContentItem{{Type: "text", Text: errMsg}},
			IsError: true,
		})
		return &resp, nil
	}

	if handlerErr != nil {
		var he *HTTPStatusError
		if errors.As(handlerErr, &he) {
			emitToolAudit(opts.OnToolCall, ToolAudit{
				Tool:       tool.def.Name,
				Write:      isWrite,
				DryRun:     res.DryRun,
				NoMutation: res.NoMutation,
				ClientIP:   opts.ClientIP,
				OK:         false,
				Summary:    res.Summary,
				Error:      truncateAuditError(he.Error()),
				Duration:   dur,
				DurationMS: dur.Milliseconds(),
			})
			return nil, he
		}
		errMsg := handlerErr.Error()
		emitToolAudit(opts.OnToolCall, ToolAudit{
			Tool:       tool.def.Name,
			Write:      isWrite,
			DryRun:     res.DryRun,
			NoMutation: res.NoMutation,
			ClientIP:   opts.ClientIP,
			OK:         false,
			Summary:    res.Summary,
			Error:      truncateAuditError(errMsg),
			Duration:   dur,
			DurationMS: dur.Milliseconds(),
		})
		resp := NewRPCResult(id, CallToolResult{
			Content: []ContentItem{{Type: "text", Text: errMsg}},
			IsError: true,
		})
		return &resp, nil
	}

	callRes, encodeErr := buildCallToolResult(res)
	if encodeErr != nil {
		errMsg := fmt.Sprintf("failed to encode tool result: %v", encodeErr)
		emitToolAudit(opts.OnToolCall, ToolAudit{
			Tool:       tool.def.Name,
			Write:      isWrite,
			DryRun:     res.DryRun,
			NoMutation: res.NoMutation,
			ClientIP:   opts.ClientIP,
			OK:         false,
			Summary:    res.Summary,
			Error:      truncateAuditError(errMsg),
			Duration:   dur,
			DurationMS: dur.Milliseconds(),
		})
		resp := NewRPCResult(id, CallToolResult{
			Content: []ContentItem{{Type: "text", Text: errMsg}},
			IsError: true,
		})
		return &resp, nil
	}

	audit := ToolAudit{
		Tool:       tool.def.Name,
		Write:      isWrite,
		DryRun:     res.DryRun,
		NoMutation: res.NoMutation,
		ClientIP:   opts.ClientIP,
		OK:         !callRes.IsError,
		Summary:    res.Summary,
		Duration:   dur,
		DurationMS: dur.Milliseconds(),
	}
	if callRes.IsError && len(callRes.Content) > 0 {
		audit.Error = truncateAuditError(callRes.Content[0].Text)
	}
	emitToolAudit(opts.OnToolCall, audit)

	resp := NewRPCResult(id, callRes)
	return &resp, nil
}

func buildCallToolResult(res ToolResult) (CallToolResult, error) {
	if len(res.Content) > 0 {
		items := make([]ContentItem, len(res.Content))
		copy(items, res.Content)
		return CallToolResult{Content: items, IsError: res.IsError}, nil
	}
	if res.Data != nil {
		encoded, err := json.Marshal(res.Data)
		if err != nil {
			return CallToolResult{}, err
		}
		return CallToolResult{
			Content: []ContentItem{{Type: "text", Text: string(encoded)}},
			IsError: res.IsError,
		}, nil
	}
	if res.Text != "" {
		return CallToolResult{
			Content: []ContentItem{{Type: "text", Text: res.Text}},
			IsError: res.IsError,
		}, nil
	}
	return CallToolResult{
		Content: []ContentItem{{Type: "text", Text: "{}"}},
		IsError: res.IsError,
	}, nil
}

func (s *Server) listResources() ListResourcesResult {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]Resource, 0, len(s.resources))
	for _, entry := range s.resources {
		out = append(out, entry.wire)
	}
	return ListResourcesResult{Resources: out}
}

func (s *Server) lookupResource(uri string) (registeredResource, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	idx, ok := s.resourceIndex[uri]
	if !ok {
		return registeredResource{}, false
	}
	return s.resources[idx], true
}

func (s *Server) readResource(ctx context.Context, id json.RawMessage, rawParams json.RawMessage, opts CallContext) RPCResponse {
	var params ReadResourceParams
	trimmed := bytes.TrimSpace(rawParams)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return NewRPCError(id, ErrCodeInvalidParams, "resource uri is required", nil)
	}
	if err := json.Unmarshal(trimmed, &params); err != nil {
		return NewRPCError(id, ErrCodeInvalidParams, "invalid resources/read params", nil)
	}
	params.URI = strings.TrimSpace(params.URI)
	if params.URI == "" {
		return NewRPCError(id, ErrCodeInvalidParams, "resource uri is required", nil)
	}

	res, ok := s.lookupResource(params.URI)
	if !ok {
		return NewRPCError(id, ErrCodeResourceNotFound, fmt.Sprintf("resource not found: %s", params.URI), nil)
	}
	if res.def.Handler == nil {
		return NewRPCError(id, ErrCodeInternal, fmt.Sprintf("resource %s has no handler configured", res.def.URI), nil)
	}

	reqCtx := withCallContext(ctx, opts)
	text, err, panicked, panicVal := runResourceHandler(reqCtx, res.def.Handler)
	if panicked {
		return NewRPCError(id, ErrCodeInternal, fmt.Sprintf("resource %s panicked: %v", res.def.URI, panicVal), nil)
	}
	if err != nil {
		return NewRPCError(id, ErrCodeInternal, err.Error(), nil)
	}

	return NewRPCResult(id, ReadResourceResult{
		Contents: []ResourceContent{{
			URI:      res.def.URI,
			MimeType: res.def.MimeType,
			Text:     text,
		}},
	})
}

func (s *Server) listPrompts() ListPromptsResult {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]Prompt, 0, len(s.prompts))
	for _, entry := range s.prompts {
		out = append(out, entry.wire)
	}
	return ListPromptsResult{Prompts: out}
}

func (s *Server) lookupPrompt(name string) (registeredPrompt, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	idx, ok := s.promptIndex[name]
	if !ok {
		return registeredPrompt{}, false
	}
	return s.prompts[idx], true
}

func (s *Server) getPrompt(ctx context.Context, id json.RawMessage, rawParams json.RawMessage, opts CallContext) RPCResponse {
	var params GetPromptParams
	trimmed := bytes.TrimSpace(rawParams)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return NewRPCError(id, ErrCodeInvalidParams, "prompt name is required", nil)
	}
	if err := json.Unmarshal(trimmed, &params); err != nil {
		return NewRPCError(id, ErrCodeInvalidParams, "invalid prompts/get params", nil)
	}
	params.Name = strings.TrimSpace(params.Name)
	if params.Name == "" {
		return NewRPCError(id, ErrCodeInvalidParams, "prompt name is required", nil)
	}

	prompt, ok := s.lookupPrompt(params.Name)
	if !ok {
		return NewRPCError(id, ErrCodeInvalidParams, fmt.Sprintf("unknown prompt: %s", params.Name), nil)
	}

	args := params.Arguments
	if args == nil {
		args = map[string]string{}
	}
	for _, spec := range prompt.def.Arguments {
		if spec.Required && strings.TrimSpace(args[spec.Name]) == "" {
			return NewRPCError(id, ErrCodeInvalidParams, fmt.Sprintf("missing required argument: %s", spec.Name), nil)
		}
	}
	if prompt.def.Handler == nil {
		return NewRPCError(id, ErrCodeInternal, fmt.Sprintf("prompt %s has no handler configured", prompt.def.Name), nil)
	}

	reqCtx := withCallContext(ctx, opts)
	out, err, panicked, panicVal := runPromptHandler(reqCtx, prompt.def.Handler, args)
	if panicked {
		return NewRPCError(id, ErrCodeInternal, fmt.Sprintf("prompt %s panicked: %v", prompt.def.Name, panicVal), nil)
	}
	if err != nil {
		return NewRPCError(id, ErrCodeInternal, err.Error(), nil)
	}
	if out.Description == "" {
		out.Description = prompt.def.Description
	}
	if out.Messages == nil {
		out.Messages = []PromptMessage{}
	}
	return NewRPCResult(id, out)
}

// ---- Panic-safe invocation helpers ----

func runPreWriteCheck(fn func() error) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("pre-write check panicked: %v", r)
		}
	}()
	return fn()
}

func runToolHandler(ctx context.Context, fn ToolHandler, args json.RawMessage) (res ToolResult, err error, panicked bool, panicVal any) {
	defer func() {
		if r := recover(); r != nil {
			panicked = true
			panicVal = r
		}
	}()
	res, err = fn(ctx, args)
	return res, err, false, nil
}

func runResourceHandler(ctx context.Context, fn ResourceHandler) (text string, err error, panicked bool, panicVal any) {
	defer func() {
		if r := recover(); r != nil {
			panicked = true
			panicVal = r
		}
	}()
	text, err = fn(ctx)
	return text, err, false, nil
}

func runPromptHandler(ctx context.Context, fn PromptHandler, args map[string]string) (res GetPromptResult, err error, panicked bool, panicVal any) {
	defer func() {
		if r := recover(); r != nil {
			panicked = true
			panicVal = r
		}
	}()
	res, err = fn(ctx, args)
	return res, err, false, nil
}

func emitToolAudit(fn func(ToolAudit), audit ToolAudit) {
	if fn == nil {
		return
	}
	defer func() {
		_ = recover()
	}()
	fn(audit)
}

// ---- Encoding & validation helpers ----

func marshalSingleRPC(status int, resp RPCResponse) (int, []byte, string, error) {
	b, err := json.Marshal(resp)
	if err != nil {
		return http.StatusInternalServerError, nil, "", err
	}
	return status, b, "", nil
}

func marshalHTTPStatusError(he *HTTPStatusError) (int, []byte, string, error) {
	status := he.StatusCode()
	var payload any
	if he.Body != nil {
		payload = he.Body
	} else {
		code := he.Code
		if code == "" {
			code = "pre_write_blocked"
		}
		msg := he.Message
		if msg == "" {
			msg = he.Error()
		}
		payload = struct {
			Error   string `json:"error"`
			Code    string `json:"code"`
			Message string `json:"message"`
		}{
			Error:   code,
			Code:    code,
			Message: msg,
		}
	}
	b, err := json.Marshal(payload)
	if err != nil {
		return http.StatusInternalServerError, nil, "", err
	}
	return status, b, "", nil
}

func normalizeInputSchema(schema any) json.RawMessage {
	switch v := schema.(type) {
	case nil:
		return json.RawMessage(defaultInputSchema)
	case json.RawMessage:
		trimmed := bytes.TrimSpace(v)
		if len(trimmed) == 0 || !json.Valid(trimmed) {
			return json.RawMessage(defaultInputSchema)
		}
		out := make(json.RawMessage, len(trimmed))
		copy(out, trimmed)
		return out
	case []byte:
		trimmed := bytes.TrimSpace(v)
		if len(trimmed) == 0 || !json.Valid(trimmed) {
			return json.RawMessage(defaultInputSchema)
		}
		out := make(json.RawMessage, len(trimmed))
		copy(out, trimmed)
		return out
	case string:
		trimmed := strings.TrimSpace(v)
		if trimmed == "" || !json.Valid([]byte(trimmed)) {
			return json.RawMessage(defaultInputSchema)
		}
		return json.RawMessage(trimmed)
	default:
		b, err := json.Marshal(v)
		if err != nil || len(b) == 0 || bytes.Equal(b, []byte("null")) {
			return json.RawMessage(defaultInputSchema)
		}
		return json.RawMessage(b)
	}
}

func isValidID(trimmed json.RawMessage) bool {
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return true
	}
	switch trimmed[0] {
	case '"':
		var s string
		return json.Unmarshal(trimmed, &s) == nil
	case '-', '0', '1', '2', '3', '4', '5', '6', '7', '8', '9':
		var n float64
		return json.Unmarshal(trimmed, &n) == nil
	default:
		return false
	}
}

func isValidSessionID(s string) bool {
	if len(s) == 0 || len(s) > 128 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x21 || s[i] > 0x7e {
			return false
		}
	}
	return true
}

func newSessionID() string {
	var buf [16]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return fmt.Sprintf("zteplus-%d", time.Now().UnixNano())
	}
	return "zteplus-" + hex.EncodeToString(buf[:])
}

func truncateAuditError(s string) string {
	s = strings.TrimSpace(s)
	runes := []rune(s)
	if len(runes) <= maxAuditErrorRunes {
		return s
	}
	return string(runes[:maxAuditErrorRunes]) + "…"
}
