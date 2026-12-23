// Package mcpclient implements a zero-dependency Streamable HTTP MCP (JSON-RPC
// 2.0) client, credential profile store, and stdio-to-HTTP bridge for ZTEPlus
// routers (/api/v1/mcp).
package mcpclient

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	// DefaultEndpointURL is the default LAN MCP endpoint on a ZTEPlus router.
	DefaultEndpointURL = "http://192.168.5.1:9099/api/v1/mcp"
	// DefaultProtocolVersion is the MCP Streamable HTTP protocol version
	// negotiated during initialize.
	DefaultProtocolVersion = "2025-03-26"
	// DefaultTimeout bounds individual HTTP MCP requests (must exceed max
	// net_capture duration of 30s).
	DefaultTimeout = 60 * time.Second
	// MaxResponseBytes caps any single HTTP response read from the router.
	MaxResponseBytes = 8 * 1024 * 1024
)

// Client calls a ZTEPlus Streamable HTTP MCP endpoint (/api/v1/mcp).
type Client struct {
	EndpointURL   string
	Token         string
	HTTPClient    *http.Client
	ClientName    string
	ClientVersion string

	nextID    atomic.Int64
	sessionMu sync.RWMutex
	sessionID string
}

// New constructs a Client with a normalized EndpointURL.
func New(endpointURL, token string, httpClient *http.Client) (*Client, error) {
	norm, err := NormalizeEndpointURL(endpointURL)
	if err != nil {
		return nil, err
	}
	return &Client{
		EndpointURL: norm,
		Token:       strings.TrimSpace(token),
		HTTPClient:  httpClient,
	}, nil
}

// NormalizeEndpointURL converts a user-provided router host or base URL into a
// canonical Streamable HTTP MCP endpoint URL ending in /api/v1/mcp (or an
// explicit /mcp suffix). Query strings and fragments are stripped so tokens are
// never transmitted in URLs.
func NormalizeEndpointURL(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return DefaultEndpointURL, nil
	}
	if !strings.Contains(s, "://") {
		s = "http://" + s
	}
	u, err := url.Parse(s)
	if err != nil {
		return "", fmt.Errorf("mcpclient: invalid endpoint URL %q: %w", raw, err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return "", fmt.Errorf("mcpclient: unsupported URL scheme %q (expected http or https)", u.Scheme)
	}
	if strings.TrimSpace(u.Host) == "" {
		return "", fmt.Errorf("mcpclient: endpoint URL %q missing host", raw)
	}
	u.RawQuery = ""
	u.Fragment = ""

	p := strings.TrimRight(u.Path, "/")
	switch {
	case p == "":
		u.Path = "/api/v1/mcp"
	case strings.HasSuffix(p, "/api/v1/mcp"):
		u.Path = p
	case strings.HasSuffix(p, "/api/v1"):
		u.Path = p + "/mcp"
	case strings.HasSuffix(p, "/mcp"):
		u.Path = p
	default:
		u.Path = p + "/api/v1/mcp"
	}
	return u.String(), nil
}

// HTTPError represents a non-2xx HTTP response from the MCP endpoint.
type HTTPError struct {
	StatusCode int
	Code       string
	Message    string
}

func (e *HTTPError) Error() string {
	detail := strings.TrimSpace(e.Message)
	switch e.StatusCode {
	case http.StatusUnauthorized:
		if detail == "" {
			detail = "AI 令牌无效或缺失，请检查 --token / ZTEPLUS_AI_TOKEN 或重新登录"
		}
		return fmt.Sprintf("HTTP 401 Unauthorized: %s", detail)
	case http.StatusForbidden:
		if detail == "" {
			if e.Code == "ai_disabled" {
				detail = "路由器未启用 AI / MCP 接口，请在 ZTEPlus 控制台「系统状态 -> AI 调试与 MCP」中开启"
			} else {
				detail = "访问被拒绝（请确认路由器已启用 AI / MCP 接口）"
			}
		}
		if e.Code != "" {
			return fmt.Sprintf("HTTP 403 Forbidden (%s): %s", e.Code, detail)
		}
		return fmt.Sprintf("HTTP 403 Forbidden: %s", detail)
	case http.StatusLocked:
		if detail == "" {
			detail = "路由器正处于升级试用只读锁定状态，暂不允许修改配置"
		}
		if e.Code != "" {
			return fmt.Sprintf("HTTP 423 Locked (%s): %s", e.Code, detail)
		}
		return fmt.Sprintf("HTTP 423 Locked: %s", detail)
	default:
		if detail == "" {
			detail = http.StatusText(e.StatusCode)
		}
		if e.Code != "" {
			return fmt.Sprintf("HTTP %d (%s): %s", e.StatusCode, e.Code, detail)
		}
		return fmt.Sprintf("HTTP %d: %s", e.StatusCode, detail)
	}
}

// RPCError represents a JSON-RPC 2.0 error object returned by the MCP server.
type RPCError struct {
	Code    int             `json:"code"`
	Message string          `json:"message"`
	Data    json.RawMessage `json:"data,omitempty"`
}

func (e *RPCError) Error() string {
	return fmt.Sprintf("MCP JSON-RPC error %d: %s", e.Code, e.Message)
}

// ToolError represents an MCP tools/call result with isError=true.
type ToolError struct {
	Tool    string
	Message string
	Raw     string
}

func (e *ToolError) Error() string {
	if e.Tool != "" {
		return fmt.Sprintf("MCP tool %s failed: %s", e.Tool, e.Message)
	}
	return fmt.Sprintf("MCP tool failed: %s", e.Message)
}

// ServerInfo identifies the remote MCP server.
type ServerInfo struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

// InitializeResult is the result of the MCP initialize handshake.
type InitializeResult struct {
	ProtocolVersion string          `json:"protocolVersion"`
	Capabilities    json.RawMessage `json:"capabilities,omitempty"`
	ServerInfo      ServerInfo      `json:"serverInfo"`
	Instructions    string          `json:"instructions,omitempty"`
}

// ToolAnnotations holds optional MCP tool metadata hints.
type ToolAnnotations struct {
	Title           string `json:"title,omitempty"`
	ReadOnlyHint    *bool  `json:"readOnlyHint,omitempty"`
	DestructiveHint *bool  `json:"destructiveHint,omitempty"`
	IdempotentHint  *bool  `json:"idempotentHint,omitempty"`
	OpenWorldHint   *bool  `json:"openWorldHint,omitempty"`
}

// Tool describes one MCP tool returned by tools/list.
type Tool struct {
	Name        string           `json:"name"`
	Description string           `json:"description,omitempty"`
	InputSchema json.RawMessage  `json:"inputSchema,omitempty"`
	Annotations *ToolAnnotations `json:"annotations,omitempty"`
}

// IsReadOnly reports whether the tool explicitly declares ReadOnlyHint=true.
func (t Tool) IsReadOnly() bool {
	return t.Annotations != nil && t.Annotations.ReadOnlyHint != nil && *t.Annotations.ReadOnlyHint
}

// ContentItem is one entry inside an MCP tool call result content array.
type ContentItem struct {
	Type string `json:"type"`
	Text string `json:"text,omitempty"`
}

// CallToolResult is the wire result of MCP tools/call.
type CallToolResult struct {
	Content []ContentItem `json:"content"`
	IsError bool          `json:"isError,omitempty"`
}

type rpcRequest struct {
	JSONRPC string `json:"jsonrpc"`
	ID      int64  `json:"id,omitempty"`
	Method  string `json:"method"`
	Params  any    `json:"params,omitempty"`
}

type rpcNotification struct {
	JSONRPC string `json:"jsonrpc"`
	Method  string `json:"method"`
	Params  any    `json:"params,omitempty"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   *RPCError       `json:"error,omitempty"`
}

func (c *Client) endpoint() (string, error) {
	return NormalizeEndpointURL(c.EndpointURL)
}

func (c *Client) httpClient() *http.Client {
	if c.HTTPClient != nil {
		return c.HTTPClient
	}
	return &http.Client{Timeout: DefaultTimeout}
}

func (c *Client) clientIdentity() (name, version string) {
	name = strings.TrimSpace(c.ClientName)
	if name == "" {
		name = "zteplus-tool"
	}
	version = strings.TrimSpace(c.ClientVersion)
	if version == "" {
		version = "1.0.0"
	}
	return name, version
}

func (c *Client) getSessionID() string {
	c.sessionMu.RLock()
	defer c.sessionMu.RUnlock()
	return c.sessionID
}

func (c *Client) setSessionID(id string) {
	id = strings.TrimSpace(id)
	if id == "" {
		return
	}
	c.sessionMu.Lock()
	c.sessionID = id
	c.sessionMu.Unlock()
}

// RawCall posts a raw JSON-RPC 2.0 payload (single object or batch array) to
// the router's /api/v1/mcp endpoint and returns the HTTP status code and
// response body. HTTP 202 Accepted and 204 No Content return a nil body and
// nil error. Non-2xx responses return a typed *HTTPError.
func (c *Client) RawCall(ctx context.Context, payload []byte) (int, []byte, error) {
	return c.rawCall(ctx, payload, true)
}

func (c *Client) rawCall(ctx context.Context, payload []byte, readErrorBody bool) (int, []byte, error) {
	endpoint, err := c.endpoint()
	if err != nil {
		return 0, nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(payload))
	if err != nil {
		return 0, nil, fmt.Errorf("mcpclient: build request: %w", err)
	}
	name, ver := c.clientIdentity()
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("User-Agent", name+"/"+ver)
	if tok := strings.TrimSpace(c.Token); tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	if sid := c.getSessionID(); sid != "" {
		req.Header.Set("Mcp-Session-Id", sid)
	}

	resp, err := c.httpClient().Do(req)
	if err != nil {
		return 0, nil, fmt.Errorf("mcpclient: POST %s: %w", endpoint, err)
	}
	defer resp.Body.Close()
	c.setSessionID(resp.Header.Get("Mcp-Session-Id"))
	if !readErrorBody && (resp.StatusCode < 200 || resp.StatusCode >= 300) {
		return resp.StatusCode, nil, &HTTPError{StatusCode: resp.StatusCode}
	}

	body, readErr := io.ReadAll(io.LimitReader(resp.Body, MaxResponseBytes+1))
	if readErr != nil {
		return resp.StatusCode, nil, fmt.Errorf("mcpclient: read response: %w", readErr)
	}
	if len(body) > MaxResponseBytes {
		return resp.StatusCode, nil, fmt.Errorf("mcpclient: response exceeds %d bytes", MaxResponseBytes)
	}

	if resp.StatusCode == http.StatusAccepted || resp.StatusCode == http.StatusNoContent {
		return resp.StatusCode, nil, nil
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return resp.StatusCode, body, parseHTTPError(resp.StatusCode, body)
	}

	// Support single-event SSE fallback if an intermediary wraps JSON-RPC in SSE.
	ct := strings.ToLower(resp.Header.Get("Content-Type"))
	if strings.HasPrefix(ct, "text/event-stream") {
		if extracted, ok := extractFirstSSEJSON(body); ok {
			body = extracted
		}
	}
	return resp.StatusCode, bytes.TrimSpace(body), nil
}

// DeleteSession sends a best-effort HTTP DELETE to /api/v1/mcp for clean
// Streamable HTTP session termination.
func (c *Client) DeleteSession(ctx context.Context) error {
	endpoint, err := c.endpoint()
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, endpoint, nil)
	if err != nil {
		return err
	}
	name, ver := c.clientIdentity()
	req.Header.Set("User-Agent", name+"/"+ver)
	if tok := strings.TrimSpace(c.Token); tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	if sid := c.getSessionID(); sid != "" {
		req.Header.Set("Mcp-Session-Id", sid)
	}
	resp, err := c.httpClient().Do(req)
	if err != nil {
		return err
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	resp.Body.Close()
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return nil
	}
	return &HTTPError{StatusCode: resp.StatusCode}
}

// CallRPC sends one JSON-RPC 2.0 request and unmarshals the result into out
// (if out is non-nil).
func (c *Client) CallRPC(ctx context.Context, method string, params any, out any) error {
	id := c.nextID.Add(1)
	rawReq, err := json.Marshal(rpcRequest{
		JSONRPC: "2.0",
		ID:      id,
		Method:  method,
		Params:  params,
	})
	if err != nil {
		return fmt.Errorf("mcpclient: marshal %s: %w", method, err)
	}
	status, body, err := c.RawCall(ctx, rawReq)
	if err != nil {
		return err
	}
	if len(body) == 0 {
		return fmt.Errorf("mcpclient: %s returned empty body (HTTP %d)", method, status)
	}
	var env rpcResponse
	if err := json.Unmarshal(body, &env); err != nil {
		return fmt.Errorf("mcpclient: decode %s response: %w", method, err)
	}
	if env.Error != nil {
		return env.Error
	}
	if out != nil && len(env.Result) > 0 {
		if err := json.Unmarshal(env.Result, out); err != nil {
			return fmt.Errorf("mcpclient: decode %s result: %w", method, err)
		}
	}
	return nil
}

// Notify sends a JSON-RPC 2.0 notification (no id) to the server.
func (c *Client) Notify(ctx context.Context, method string, params any) error {
	rawReq, err := json.Marshal(rpcNotification{
		JSONRPC: "2.0",
		Method:  method,
		Params:  params,
	})
	if err != nil {
		return fmt.Errorf("mcpclient: marshal notification %s: %w", method, err)
	}
	_, _, err = c.RawCall(ctx, rawReq)
	return err
}

// Initialize performs the MCP initialize handshake and sends a best-effort
// notifications/initialized follow-up.
func (c *Client) Initialize(ctx context.Context) (InitializeResult, error) {
	name, ver := c.clientIdentity()
	params := map[string]any{
		"protocolVersion": DefaultProtocolVersion,
		"capabilities":    map[string]any{},
		"clientInfo": map[string]any{
			"name":    name,
			"version": ver,
		},
	}
	var res InitializeResult
	if err := c.CallRPC(ctx, "initialize", params, &res); err != nil {
		return InitializeResult{}, err
	}
	// Best-effort completion notification per MCP lifecycle.
	_ = c.Notify(ctx, "notifications/initialized", nil)
	return res, nil
}

// ListTools fetches the available MCP tool catalog from the router.
func (c *Client) ListTools(ctx context.Context) ([]Tool, error) {
	var all []Tool
	cursor := ""
	for page := 0; page < 10; page++ {
		params := map[string]any{}
		if cursor != "" {
			params["cursor"] = cursor
		}
		var resp struct {
			Tools      []Tool `json:"tools"`
			NextCursor string `json:"nextCursor,omitempty"`
		}
		if err := c.CallRPC(ctx, "tools/list", params, &resp); err != nil {
			return nil, err
		}
		all = append(all, resp.Tools...)
		if strings.TrimSpace(resp.NextCursor) == "" {
			break
		}
		cursor = resp.NextCursor
	}
	return all, nil
}

// CallTool invokes an MCP tool by name with arguments (nil becomes {}),
// unwrapping content[0].text JSON. If the tool reports isError=true, a
// *ToolError is returned.
func (c *Client) CallTool(ctx context.Context, name string, args any) (json.RawMessage, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return nil, errors.New("mcpclient: tool name is required")
	}
	if args == nil {
		args = map[string]any{}
	}
	var res CallToolResult
	err := c.CallRPC(ctx, "tools/call", map[string]any{
		"name":      name,
		"arguments": args,
	}, &res)
	if err != nil {
		return nil, err
	}

	text := extractToolText(res.Content)
	if res.IsError {
		return nil, &ToolError{
			Tool:    name,
			Message: extractToolErrorMessage(text),
			Raw:     text,
		}
	}
	trimmed := strings.TrimSpace(text)
	if trimmed == "" {
		return json.RawMessage("{}"), nil
	}
	if json.Valid([]byte(trimmed)) {
		return json.RawMessage(trimmed), nil
	}
	quoted, marshalErr := json.Marshal(trimmed)
	if marshalErr != nil {
		return nil, marshalErr
	}
	return json.RawMessage(quoted), nil
}

func extractToolText(items []ContentItem) string {
	for _, item := range items {
		if item.Type == "text" || item.Type == "" {
			return item.Text
		}
	}
	if len(items) > 0 {
		return items[0].Text
	}
	return ""
}

func extractToolErrorMessage(text string) string {
	trimmed := strings.TrimSpace(text)
	if trimmed == "" {
		return "unknown tool error"
	}
	var obj map[string]any
	if err := json.Unmarshal([]byte(trimmed), &obj); err == nil {
		for _, k := range []string{"message", "error"} {
			if s, ok := obj[k].(string); ok && strings.TrimSpace(s) != "" {
				return strings.TrimSpace(s)
			}
		}
	}
	return trimmed
}

func parseHTTPError(status int, body []byte) *HTTPError {
	he := &HTTPError{StatusCode: status}
	trimmed := strings.TrimSpace(string(body))
	if trimmed == "" {
		return he
	}
	var payload struct {
		Error   string `json:"error"`
		Code    string `json:"code"`
		Message string `json:"message"`
	}
	if err := json.Unmarshal(body, &payload); err == nil {
		he.Code = strings.TrimSpace(payload.Error)
		if he.Code == "" {
			he.Code = strings.TrimSpace(payload.Code)
		}
		he.Message = strings.TrimSpace(payload.Message)
		if he.Message == "" && he.Code != "" {
			he.Message = he.Code
		}
		return he
	}
	if len(trimmed) > 300 {
		trimmed = trimmed[:300] + "..."
	}
	he.Message = trimmed
	return he
}

func extractFirstSSEJSON(body []byte) ([]byte, bool) {
	sc := bufio.NewScanner(bytes.NewReader(body))
	sc.Buffer(make([]byte, 4096), MaxResponseBytes)
	var dataLines []string
	for sc.Scan() {
		line := sc.Text()
		if line == "" {
			if len(dataLines) > 0 {
				joined := bytes.TrimSpace([]byte(strings.Join(dataLines, "\n")))
				if json.Valid(joined) {
					return joined, true
				}
				dataLines = nil
			}
			continue
		}
		if strings.HasPrefix(line, "data:") {
			dataLines = append(dataLines, strings.TrimSpace(strings.TrimPrefix(line, "data:")))
		}
	}
	if len(dataLines) > 0 {
		joined := bytes.TrimSpace([]byte(strings.Join(dataLines, "\n")))
		if json.Valid(joined) {
			return joined, true
		}
	}
	return nil, false
}
