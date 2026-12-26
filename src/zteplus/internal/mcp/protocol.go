// Package mcp implements a zero-dependency Streamable HTTP Model Context Protocol
// (MCP) server built solely on the Go standard library.
//
// Supported protocol versions: 2025-06-18, 2025-03-26, and 2024-11-05.
package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"
)

const (
	// JSONRPCVersion is the required JSON-RPC envelope version.
	JSONRPCVersion = "2.0"

	// Supported MCP protocol versions.
	ProtocolVersion20250618 = "2025-06-18"
	ProtocolVersion20250326 = "2025-03-26"
	ProtocolVersion20241105 = "2024-11-05"
	DefaultProtocolVersion  = ProtocolVersion20250326

	// Streamable HTTP header names.
	HeaderSessionID       = "Mcp-Session-Id"
	HeaderProtocolVersion = "MCP-Protocol-Version"

	// Request safety limits for constrained embedded routers.
	MaxBodyBytes  = 2 << 20 // 2 MiB
	MaxBatchItems = 16

	// Standard JSON-RPC 2.0 and MCP error codes.
	ErrCodeParse            = -32700
	ErrCodeInvalidRequest   = -32600
	ErrCodeMethodNotFound   = -32601
	ErrCodeInvalidParams    = -32602
	ErrCodeInternal         = -32603
	ErrCodeResourceNotFound = -32002
)

// NegotiateProtocolVersion returns requested if supported, otherwise DefaultProtocolVersion.
func NegotiateProtocolVersion(requested string) string {
	switch strings.TrimSpace(requested) {
	case ProtocolVersion20250618:
		return ProtocolVersion20250618
	case ProtocolVersion20250326:
		return ProtocolVersion20250326
	case ProtocolVersion20241105:
		return ProtocolVersion20241105
	default:
		return DefaultProtocolVersion
	}
}

// ---- JSON-RPC 2.0 wire types ----

// RPCRequest represents a single JSON-RPC 2.0 request or notification.
type RPCRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

// RPCResponse represents a single JSON-RPC 2.0 response.
type RPCResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *RPCError       `json:"error,omitempty"`
}

// RPCError represents a JSON-RPC 2.0 error object.
type RPCError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
	Data    any    `json:"data,omitempty"`
}

// NewRPCResult constructs a successful JSON-RPC 2.0 response.
func NewRPCResult(id json.RawMessage, result any) RPCResponse {
	return RPCResponse{
		JSONRPC: JSONRPCVersion,
		ID:      normalizeResponseID(id),
		Result:  result,
	}
}

// NewRPCError constructs a JSON-RPC 2.0 error response.
func NewRPCError(id json.RawMessage, code int, message string, data any) RPCResponse {
	return RPCResponse{
		JSONRPC: JSONRPCVersion,
		ID:      normalizeResponseID(id),
		Error: &RPCError{
			Code:    code,
			Message: message,
			Data:    data,
		},
	}
}

func normalizeResponseID(id json.RawMessage) json.RawMessage {
	trimmed := bytes.TrimSpace(id)
	if len(trimmed) == 0 {
		return json.RawMessage("null")
	}
	out := make(json.RawMessage, len(trimmed))
	copy(out, trimmed)
	return out
}

// ---- MCP handshake & capability wire types ----

// ServerInfo identifies this MCP server in the initialize response.
type ServerInfo struct {
	Name    string `json:"name"`
	Title   string `json:"title,omitempty"`
	Version string `json:"version"`
}

// ClientInfo identifies the connecting MCP client in initialize params.
type ClientInfo struct {
	Name    string `json:"name"`
	Version string `json:"version,omitempty"`
}

// InitializeParams holds the params object for the MCP initialize request.
type InitializeParams struct {
	ProtocolVersion string          `json:"protocolVersion"`
	Capabilities    json.RawMessage `json:"capabilities,omitempty"`
	ClientInfo      *ClientInfo     `json:"clientInfo,omitempty"`
}

// ToolsCapability advertises MCP tool support.
type ToolsCapability struct {
	ListChanged bool `json:"listChanged,omitempty"`
}

// ResourcesCapability advertises MCP resource support.
type ResourcesCapability struct {
	Subscribe   bool `json:"subscribe,omitempty"`
	ListChanged bool `json:"listChanged,omitempty"`
}

// PromptsCapability advertises MCP prompt support.
type PromptsCapability struct {
	ListChanged bool `json:"listChanged,omitempty"`
}

// ServerCapabilities describes capabilities advertised by initialize.
type ServerCapabilities struct {
	Tools     *ToolsCapability     `json:"tools,omitempty"`
	Resources *ResourcesCapability `json:"resources,omitempty"`
	Prompts   *PromptsCapability   `json:"prompts,omitempty"`
}

// InitializeResult is returned by the MCP initialize method.
type InitializeResult struct {
	ProtocolVersion string             `json:"protocolVersion"`
	Capabilities    ServerCapabilities `json:"capabilities"`
	ServerInfo      ServerInfo         `json:"serverInfo"`
	Instructions    string             `json:"instructions,omitempty"`
}

// ---- Tools wire types ----

// ToolAnnotations provides safety hints for MCP clients (2025-03-26 / 2025-06-18).
type ToolAnnotations struct {
	Title           string `json:"title,omitempty"`
	ReadOnlyHint    *bool  `json:"readOnlyHint,omitempty"`
	DestructiveHint *bool  `json:"destructiveHint,omitempty"`
	IdempotentHint  *bool  `json:"idempotentHint,omitempty"`
	OpenWorldHint   *bool  `json:"openWorldHint,omitempty"`
}

// Tool is the wire descriptor returned by tools/list.
type Tool struct {
	Name        string           `json:"name"`
	Title       string           `json:"title,omitempty"`
	Description string           `json:"description,omitempty"`
	InputSchema json.RawMessage  `json:"inputSchema"`
	Annotations *ToolAnnotations `json:"annotations,omitempty"`
}

// ListToolsResult is returned by tools/list.
type ListToolsResult struct {
	Tools []Tool `json:"tools"`
}

// ContentItem represents an MCP content block in tool results and prompt messages.
type ContentItem struct {
	Type     string `json:"type"`
	Text     string `json:"text,omitempty"`
	MimeType string `json:"mimeType,omitempty"`
}

// CallToolParams is the params payload for tools/call.
type CallToolParams struct {
	Name      string          `json:"name"`
	Arguments json.RawMessage `json:"arguments,omitempty"`
}

// CallToolResult is the result payload returned by tools/call.
type CallToolResult struct {
	Content []ContentItem `json:"content"`
	IsError bool          `json:"isError,omitempty"`
}

// ---- Resources wire types ----

// Resource is the wire descriptor returned by resources/list.
type Resource struct {
	URI         string `json:"uri"`
	Name        string `json:"name"`
	Title       string `json:"title,omitempty"`
	Description string `json:"description,omitempty"`
	MimeType    string `json:"mimeType,omitempty"`
}

// ListResourcesResult is returned by resources/list.
type ListResourcesResult struct {
	Resources []Resource `json:"resources"`
}

// ResourceTemplate is the wire descriptor returned by resources/templates/list.
type ResourceTemplate struct {
	URITemplate string `json:"uriTemplate"`
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
	MimeType    string `json:"mimeType,omitempty"`
}

// ListResourceTemplatesResult is returned by resources/templates/list.
type ListResourceTemplatesResult struct {
	ResourceTemplates []ResourceTemplate `json:"resourceTemplates"`
}

// ReadResourceParams is the params payload for resources/read.
type ReadResourceParams struct {
	URI string `json:"uri"`
}

// ResourceContent is one content entry returned by resources/read.
type ResourceContent struct {
	URI      string `json:"uri"`
	MimeType string `json:"mimeType,omitempty"`
	Text     string `json:"text,omitempty"`
	Blob     string `json:"blob,omitempty"`
}

// ReadResourceResult is returned by resources/read.
type ReadResourceResult struct {
	Contents []ResourceContent `json:"contents"`
}

// ---- Prompts wire types ----

// PromptArgument describes a single argument accepted by a prompt.
type PromptArgument struct {
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
	Required    bool   `json:"required,omitempty"`
}

// Prompt is the wire descriptor returned by prompts/list.
type Prompt struct {
	Name        string           `json:"name"`
	Title       string           `json:"title,omitempty"`
	Description string           `json:"description,omitempty"`
	Arguments   []PromptArgument `json:"arguments,omitempty"`
}

// ListPromptsResult is returned by prompts/list.
type ListPromptsResult struct {
	Prompts []Prompt `json:"prompts"`
}

// GetPromptParams is the params payload for prompts/get.
type GetPromptParams struct {
	Name      string            `json:"name"`
	Arguments map[string]string `json:"arguments,omitempty"`
}

// PromptMessage represents a message entry returned by prompts/get.
type PromptMessage struct {
	Role    string      `json:"role"`
	Content ContentItem `json:"content"`
}

// GetPromptResult is returned by prompts/get.
type GetPromptResult struct {
	Description string          `json:"description,omitempty"`
	Messages    []PromptMessage `json:"messages"`
}

// ---- Handler, registration, audit & context types ----

// ToolResult is returned by a ToolHandler and converted into a CallToolResult plus audit metadata.
type ToolResult struct {
	// Data, when non-nil and Content is empty, is marshaled as compact JSON into a text content block.
	Data any
	// Text, when non-empty and both Content and Data are empty, is placed into a text content block.
	Text string
	// Content overrides Data and Text when explicitly provided.
	Content []ContentItem
	// IsError marks the returned CallToolResult as a tool-level error (isError: true).
	IsError bool
	// Summary is a concise human-readable summary propagated to ToolAudit.Summary.
	Summary string
	// DryRun indicates a write tool ran in preview/dry-run mode without mutating state.
	DryRun bool
	// NoMutation indicates a write-registered tool executed a read-only/diagnostic sub-action without mutating state.
	NoMutation bool
}

// JSONResult builds a ToolResult whose payload will be JSON-encoded into a text content block.
func JSONResult(data any, summary string) ToolResult {
	return ToolResult{
		Data:    data,
		Summary: summary,
	}
}

// TextResult builds a plain-text ToolResult.
func TextResult(text, summary string) ToolResult {
	return ToolResult{
		Text:    text,
		Summary: summary,
	}
}

// ErrorResult builds a tool-level error ToolResult (isError: true).
func ErrorResult(message string) ToolResult {
	return ToolResult{
		Text:    message,
		IsError: true,
	}
}

// ToolHandler executes a registered MCP tool.
// args is guaranteed to be a valid JSON object (defaulting to "{}").
type ToolHandler func(ctx context.Context, args json.RawMessage) (ToolResult, error)

// ToolDef registers a tool on an MCP Server.
type ToolDef struct {
	Name        string
	Title       string
	Description string
	// InputSchema describes the tool arguments as JSON Schema.
	// Accepts json.RawMessage, []byte, string, or any JSON-marshalable value.
	// When nil/empty, defaults to {"type":"object","properties":{}}.
	InputSchema any
	// ReadOnly marks the tool safe in read-only mode and update_pending windows.
	// When ReadOnly is false, the tool is filtered from tools/list if !AllowWrite,
	// guarded by PreWriteCheck before execution, and rejected if !AllowWrite.
	ReadOnly bool
	// StockTuning marks a Level-3 stock router system tuning tool that requires
	// both AllowWrite and AllowStockTuning (ZTEPlus-Tool attestation + admin toggle).
	StockTuning bool
	// StockWeb marks a stock :80 web admin bridge tool that requires AllowStockWeb
	// (verified 0600 credential). Write StockWeb tools also require AllowWrite.
	StockWeb    bool
	Destructive bool
	Idempotent  bool
	Handler     ToolHandler
}

// ResourceHandler resolves a registered resource URI to its textual content.
type ResourceHandler func(ctx context.Context) (string, error)

// ResourceDef registers a resource on an MCP Server.
type ResourceDef struct {
	URI         string
	Name        string
	Title       string
	Description string
	MimeType    string
	Handler     ResourceHandler
}

// PromptHandler renders a registered prompt with the provided string arguments.
type PromptHandler func(ctx context.Context, args map[string]string) (GetPromptResult, error)

// PromptDef registers a prompt on an MCP Server.
type PromptDef struct {
	Name        string
	Title       string
	Description string
	Arguments   []PromptArgument
	Handler     PromptHandler
}

// ToolAudit captures execution metadata emitted to CallContext.OnToolCall.
type ToolAudit struct {
	Tool       string
	Write      bool
	DryRun     bool
	NoMutation bool
	ClientIP   string
	OK         bool
	Summary    string
	Error      string
	Duration   time.Duration
	DurationMS int64
}

// CallContext carries per-request authorization, hooks, and metadata into Server.
type CallContext struct {
	// PluginTools is a trusted host callback. Resolve it per list/call, never
	// register per-installation grants in the process-wide built-in catalog.
	PluginTools func() []ToolDef
	// AllowWrite controls whether write tools (ReadOnly == false) are exposed and executable.
	AllowWrite bool
	// AllowStockTuning controls whether Level-3 stock system tuning tools (StockTuning == true)
	// are exposed and executable (requires AllowWrite as well).
	AllowStockTuning bool
	// StockTuningLockedReason optionally carries the live attestation/lock reason
	// (e.g. firmware version mismatch) so blocked MCP calls report actionable diagnostics.
	StockTuningLockedReason string
	// AllowStockWeb controls whether stock :80 web admin tools (StockWeb == true)
	// are exposed and executable (verified isolated credential + admin toggle).
	AllowStockWeb        bool
	StockWebLockedReason string
	// DisabledTools optionally lists individual tool names disabled by the admin.
	// Disabled tools are hidden from tools/list and rejected by tools/call.
	DisabledTools map[string]bool
	// RefreshAuth optionally refreshes mutable authorization flags from live
	// backend state before each tools/list or tools/call (including subsequent
	// items in a JSON-RPC batch).
	RefreshAuth func(CallContext) (CallContext, *HTTPStatusError)
	// ClientIP records the caller's IP address for audit trails and self-lockout guards.
	ClientIP string
	// PreWriteCheck runs before any write tool executes. Returning a non-nil error
	// aborts the HTTP request before execution (defaulting to HTTP 423 Locked, or
	// HTTPStatusError.StatusCode() when an *HTTPStatusError is returned).
	PreWriteCheck func() error
	// OnToolCall receives an audit record for every tools/call attempt against a registered tool.
	OnToolCall func(ToolAudit)
}

// IsToolDisabled reports whether the named tool is individually disabled in this CallContext.
func (c CallContext) IsToolDisabled(name string) bool {
	return len(c.DisabledTools) > 0 && c.DisabledTools[name]
}

// HTTPStatusError instructs the MCP HTTP transport to abort a request with a specific
// HTTP status code and JSON body instead of a normal 200 JSON-RPC response.
type HTTPStatusError struct {
	Status  int
	Code    string
	Message string
	Body    any
}

// Error implements error.
func (e *HTTPStatusError) Error() string {
	if e == nil {
		return ""
	}
	if e.Message != "" {
		return e.Message
	}
	if e.Code != "" {
		return e.Code
	}
	return http.StatusText(e.StatusCode())
}

// StatusCode returns the HTTP status code, defaulting to 423 Locked.
func (e *HTTPStatusError) StatusCode() int {
	if e != nil && e.Status > 0 {
		return e.Status
	}
	return http.StatusLocked
}

// DecodeArgs unmarshals raw MCP tool arguments into a typed struct.
// Empty or null raw input leaves the zero value of T without error.
func DecodeArgs[T any](raw json.RawMessage) (T, error) {
	var out T
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return out, nil
	}
	if err := json.Unmarshal(trimmed, &out); err != nil {
		return out, fmt.Errorf("invalid arguments: %w", err)
	}
	return out, nil
}

type callCtxKey struct{}

func withCallContext(ctx context.Context, opts CallContext) context.Context {
	return context.WithValue(ctx, callCtxKey{}, opts)
}

// ClientIPFromContext extracts CallContext.ClientIP from a handler context.
func ClientIPFromContext(ctx context.Context) string {
	if opts, ok := ctx.Value(callCtxKey{}).(CallContext); ok {
		return opts.ClientIP
	}
	return ""
}

// AllowWriteFromContext reports CallContext.AllowWrite from a handler context.
func AllowWriteFromContext(ctx context.Context) bool {
	if opts, ok := ctx.Value(callCtxKey{}).(CallContext); ok {
		return opts.AllowWrite
	}
	return false
}
