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
	"strings"
	"time"
)

// MaxStdioLineBytes is the maximum length of a single newline-delimited
// JSON-RPC message accepted by ServeStdio (4 MiB).
const MaxStdioLineBytes = 4 * 1024 * 1024

// DefaultProbeTimeout bounds remote router calls for initialize / ping /
// tools/list when local companion tools are registered, so offline fallback
// responds promptly when the router is rebooting or has not been flashed yet.
const DefaultProbeTimeout = 5 * time.Second

// LocalToolHandler executes a companion-local MCP tool and returns a
// JSON-serializable result or an error.
type LocalToolHandler func(ctx context.Context, args json.RawMessage) (any, error)

// LocalTool describes one locally handled MCP tool merged alongside router
// tools by ServeStdioWithOptions.
type LocalTool struct {
	Definition Tool
	Handler    LocalToolHandler
}

// StdioOptions configures ServeStdioWithOptions.
type StdioOptions struct {
	// LocalTools are merged into tools/list and handled locally in tools/call.
	// When non-empty, initialize / ping / tools/list degrade gracefully to
	// companion-only mode whenever the router HTTP MCP endpoint is unreachable.
	LocalTools []LocalTool
	// ServerName and ServerVersion populate serverInfo when initialize is
	// served locally in offline companion-only mode.
	ServerName    string
	ServerVersion string
	// ProbeTimeout caps router HTTP calls during initialize / ping / tools/list
	// when LocalTools are enabled (default DefaultProbeTimeout).
	ProbeTimeout time.Duration
}

// ServeStdio bridges newline-delimited JSON-RPC 2.0 MCP traffic from in/out to
// the router's Streamable HTTP /api/v1/mcp endpoint.
//
// Guarantees:
//   - Only compacted single-line JSON-RPC 2.0 messages are written to out.
//   - Notifications and HTTP 202/204 responses produce no stdout output.
//   - HTTP and transport errors synthesize valid JSON-RPC 2.0 error envelopes
//     preserving request IDs (for both single requests and batches).
//   - Diagnostic logs go strictly to errOut.
//   - On exit, a best-effort HTTP DELETE /api/v1/mcp is sent.
func ServeStdio(ctx context.Context, client *Client, in io.Reader, out io.Writer, errOut io.Writer) error {
	return ServeStdioWithOptions(ctx, client, StdioOptions{}, in, out, errOut)
}

// ServeStdioWithOptions extends ServeStdio with optional companion-local MCP
// tools and offline resilience when the router HTTP MCP endpoint is unavailable.
func ServeStdioWithOptions(ctx context.Context, client *Client, opts StdioOptions, in io.Reader, out io.Writer, errOut io.Writer) error {
	if client == nil && len(opts.LocalTools) == 0 {
		return errors.New("mcpclient: nil client")
	}
	if errOut == nil {
		errOut = io.Discard
	}
	if client != nil {
		defer func() {
			delCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			_ = client.DeleteSession(delCtx)
		}()
	}

	var bridge *stdioBridge
	if len(opts.LocalTools) > 0 {
		bridge = newStdioBridge(client, opts, errOut)
	}

	scanner := bufio.NewScanner(in)
	scanner.Buffer(make([]byte, 64*1024), MaxStdioLineBytes)

	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		if !scanner.Scan() {
			break
		}
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 {
			continue
		}
		// Copy because scanner reuses its backing buffer on next Scan.
		payload := append([]byte(nil), line...)
		if bridge != nil {
			if err := bridge.handleLine(ctx, payload, out); err != nil {
				return err
			}
		} else {
			if err := handleStdioLine(ctx, client, payload, out, errOut); err != nil {
				return err
			}
		}
	}

	if err := scanner.Err(); err != nil {
		if errors.Is(err, bufio.ErrTooLong) {
			fmt.Fprintf(errOut, "zteplus-mcp: incoming line exceeds %d bytes\n", MaxStdioLineBytes)
			return fmt.Errorf("mcpclient: stdio line exceeds %d bytes", MaxStdioLineBytes)
		}
		return err
	}
	return nil
}

type stdioBridge struct {
	client       *Client
	localTools   []LocalTool
	localByName  map[string]LocalTool
	serverName   string
	serverVer    string
	probeTimeout time.Duration
	errOut       io.Writer
}

func newStdioBridge(client *Client, opts StdioOptions, errOut io.Writer) *stdioBridge {
	byName := make(map[string]LocalTool, len(opts.LocalTools))
	tools := make([]LocalTool, 0, len(opts.LocalTools))
	for _, lt := range opts.LocalTools {
		name := strings.TrimSpace(lt.Definition.Name)
		if name == "" || lt.Handler == nil {
			continue
		}
		lt.Definition.Name = name
		byName[name] = lt
		tools = append(tools, lt)
	}
	name := strings.TrimSpace(opts.ServerName)
	if name == "" {
		name = "zteplus-companion"
	}
	ver := strings.TrimSpace(opts.ServerVersion)
	if ver == "" {
		ver = "1.0.0"
	}
	pt := opts.ProbeTimeout
	if pt <= 0 {
		pt = DefaultProbeTimeout
	}
	return &stdioBridge{
		client:       client,
		localTools:   tools,
		localByName:  byName,
		serverName:   name,
		serverVer:    ver,
		probeTimeout: pt,
		errOut:       errOut,
	}
}

func (b *stdioBridge) endpointLabel() string {
	if b.client == nil {
		return "(unconfigured)"
	}
	if ep, err := b.client.endpoint(); err == nil {
		return ep
	}
	return strings.TrimSpace(b.client.EndpointURL)
}

func (b *stdioBridge) withProbeTimeout(ctx context.Context) (context.Context, context.CancelFunc) {
	if deadline, ok := ctx.Deadline(); ok && time.Until(deadline) <= b.probeTimeout {
		return ctx, func() {}
	}
	return context.WithTimeout(ctx, b.probeTimeout)
}

func (b *stdioBridge) handleLine(ctx context.Context, payload []byte, out io.Writer) error {
	info := inspectIncoming(payload)
	if !info.valid {
		fmt.Fprintln(b.errOut, "zteplus-mcp: received invalid JSON on stdin")
		return writeJSONLine(out, buildErrorEnvelope(json.RawMessage("null"), -32700, "Parse error: invalid JSON", nil))
	}

	if info.isBatch {
		if info.emptyBatch {
			return writeJSONLine(out, buildErrorEnvelope(json.RawMessage("null"), -32600, "Invalid Request: empty batch", nil))
		}
		var arr []json.RawMessage
		if err := json.Unmarshal(payload, &arr); err != nil {
			return writeJSONLine(out, buildErrorEnvelope(json.RawMessage("null"), -32700, "Parse error: invalid JSON", nil))
		}
		responses := make([]json.RawMessage, 0, len(arr))
		for _, elem := range arr {
			if resp := b.handleSingle(ctx, elem); len(resp) > 0 {
				responses = append(responses, json.RawMessage(resp))
			}
		}
		if len(responses) == 0 {
			return nil
		}
		raw, err := json.Marshal(responses)
		if err != nil {
			return err
		}
		return writeJSONLine(out, raw)
	}

	resp := b.handleSingle(ctx, payload)
	if len(resp) == 0 {
		return nil
	}
	return writeJSONLine(out, resp)
}

type incomingRPCMessage struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params"`
}

func (b *stdioBridge) handleSingle(ctx context.Context, rawObj []byte) []byte {
	var msg incomingRPCMessage
	if err := json.Unmarshal(rawObj, &msg); err != nil {
		return buildErrorEnvelope(json.RawMessage("null"), -32600, "Invalid Request", nil)
	}
	hasID := len(bytes.TrimSpace(msg.ID)) > 0
	if !hasID {
		// Pure notification: best-effort forward, never print to stdout.
		if b.client != nil {
			pctx, cancel := b.withProbeTimeout(ctx)
			defer cancel()
			if _, _, err := b.client.RawCall(pctx, rawObj); err != nil {
				fmt.Fprintf(b.errOut, "zteplus-mcp: notification %s forward skipped (router offline): %v\n", msg.Method, err)
			}
		}
		return nil
	}
	id := normalizeRawID(msg.ID)

	switch msg.Method {
	case "initialize":
		return b.handleInitialize(ctx, id, rawObj)
	case "ping":
		return b.handlePing(ctx, id, rawObj)
	case "tools/list":
		return b.handleToolsList(ctx, id, msg.Params, rawObj)
	case "tools/call":
		return b.handleToolsCall(ctx, id, msg.Params, rawObj)
	default:
		return b.forwardRemote(ctx, id, msg.Method, rawObj)
	}
}

func (b *stdioBridge) handleInitialize(ctx context.Context, id json.RawMessage, rawObj []byte) []byte {
	var remoteErr error
	if b.client != nil {
		pctx, cancel := b.withProbeTimeout(ctx)
		defer cancel()
		status, body, err := b.client.RawCall(pctx, rawObj)
		if err == nil && status != http.StatusAccepted && status != http.StatusNoContent && len(bytes.TrimSpace(body)) > 0 {
			var env rpcResponse
			if uerr := json.Unmarshal(body, &env); uerr == nil && env.Error == nil && len(env.Result) > 0 {
				var res map[string]any
				if json.Unmarshal(env.Result, &res) == nil {
					const companionHint = "Local companion_* tools are also available via zteplus-tool (backups, inspect, backup_stock, install/reflash, restore_stock)."
					if existing, _ := res["instructions"].(string); strings.TrimSpace(existing) != "" {
						res["instructions"] = strings.TrimSpace(existing) + "\n" + companionHint
					} else {
						res["instructions"] = companionHint
					}
					return buildResultEnvelope(id, res)
				}
				return body
			}
			if uerr := json.Unmarshal(body, &env); uerr == nil && env.Error != nil {
				remoteErr = env.Error
			} else {
				remoteErr = errors.New("invalid initialize response from router")
			}
		} else if err != nil {
			remoteErr = err
		}
	}

	if remoteErr != nil {
		fmt.Fprintf(b.errOut, "zteplus-mcp: router MCP unreachable during initialize (%v); entering companion-only offline mode\n", remoteErr)
	}

	note := fmt.Sprintf(
		"Router HTTP MCP endpoint (%s) is currently unreachable",
		b.endpointLabel(),
	)
	if remoteErr != nil {
		note += fmt.Sprintf(" (%v)", remoteErr)
	}
	note += ". Running in companion-only offline mode: local companion_* tools (companion_backups_list, companion_inspect, companion_backup_stock, companion_install, companion_restore_stock, companion_rollback_stock_tuning) remain available. Router tools will merge automatically once the router MCP endpoint is online."

	return buildResultEnvelope(id, InitializeResult{
		ProtocolVersion: DefaultProtocolVersion,
		Capabilities:    json.RawMessage(`{"tools":{}}`),
		ServerInfo: ServerInfo{
			Name:    b.serverName,
			Version: b.serverVer,
		},
		Instructions: note,
	})
}

func (b *stdioBridge) handlePing(ctx context.Context, id json.RawMessage, rawObj []byte) []byte {
	if b.client != nil {
		pctx, cancel := b.withProbeTimeout(ctx)
		defer cancel()
		status, body, err := b.client.RawCall(pctx, rawObj)
		if err == nil && status != http.StatusAccepted && status != http.StatusNoContent && len(bytes.TrimSpace(body)) > 0 {
			return body
		}
	}
	return buildResultEnvelope(id, map[string]any{})
}

func (b *stdioBridge) handleToolsList(ctx context.Context, id json.RawMessage, rawParams json.RawMessage, rawObj []byte) []byte {
	var params struct {
		Cursor string `json:"cursor"`
	}
	if len(bytes.TrimSpace(rawParams)) > 0 {
		_ = json.Unmarshal(rawParams, &params)
	}

	var remoteErr error
	if b.client != nil {
		pctx, cancel := b.withProbeTimeout(ctx)
		defer cancel()
		status, body, err := b.client.RawCall(pctx, rawObj)
		if err == nil && status != http.StatusAccepted && status != http.StatusNoContent && len(bytes.TrimSpace(body)) > 0 {
			var env rpcResponse
			if uerr := json.Unmarshal(body, &env); uerr == nil && env.Error == nil && len(env.Result) > 0 {
				var resObj map[string]json.RawMessage
				if json.Unmarshal(env.Result, &resObj) == nil {
					var remoteTools []Tool
					if rawTools, ok := resObj["tools"]; ok {
						_ = json.Unmarshal(rawTools, &remoteTools)
					}
					if strings.TrimSpace(params.Cursor) == "" {
						seen := make(map[string]bool, len(remoteTools))
						for _, t := range remoteTools {
							seen[t.Name] = true
						}
						for _, lt := range b.localTools {
							if !seen[lt.Definition.Name] {
								remoteTools = append(remoteTools, lt.Definition)
							}
						}
					}
					mergedBytes, mErr := json.Marshal(remoteTools)
					if mErr == nil {
						resObj["tools"] = mergedBytes
						return buildResultEnvelope(id, resObj)
					}
				}
			} else if uerr == nil && env.Error != nil {
				remoteErr = env.Error
			} else {
				remoteErr = errors.New("invalid tools/list response from router")
			}
		} else if err != nil {
			remoteErr = err
		}
	}

	if remoteErr != nil {
		fmt.Fprintf(b.errOut, "zteplus-mcp: router MCP unavailable during tools/list (%v); returning local companion_* tools only\n", remoteErr)
	}

	offlineSuffix := fmt.Sprintf(" [Note: router HTTP MCP endpoint (%s) is currently unreachable; only local companion_* tools are available until ZTEPlus MCP is online.]", b.endpointLabel())
	outTools := make([]Tool, 0, len(b.localTools))
	for _, lt := range b.localTools {
		def := lt.Definition
		if def.Description != "" {
			def.Description += offlineSuffix
		} else {
			def.Description = strings.TrimSpace(offlineSuffix)
		}
		outTools = append(outTools, def)
	}
	return buildResultEnvelope(id, map[string]any{
		"tools": outTools,
	})
}

func (b *stdioBridge) handleToolsCall(ctx context.Context, id json.RawMessage, rawParams json.RawMessage, rawObj []byte) []byte {
	var params struct {
		Name      string          `json:"name"`
		Arguments json.RawMessage `json:"arguments"`
	}
	if err := json.Unmarshal(rawParams, &params); err != nil {
		return buildErrorEnvelope(id, -32602, "Invalid params for tools/call", nil)
	}
	toolName := strings.TrimSpace(params.Name)
	if lt, ok := b.localByName[toolName]; ok {
		val, err := lt.Handler(ctx, params.Arguments)
		if err != nil {
			errPayload, _ := json.Marshal(map[string]any{
				"error": err.Error(),
				"tool":  toolName,
			})
			return buildResultEnvelope(id, CallToolResult{
				Content: []ContentItem{{Type: "text", Text: string(errPayload)}},
				IsError: true,
			})
		}
		encoded, mErr := json.Marshal(val)
		if mErr != nil {
			errPayload, _ := json.Marshal(map[string]any{
				"error": fmt.Sprintf("marshal tool result: %v", mErr),
				"tool":  toolName,
			})
			return buildResultEnvelope(id, CallToolResult{
				Content: []ContentItem{{Type: "text", Text: string(errPayload)}},
				IsError: true,
			})
		}
		return buildResultEnvelope(id, CallToolResult{
			Content: []ContentItem{{Type: "text", Text: string(encoded)}},
		})
	}

	// Not a local tool: forward to router HTTP MCP endpoint.
	return b.forwardRemote(ctx, id, "tools/call:"+toolName, rawObj)
}

func (b *stdioBridge) forwardRemote(ctx context.Context, id json.RawMessage, label string, rawObj []byte) []byte {
	if b.client == nil {
		return buildErrorEnvelope(id, -32000,
			fmt.Sprintf("路由器 MCP 端点未配置，无法执行 %s；本地 companion_* 工具仍可正常使用。", label),
			map[string]any{"router_offline": true})
	}
	status, body, err := b.client.RawCall(ctx, rawObj)
	if err != nil {
		fmt.Fprintf(b.errOut, "zteplus-mcp: %s failed: %v\n", label, err)
		code, data := mapErrorToRPCCode(err)
		if data == nil {
			data = map[string]any{}
		}
		data["router_offline"] = true
		msg := fmt.Sprintf("路由器 MCP 端点（%s）当前不可达或拒绝访问：%v。本地 companion_* 工具（companion_inspect / companion_backups_list / companion_backup_stock / companion_install / companion_restore_stock / companion_rollback_stock_tuning）仍可正常使用。",
			b.endpointLabel(), err)
		return buildErrorEnvelope(id, code, msg, data)
	}
	if status == http.StatusAccepted || status == http.StatusNoContent || len(bytes.TrimSpace(body)) == 0 {
		return nil
	}
	if !json.Valid(body) {
		fmt.Fprintf(b.errOut, "zteplus-mcp: invalid JSON response from router for %s\n", label)
		return buildErrorEnvelope(id, -32000, "invalid JSON response from router MCP endpoint", nil)
	}
	return body
}

func buildResultEnvelope(id json.RawMessage, result any) []byte {
	env := struct {
		JSONRPC string          `json:"jsonrpc"`
		ID      json.RawMessage `json:"id"`
		Result  any             `json:"result"`
	}{
		JSONRPC: "2.0",
		ID:      normalizeRawID(id),
		Result:  result,
	}
	raw, _ := json.Marshal(env)
	return raw
}

type parsedIncoming struct {
	valid      bool
	isBatch    bool
	requestIDs []json.RawMessage // non-empty when response(s) are expected
	emptyBatch bool
}

func inspectIncoming(payload []byte) parsedIncoming {
	trimmed := bytes.TrimSpace(payload)
	if len(trimmed) == 0 || !json.Valid(trimmed) {
		return parsedIncoming{valid: false}
	}
	switch trimmed[0] {
	case '{':
		var obj map[string]json.RawMessage
		if err := json.Unmarshal(trimmed, &obj); err != nil {
			return parsedIncoming{valid: false}
		}
		p := parsedIncoming{valid: true}
		if rawID, hasID := obj["id"]; hasID {
			p.requestIDs = []json.RawMessage{normalizeRawID(rawID)}
		}
		return p
	case '[':
		var arr []json.RawMessage
		if err := json.Unmarshal(trimmed, &arr); err != nil {
			return parsedIncoming{valid: false}
		}
		p := parsedIncoming{valid: true, isBatch: true, emptyBatch: len(arr) == 0}
		for _, elem := range arr {
			var obj map[string]json.RawMessage
			if err := json.Unmarshal(elem, &obj); err != nil {
				// Invalid batch element: still synthesize a null-id error on transport failure.
				p.requestIDs = append(p.requestIDs, json.RawMessage("null"))
				continue
			}
			if rawID, hasID := obj["id"]; hasID {
				p.requestIDs = append(p.requestIDs, normalizeRawID(rawID))
			}
		}
		return p
	default:
		return parsedIncoming{valid: false}
	}
}

func normalizeRawID(raw json.RawMessage) json.RawMessage {
	t := bytes.TrimSpace(raw)
	if len(t) == 0 {
		return json.RawMessage("null")
	}
	return t
}

func handleStdioLine(ctx context.Context, client *Client, payload []byte, out io.Writer, errOut io.Writer) error {
	info := inspectIncoming(payload)
	if !info.valid {
		fmt.Fprintln(errOut, "zteplus-mcp: received invalid JSON on stdin")
		return writeJSONLine(out, buildErrorEnvelope(json.RawMessage("null"), -32700, "Parse error: invalid JSON", nil))
	}

	status, body, err := client.RawCall(ctx, payload)
	if err != nil {
		fmt.Fprintf(errOut, "zteplus-mcp: %v\n", err)
		return writeTransportError(out, info, err)
	}

	// Suppress stdout on HTTP 202/204, empty body, or pure notifications.
	if status == http.StatusAccepted || status == http.StatusNoContent || len(bytes.TrimSpace(body)) == 0 {
		return nil
	}
	if len(info.requestIDs) == 0 && !info.emptyBatch {
		return nil
	}

	var compacted bytes.Buffer
	if compactErr := json.Compact(&compacted, body); compactErr != nil {
		fmt.Fprintf(errOut, "zteplus-mcp: invalid JSON response from server: %v\n", compactErr)
		return writeTransportError(out, info, fmt.Errorf("invalid JSON response from server: %w", compactErr))
	}
	compacted.WriteByte('\n')
	_, writeErr := out.Write(compacted.Bytes())
	return writeErr
}

func writeTransportError(out io.Writer, info parsedIncoming, callErr error) error {
	code, data := mapErrorToRPCCode(callErr)
	msg := callErr.Error()

	if info.isBatch {
		if info.emptyBatch {
			return writeJSONLine(out, buildErrorEnvelope(json.RawMessage("null"), code, msg, data))
		}
		if len(info.requestIDs) == 0 {
			// Batch contained only notifications: suppress stdout.
			return nil
		}
		envelopes := make([]json.RawMessage, 0, len(info.requestIDs))
		for _, id := range info.requestIDs {
			envelopes = append(envelopes, buildErrorEnvelope(id, code, msg, data))
		}
		raw, err := json.Marshal(envelopes)
		if err != nil {
			return err
		}
		return writeJSONLine(out, raw)
	}

	if len(info.requestIDs) == 0 {
		// Pure notification: suppress stdout.
		return nil
	}
	return writeJSONLine(out, buildErrorEnvelope(info.requestIDs[0], code, msg, data))
}

func mapErrorToRPCCode(err error) (int, map[string]any) {
	var httpErr *HTTPError
	if errors.As(err, &httpErr) {
		data := map[string]any{"http_status": httpErr.StatusCode}
		if httpErr.Code != "" {
			data["code"] = httpErr.Code
		}
		switch httpErr.StatusCode {
		case http.StatusUnauthorized:
			return -32001, data
		case http.StatusForbidden:
			return -32003, data
		case http.StatusLocked:
			return -32023, data
		default:
			return -32000, data
		}
	}
	return -32000, nil
}

type jsonRPCErrorEnvelope struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Error   struct {
		Code    int            `json:"code"`
		Message string         `json:"message"`
		Data    map[string]any `json:"data,omitempty"`
	} `json:"error"`
}

func buildErrorEnvelope(id json.RawMessage, code int, message string, data map[string]any) []byte {
	var env jsonRPCErrorEnvelope
	env.JSONRPC = "2.0"
	env.ID = normalizeRawID(id)
	env.Error.Code = code
	env.Error.Message = message
	env.Error.Data = data
	raw, _ := json.Marshal(env)
	return raw
}

func writeJSONLine(out io.Writer, raw []byte) error {
	var compacted bytes.Buffer
	if err := json.Compact(&compacted, raw); err != nil {
		return err
	}
	compacted.WriteByte('\n')
	_, err := out.Write(compacted.Bytes())
	return err
}
