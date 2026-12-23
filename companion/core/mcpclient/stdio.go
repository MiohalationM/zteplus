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
	"time"
)

// MaxStdioLineBytes is the maximum length of a single newline-delimited
// JSON-RPC message accepted by ServeStdio (4 MiB).
const MaxStdioLineBytes = 4 * 1024 * 1024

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
	if client == nil {
		return errors.New("mcpclient: nil client")
	}
	if errOut == nil {
		errOut = io.Discard
	}
	var usedRemote bool
	defer func() {
		if !usedRemote && client.getSessionID() == "" {
			return
		}
		delCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = client.DeleteSession(delCtx)
	}()

	// Read stdin lines on a dedicated goroutine so canceling ctx unblocks an
	// idle blocking Read promptly instead of waiting for the next newline/EOF.
	lineCh := make(chan scanEvent, 1)
	stopReader := make(chan struct{})
	defer close(stopReader)

	if ds, ok := in.(readDeadlineSetter); ok {
		watchDone := make(chan struct{})
		defer close(watchDone)
		go func() {
			select {
			case <-ctx.Done():
				_ = ds.SetReadDeadline(time.Now())
			case <-watchDone:
			}
		}()
	}

	go func() {
		scanner := bufio.NewScanner(in)
		scanner.Buffer(make([]byte, 64*1024), MaxStdioLineBytes)
		for scanner.Scan() {
			// Copy because scanner reuses its backing buffer on next Scan.
			payload := append([]byte(nil), bytes.TrimSpace(scanner.Bytes())...)
			select {
			case lineCh <- scanEvent{line: payload}:
			case <-stopReader:
				return
			}
		}
		ev := scanEvent{eof: true, err: scanner.Err()}
		select {
		case lineCh <- ev:
		case <-stopReader:
		}
	}()

	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		var ev scanEvent
		select {
		case <-ctx.Done():
			return ctx.Err()
		case ev = <-lineCh:
		}
		if ev.eof {
			if ev.err != nil {
				if ctx.Err() != nil {
					return ctx.Err()
				}
				if errors.Is(ev.err, bufio.ErrTooLong) {
					fmt.Fprintf(errOut, "zteplus-mcp: incoming line exceeds %d bytes\n", MaxStdioLineBytes)
					return fmt.Errorf("mcpclient: stdio line exceeds %d bytes", MaxStdioLineBytes)
				}
				return ev.err
			}
			return nil
		}
		if len(ev.line) == 0 {
			continue
		}
		sentRemote, err := handleStdioLineTracked(ctx, client, ev.line, out, errOut)
		if sentRemote {
			usedRemote = true
		}
		if err != nil {
			return err
		}
	}
}

type readDeadlineSetter interface{ SetReadDeadline(time.Time) error }
type scanEvent struct {
	line []byte
	eof  bool
	err  error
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

func handleStdioLineTracked(ctx context.Context, client *Client, payload []byte, out io.Writer, errOut io.Writer) (bool, error) {
	info := inspectIncoming(payload)
	if !info.valid {
		fmt.Fprintln(errOut, "zteplus-mcp: received invalid JSON on stdin")
		return false, writeJSONLine(out, buildErrorEnvelope(json.RawMessage("null"), -32700, "Parse error: invalid JSON", nil))
	}

	// Reject the entire batch before transmission. An old call may
	// contain administrator credentials in arguments.
	if retiredCall(payload) {
		return false, writeTransportError(out, info, errManualOnly)
	}
	status, body, err := client.rawCall(ctx, payload, false)
	if err != nil {
		fmt.Fprintln(errOut, "zteplus-mcp:", bridgeMessage(err))
		return true, writeTransportError(out, info, err)
	}

	// Suppress stdout on HTTP 202/204, empty body, or pure notifications.
	if status == http.StatusAccepted || status == http.StatusNoContent || len(bytes.TrimSpace(body)) == 0 {
		return true, nil
	}
	if len(info.requestIDs) == 0 && !info.emptyBatch {
		return true, nil
	}

	var compacted bytes.Buffer
	if compactErr := json.Compact(&compacted, body); compactErr != nil {
		fmt.Fprintln(errOut, "zteplus-mcp:", errBadReply)
		return true, writeTransportError(out, info, errBadReply)
	}
	compacted.WriteByte('\n')
	_, writeErr := out.Write(compacted.Bytes())
	return true, writeErr
}

var errBadReply = errors.New("路由器回复格式异常，请检查面板地址和连接状态。")

// Neither the endpoint URL nor the HTTP error body belongs in model context.
func bridgeMessage(err error) string {
	if errors.Is(err, errManualOnly) {
		return errManualOnly.Error()
	}
	if errors.Is(err, errBadReply) {
		return errBadReply.Error()
	}
	var h *HTTPError
	if errors.As(err, &h) {
		switch h.StatusCode {
		case http.StatusUnauthorized, http.StatusForbidden:
			return fmt.Sprintf("HTTP %d，请在路由器面板核对 MCP 授权。", h.StatusCode)
		case http.StatusLocked:
			return "HTTP 423，操作暂时锁定，请先查看面板状态。"
		}
		return fmt.Sprintf("路由器请求失败（HTTP %d），请先核对操作结果。", h.StatusCode)
	}
	return "路由器 MCP 连接不可用，请检查连接，必要时打开 ZTEPlus 工具箱手动救援。"
}

func writeTransportError(out io.Writer, info parsedIncoming, callErr error) error {
	code, data := mapErrorToRPCCode(callErr)
	msg := bridgeMessage(callErr)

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
	if errors.Is(err, errManualOnly) {
		return -32601, nil
	}
	var httpErr *HTTPError
	if errors.As(err, &httpErr) {
		data := map[string]any{"http_status": httpErr.StatusCode}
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
