package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"zteplus/internal/auth"
	"zteplus/internal/mcp"
	"zteplus/internal/timeline"
)

type timelineStub struct {
	Backend
	log timeline.Log
}

func (*timelineStub) SessionSecret() string { return "" }
func (*timelineStub) SessionEpoch() int64   { return 0 }
func (*timelineStub) UpdatePending() bool   { return false }
func (b *timelineStub) TimelinePage(n int, cursor string) (timeline.Page, error) {
	return b.log.Page(n, cursor)
}
func (b *timelineStub) TimelineExport() timeline.Archive { return b.log.Export() }

func TestTimelineMCPReadOnlyPaging(t *testing.T) {
	be := new(timelineStub)
	for range 52 {
		be.log.Append("plugin.install", "pending")
	}
	be.log.Append("plugin.confirm", "success")
	srv := New(be, Config{}).buildMCPServer()
	call := func(args map[string]any, disabled bool) []byte {
		t.Helper()
		wire, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": map[string]any{"name": "router_logs", "arguments": args}})
		_, raw, err := srv.Dispatch(t.Context(), wire, mcp.CallContext{DisabledTools: map[string]bool{"router_logs": disabled}})
		if err != nil {
			t.Fatal(err)
		}
		for _, k := range []string{"prev_digest", "latest_digest", "initial_digest", "never-echo-input"} {
			if strings.Contains(string(raw), k) {
				t.Fatal("unexpected data in tool response")
			}
		}
		return raw
	}
	args := map[string]any{"source": "timeline", "lines": 300, "contains": "CONFIRM"}
	read := func() timelineReadPage {
		t.Helper()
		var reply struct{ Result mcp.CallToolResult }
		var p timelineReadPage
		if json.Unmarshal(call(args, false), &reply) != nil || reply.Result.IsError || len(reply.Result.Content) != 1 || json.Unmarshal([]byte(reply.Result.Content[0].Text), &p) != nil {
			t.Fatal("invalid tool response")
		}
		return p
	}
	page := read()
	if page.Scanned != 50 || len(page.Events) != 1 || page.Events[0].Seq != 53 || page.Next == "" {
		t.Fatal("bad timeline page")
	}
	args["cursor"] = page.Next
	args["contains"] = ""
	if p := read(); p.Scanned != 3 || len(p.Events) != 3 || p.Next != "" {
		t.Fatal("second page lost")
	}
	if strings.Contains(string(call(args, true)), "plugin.install") {
		t.Fatal("disabled tool read event")
	}
	args["cursor"] = "never-echo-input"
	if !strings.Contains(string(call(args, false)), `"isError":true`) {
		t.Fatal("invalid cursor accepted")
	}
	if be.log.Export().Count != 53 {
		t.Fatal("read appended events")
	}
}

func TestTimelineReadOnlyRoutes(t *testing.T) {
	be := new(timelineStub)
	be.log.Append("plugin.install", "success")
	be.log.Append("plugin.trial", "pending")
	be.log.Append("plugin.confirm", "success")
	s := New(be, Config{})
	router := s.Handler()
	session, err := s.Sessions().Create("synthetic.invalid")
	if err != nil {
		t.Fatal(err)
	}
	request := func(method, path string, authenticated bool, code int) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(method, "/api/v1/timeline"+path, nil)
		if authenticated {
			r.AddCookie(&http.Cookie{Name: auth.CookieName, Value: session.Token})
		}
		w := httptest.NewRecorder()
		router.ServeHTTP(w, r)
		if w.Code != code || !strings.HasPrefix(w.Header().Get("Content-Type"), "application/json") {
			t.Fatalf("%s %s status=%d", method, path, w.Code)
		}
		if authenticated && w.Header().Get("Cache-Control") != "no-store" {
			t.Fatal("cacheable timeline response")
		}
		if strings.Contains(w.Body.String(), "synthetic.invalid") || strings.Contains(w.Body.String(), session.Token) {
			t.Fatal("identity or untrusted query leaked")
		}
		return w
	}
	for _, path := range []string{"", "/export"} {
		request("GET", path, false, 401)
		for _, method := range []string{"POST", "PATCH", "DELETE", "PUT"} {
			if w := request(method, path, true, 405); w.Header().Get("Allow") != "GET" {
				t.Fatal("missing Allow")
			}
		}
	}
	for _, path := range []string{"?limit=-1", "?limit=0", "?limit=101", "?limit=1&limit=2", "?limit=01", "?limit=x", "?cursor=", "?cursor=synthetic.invalid", "?cursor=%zz", "?subject=synthetic.invalid", "?cursor=" + strings.Repeat("x", 257), "/export?limit=1"} {
		request("GET", path, true, 400)
	}
	initial := request("GET", "?limit=1", true, 200)
	var first, second timeline.Page
	if err := json.Unmarshal(initial.Body.Bytes(), &first); err != nil || len(first.Events) != 1 || first.Events[0].Seq != 3 || first.NextCursor == "" {
		t.Fatal(first, err)
	}
	next := request("GET", "?cursor="+first.NextCursor, true, 200)
	if err := json.Unmarshal(next.Body.Bytes(), &second); err != nil || len(second.Events) != 2 || second.Events[0].Seq != 2 {
		t.Fatal(second, err)
	}
	export := request("GET", "/export", true, 200)
	if export.Header().Get("Content-Disposition") != `attachment; filename="zteplus-timeline.json"` {
		t.Fatal("missing attachment name")
	}
	var a timeline.Archive
	if err := json.Unmarshal(export.Body.Bytes(), &a); err != nil || a.Count != 3 || a.Epoch != first.Epoch || timeline.Verify(a) != nil {
		t.Fatal(a.Range, err)
	}
}
