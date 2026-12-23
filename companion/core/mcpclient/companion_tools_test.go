package mcpclient

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
)

type unreadableBody struct{ t *testing.T }

func (b unreadableBody) RoundTrip(*http.Request) (*http.Response, error) {
	return &http.Response{StatusCode: http.StatusForbidden, Body: b}, nil
}
func (b unreadableBody) Read([]byte) (int, error) {
	b.t.Fatal("bridge read HTTP error body")
	return 0, io.EOF
}
func (b unreadableBody) Close() error { return nil }

func TestBridgeSkipsErrorBodyAndAddress(t *testing.T) {
	for _, endpoint := range []string{"http://router.invalid/sensitive-marker", "://sensitive-marker"} {
		c := &Client{EndpointURL: endpoint, HTTPClient: &http.Client{Transport: unreadableBody{t}}}
		var out, diag bytes.Buffer
		_, err := handleStdioLineTracked(context.Background(), c, []byte(`{"method":"tools/list","id":9}`), &out, &diag)
		if err != nil || !json.Valid(out.Bytes()) || diag.Len() == 0 || strings.Contains(out.String()+diag.String(), "sensitive-marker") {
			t.Fatal("expected scoped error without address", err)
		}
		if strings.HasPrefix(endpoint, "http") && !strings.Contains(out.String(), "-32003") {
			t.Fatal("lost HTTP status mapping")
		}
	}
}

func TestRetiredLocalCallsNeverForward(t *testing.T) {
	for _, name := range CompanionToolNames {
		call := `{"id":2,"method":"tools/call","params":{"name":"` + name + `","arguments":{"value":"sensitive-marker"}}}`
		for _, raw := range []string{call, `[{"id":1,"method":"tools/list"},` + call + `]`, strings.Replace(call, `"id":2,`, "", 1)} {
			var out bytes.Buffer
			// nil would panic if we attempted a network request.
			if _, err := handleStdioLineTracked(context.Background(), nil, []byte(raw), &out, io.Discard); err != nil {
				t.Fatal(err)
			}
			if strings.Contains(raw, "\"id\"") {
				if !json.Valid(out.Bytes()) || strings.Contains(out.String(), "sensitive-marker") || !strings.Contains(out.String(), "-32601") {
					t.Fatal("unexpected reply")
				}
			} else if out.Len() != 0 {
				t.Fatal("notification response")
			}
		}
	}
}
