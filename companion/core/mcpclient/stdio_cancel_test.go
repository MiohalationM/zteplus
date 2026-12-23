package mcpclient

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"testing"
	"time"
)

type forbidTransport struct {
	t *testing.T
}

func (f forbidTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	f.t.Errorf("unexpected HTTP %s %s on idle cancel", req.Method, req.URL)
	return nil, errors.New("network forbidden in offline test")
}

func TestServeStdioIdleCancellation(t *testing.T) {
	pr, pw := io.Pipe()
	defer pw.Close()
	defer pr.Close()

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)

	client := &Client{
		EndpointURL: "http://127.0.0.1:1/api/v1/mcp",
		HTTPClient:  &http.Client{Transport: forbidTransport{t: t}},
	}

	var out, errOut bytes.Buffer
	go func() {
		done <- ServeStdio(ctx, client, pr, &out, &errOut)
	}()

	time.Sleep(25 * time.Millisecond)
	cancel()

	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("ServeStdio returned %v, want context.Canceled", err)
		}
	case <-time.After(1 * time.Second):
		t.Fatal("ServeStdio remained blocked on idle stdin after ctx cancel")
	}
}
