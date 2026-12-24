package stewards

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"zteplus/internal/config"
	"zteplus/internal/model"
)

func TestNotificationFailureUsesBoundedBackoffInsteadOfFullCooldown(t *testing.T) {
	var hits atomic.Int32
	var status atomic.Int32
	status.Store(http.StatusServiceUnavailable)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(int(status.Load()))
	}))
	defer srv.Close()

	now := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	c := NewCenter(config.NotificationConfig{
		CooldownMinutes: 10,
		Webhook:         config.ChannelConfig{Enabled: true, URL: srv.URL},
	}, srv.Client(), DefaultEndpoints(), func() time.Time { return now })

	ev := model.Event{Type: model.EventPCDN, Title: "alert", Message: "m"}

	// 1. First attempt fails (503) -> enters 30s backoff, NOT 10m cooldown.
	if err := c.Notify(context.Background(), ev); err == nil {
		t.Fatal("expected error on 503")
	}
	if got := hits.Load(); got != 1 {
		t.Fatalf("hits=%d want 1", got)
	}

	// 2. Within 30s backoff -> skipped.
	now = now.Add(15 * time.Second)
	if err := c.Notify(context.Background(), ev); err != nil {
		t.Fatalf("unexpected error during backoff: %v", err)
	}
	if got := hits.Load(); got != 1 {
		t.Fatalf("hits during backoff=%d want 1", got)
	}

	// 3. Past 30s backoff (still well inside 10m cooldown) -> retries and succeeds.
	status.Store(http.StatusOK)
	now = now.Add(30 * time.Second)
	if err := c.Notify(context.Background(), ev); err != nil {
		t.Fatalf("expected retry to succeed: %v", err)
	}
	if got := hits.Load(); got != 2 {
		t.Fatalf("hits after backoff=%d want 2", got)
	}

	// 4. After success -> enters full 10m cooldown.
	now = now.Add(5 * time.Minute)
	if err := c.Notify(context.Background(), ev); err != nil {
		t.Fatalf("unexpected error during success cooldown: %v", err)
	}
	if got := hits.Load(); got != 2 {
		t.Fatalf("hits during success cooldown=%d want 2", got)
	}

	// 5. Past 10m success cooldown -> sends again.
	now = now.Add(6 * time.Minute)
	if err := c.Notify(context.Background(), ev); err != nil {
		t.Fatalf("unexpected error after cooldown: %v", err)
	}
	if got := hits.Load(); got != 3 {
		t.Fatalf("hits after cooldown=%d want 3", got)
	}
}

func TestSendDirectBypassesCooldownAndHonorsPluginPref(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	c := NewCenter(config.NotificationConfig{
		CooldownMinutes: 10,
		Webhook:         config.ChannelConfig{Enabled: true, URL: srv.URL},
	}, srv.Client(), DefaultEndpoints(), func() time.Time { return now })

	ev := model.Event{Type: "plugin:ddns", Title: "[DDNS] IP 已更新", Message: "v4 -> 1.2.3.4"}
	if err := c.SendDirect(context.Background(), ev); err != nil {
		t.Fatalf("first SendDirect: %v", err)
	}
	if err := c.SendDirect(context.Background(), ev); err != nil {
		t.Fatalf("second SendDirect: %v", err)
	}
	if got := hits.Load(); got != 2 {
		t.Fatalf("SendDirect hits=%d want 2 (must not be suppressed by alert cooldown)", got)
	}
	if hist := c.History(10); len(hist) != 2 || hist[0].Event != "plugin:ddns" {
		t.Fatalf("unexpected history: %+v", hist)
	}

	// Explicit plugin preference false suppresses plugin notifications cleanly.
	c.Update(config.NotificationConfig{
		CooldownMinutes: 10,
		Webhook:         config.ChannelConfig{Enabled: true, URL: srv.URL},
		Preferences:     map[string]bool{"plugin": false},
	})
	if err := c.SendDirect(context.Background(), ev); err != nil {
		t.Fatalf("suppressed SendDirect should return nil: %v", err)
	}
	if got := hits.Load(); got != 2 {
		t.Fatalf("hits after plugin pref false=%d want 2", got)
	}
}
