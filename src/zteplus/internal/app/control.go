package app

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"zteplus/internal/core"
	"zteplus/internal/server"
)

// Control is deliberately separate from the LAN HTTP server. Only the local
// SSH operator can open the socket under the private tmpfs directory.
func (a *App) StartControl(ctx context.Context) error {
	dir := filepath.Join(a.store.Get().RuntimeDir, "control")
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	path := filepath.Join(dir, "ctl.sock")
	if fi, err := os.Lstat(path); err == nil && fi.Mode()&os.ModeSocket != 0 {
		if conn, err := net.DialTimeout("unix", path, time.Second); err == nil {
			conn.Close()
			return errors.New("control already running")
		}
		if err := os.Remove(path); err != nil {
			return err
		}
	}
	ln, err := net.Listen("unix", path)
	if err != nil {
		return err
	}
	if err := os.Chmod(path, 0600); err != nil {
		ln.Close()
		return err
	}
	srv := &http.Server{Handler: http.HandlerFunc(a.control), ReadTimeout: 4 * time.Second, IdleTimeout: 5 * time.Second, MaxHeaderBytes: 4096}
	go func() {
		<-ctx.Done()
		_ = srv.Close()
	}()
	go func() { _ = srv.Serve(ln) }()
	return nil
}

func (f *feed) diagnostics() map[string]any {
	f.statusMu.RLock()
	defer f.statusMu.RUnlock()
	data := map[string]any{"count": f.status.Count, "hours": f.status.Hours}
	if f.status.Updated != "" {
		data["updated"] = f.status.Updated
	}
	if f.url != "" && !f.next.IsZero() {
		data["next_refresh"] = f.next.UTC().Format(time.RFC3339)
	}
	if f.failureStage != "" {
		data["failure_stage"] = f.failureStage
	}
	return data
}

func (a *App) control(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	data := map[string]any{}
	var err error
	switch r.Method + " " + r.URL.Path {
	case "GET /status", "GET /doctor":
		s := a.Status()
		data["build"], data["uptime_s"] = s.Build, s.UptimeS
		data["mode"], data["safe_mode"], data["capture"] = s.Mode, s.SafeMode, s.DNSCapture
		data["daemon_rss_bytes"] = core.ProcessRSS(os.Getpid())
		data["devices"], data["plugins"], data["storage"] = s.Devices, s.Plugins, s.Storage
		data["hardware"] = a.Hardware()
		data["dns_real"], data["dns_smart"] = s.Adblock.RealRunning, s.Adblock.SmartRunning
		data["dns_errors_today"], data["dns_recovered_today"] = s.Adblock.ErrorsToday, s.Adblock.RecoveredToday
		data["checked"], data["alerts"] = a.health.snapshot()
		data["sample"] = a.Live(1)
		if r.URL.Path == "/doctor" {
			data["adblock_feed"] = a.feeds[1].diagnostics()
		}
	case "GET /metrics":
		data["samples"] = a.Live(15)
	case "GET /devices":
		data["devices"] = a.devs.Summary()
		data["list"] = a.devs.List()
	case "GET /plugins/inventory":
		data["inventory"] = a.RPKGList()
	case "GET /plugins", "POST /plugins/disable-all", "POST /plugins/recover", "POST /plugins/rescue":
		if r.URL.Path == "/plugins/rescue" {
			op, id, etag := r.URL.Query().Get("op"), r.URL.Query().Get("id"), r.URL.Query().Get("etag")
			a.pluginHost.mu.Lock()
			if m := a.pluginHost.signed.Load(); m != nil {
				err = m.RescueAction(ctx, op, id, etag)
			} else {
				err = errPluginHostUnavailable
			}
			a.pluginHost.mu.Unlock()
			if err != nil {
				break
			}
		}
		switch r.URL.Path {
		case "/plugins/disable-all":
			err = a.disablePlugins(ctx)
		case "/plugins/recover":
			err = a.recoverPlugins(ctx)
		}
		a.pluginHost.mu.Lock()
		summary := a.pluginSummary()
		data["disabled"] = a.pluginsDisabled()
		gateErr := a.pluginMutationError()
		data["available"] = !errors.Is(gateErr, errPluginHostUnavailable)
		data["ready"] = gateErr == nil
		if gateErr != nil {
			data["reason"] = gateErr.Error()
		}
		if m := a.pluginHost.signed.Load(); m != nil {
			items, quarantined, blocked := m.RescueItems()

			summary.Running = 0
			for _, item := range items {
				if item.Running {
					summary.Running++
				}
			}
			data["items"] = items
			data["quarantined"] = quarantined
			data["ready"] = blocked == nil
			if blocked != nil {
				data["reason"] = blocked.Error()
			}
		} else {
			// Rescue is still usable even when the plugin store did not
			// open. The core gate alone cannot attest to a working host.
			data["available"], data["ready"] = false, false
			if gateErr == nil {
				data["reason"] = errPluginHostUnavailable.Error()
			}
		}
		data["plugins"] = summary
		a.pluginHost.mu.Unlock()
	case "POST /adblock/easylistchina", "POST /adblock/easyprivacy":
		if err = a.installAdPreset(ctx, filepath.Base(r.URL.Path)); err != nil {
			break
		}
		fallthrough
	case "GET /adblock":
		s := a.Adblock()
		data["enabled"], data["paused"], data["domains"], data["blocked_today"] = s.Enabled, s.Paused, s.BlocklistDomains, s.BlockedToday
		data["allowed_today"], data["blacklist"], data["whitelist"] = s.AllowedToday, s.BlacklistDomains, s.WhitelistDomains
		data["dns_real"], data["dns_smart"] = s.RealRunning, s.SmartRunning
		feedSt, feedErr := a.Feed(ctx, "adblock", server.FeedRequest{Action: "status"})
		feedSt.URL = ""
		data["feed"], err = feedSt, feedErr
	case "GET /adblock/sources":
		for _, kind := range server.AdKinds {
			data[kind] = a.feedByKind(kind).diagnostics()
		}
	case "POST /auth/reset-password":
		var body struct {
			PasswordHash string `json:"password_hash"`
			Clear        bool   `json:"clear"`
		}
		dec := json.NewDecoder(io.LimitReader(r.Body, 4096))
		dec.DisallowUnknownFields()
		if decErr := dec.Decode(&body); decErr != nil {
			err = errors.New("invalid reset payload")
			break
		}
		if err = a.ResetPassword(body.PasswordHash, body.Clear); err != nil {
			break
		}
		data["ok"] = true
		data["setup_required"] = body.Clear
	default:
		err = errors.New("unknown command")
	}
	w.Header().Set("Content-Type", "application/json")
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		data = map[string]any{"error": err.Error()}
	}
	_ = json.NewEncoder(w).Encode(data)
}
