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
	"strings"
	"time"
	"zteplus/internal/config"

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

// Keep control output independent of private feed text, URLs and provider errors.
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

func (a *App) publicOutlet() server.OutletStatus {
	st := a.outletStatus()
	st.Policy.Nodes = nil
	st.Policy.Sources = [4]config.SourcePreference{}
	return st
}

func (a *App) control(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	data := map[string]any{}
	var err error
	switch r.Method + " " + r.URL.Path {
	case "GET /status", "GET /doctor":
		s := a.Status()
		data["build"], data["uptime_s"] = s.Build, s.UptimeS
		data["mode"], data["safe_mode"], data["capture"] = s.Mode, s.SafeMode, s.IPv4Proxy
		data["core_running"], data["core_rss_bytes"] = s.Core.Running, s.Core.RSSBytes
		data["daemon_rss_bytes"] = core.ProcessRSS(os.Getpid())
		data["devices"], data["plugins"], data["storage"] = s.Devices, s.Plugins, s.Storage
		data["hardware"] = a.Hardware()
		data["dns_real"], data["dns_smart"] = s.Adblock.RealRunning, s.Adblock.SmartRunning
		data["dns_errors_today"], data["dns_recovered_today"] = s.Adblock.ErrorsToday, s.Adblock.RecoveredToday
		data["checked"], data["alerts"] = a.health.snapshot()
		data["outlet"] = a.publicOutlet()
		data["sample"] = a.Live(1)
		if r.URL.Path == "/doctor" {
			data["proxy_feed"] = a.feeds[0].diagnostics()
			data["adblock_feed"] = a.feeds[1].diagnostics()
		}
		if r.URL.Path == "/doctor" && s.Core.Running {
			_, probeErr := a.drv.Probe(ctx)
			data["core_probe"] = probeErr == nil
			if n, e := a.drv.ChinaIPRuleCount(ctx); e == nil {
				data["china_ip_rules_loaded"] = n
			}
		}
	case "GET /metrics":
		data["samples"] = a.Live(15)
	case "GET /devices":
		data["devices"] = a.devs.Summary()
		data["list"] = a.devs.List()
	case "GET /plugins":
		data["plugins"] = a.plugs.Summary()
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
	case "GET /proxy/quality":
		st, e := a.Outlet(ctx, server.OutletRequest{})
		err = e
		grades := map[string]int{}
		for _, q := range st.Nodes {
			grades[q.Grade]++
		}
		data["grades"] = grades
	case "GET /proxy/chains":
		for i, state := range a.chains.snapshot() {
			if state.State != "" {
				data[core.RouteName(i)] = state.State
			}
		}
	case "POST /proxy/speed", "GET /proxy/speed":
		req := server.OutletRequest{Action: "speed"}
		if r.Method == "POST" {
			s, e := a.drv.Selector(ctx)
			if e != nil {
				err = errors.New("无法读取当前节点")
				break
			}
			req.Action = "download"
			req.Names = []string{s.Now}
			req.Size = 2
		}
		st, e := a.speedAction(ctx, req)
		err = e
		if st.Speed != nil {
			data["running"] = st.Speed.Running
			for i := range st.Speed.Results {
				st.Speed.Results[i].Name = ""
			}
			data["results"] = st.Speed.Results
		}
	case "GET /proxy/status", "GET /proxy/test":
		s, readErr := a.drv.Selector(ctx)
		if readErr != nil {
			err = errors.New("无法读取节点组")
			break
		}
		data["direct"], data["blocked"] = s.Now == "DIRECT", s.Now == "REJECT"
		candidates, notices := 0, 0
		for _, name := range s.All {
			if strings.HasPrefix(name, "ZTEPLUS-") || name == "DIRECT" || name == "REJECT" {
				continue
			}
			if subscriptionNotice(name) {
				notices++
			} else {
				candidates++
			}
		}
		data["nodes"] = candidates + notices
		data["candidates"], data["notices"] = candidates, notices
		data["feed"] = a.feeds[0].diagnostics()
		data["outlet"] = a.publicOutlet()
		if r.URL.Path == "/proxy/test" && s.Now != "DIRECT" && s.Now != "REJECT" {
			if strings.HasPrefix(s.Now, "ZTEPLUS-R") {
				data["delay_ms"] = a.probeRoute(ctx, s.Now, false)
				break
			}
			probe, probeErr := a.probeNode(ctx, s.Now)
			if probeErr != nil {
				err = probeErr
				break
			}
			if probe.Retried {
				data["retried"] = true
			}
			data["delay_ms"] = probe.Delay
		}
	case "POST /proxy/auto", "POST /proxy/daily", "POST /proxy/direct":
		req := server.OutletRequest{Action: filepath.Base(r.URL.Path)}
		if req.Action == "direct" {
			req.Action, req.Name = "select", "DIRECT"
		}
		_, err = a.Outlet(ctx, req)
		data["outlet"] = a.publicOutlet()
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
