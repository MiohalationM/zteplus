package app

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"zteplus/internal/config"
	"zteplus/internal/core"
	"zteplus/internal/model"
	"zteplus/internal/server"
	"zteplus/internal/supervisor"
	"zteplus/internal/util"
)

func newRulesApp(t *testing.T, free *atomic.Int64) (*App, string) {
	t.Helper()
	a := newFeatureApp(t, free, nil)
	path := filepath.Join(t.TempDir(), "rules", "china-ip.mrs")
	if err := a.Store().Update(func(c *config.Config) error {
		c.Core.ChinaIPRulesPath = path
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return a, path
}

func TestChinaIPStatusMetadataAndBackup(t *testing.T) {
	a, path := newRulesApp(t, nil)
	cfg := a.Store().Get()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	old := []byte("old-china-ip-rules\n")
	if err := os.WriteFile(path, old, 0o600); err != nil {
		t.Fatal(err)
	}
	backup := []byte("backup-china-ip-rules\n")
	if err := os.WriteFile(path+".prev", backup, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := a.stageChinaIPRules(cfg); err != nil {
		t.Fatal(err)
	}
	st := a.ChinaIPRulesStatus()
	if !st.Exists || st.Path != path || st.Size != int64(len(old)) || st.SHA256 != util.SHA256Hex(old) || st.ModTime == "" {
		t.Fatalf("status=%+v", st)
	}
	if !st.RuntimeReady || st.RulesCount != 1 {
		t.Fatalf("runtime/text status=%+v", st)
	}
	if st.Backup == nil || !st.Backup.Exists || st.Backup.Size != int64(len(backup)) || st.Backup.SHA256 != util.SHA256Hex(backup) || st.Backup.ModTime == "" {
		t.Fatalf("backup status=%+v", st.Backup)
	}
}

func TestChinaIPPreviewApplyRollbackAndReloadFailure(t *testing.T) {
	a, path := newRulesApp(t, nil)
	cfg := a.Store().Get()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	old := []byte("old-mrs-data")
	if err := os.WriteFile(path, old, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := a.stageChinaIPRules(cfg); err != nil {
		t.Fatal(err)
	}
	reloadCalls := 0
	var reloadErr error
	a.opts.RulesReloader = func(context.Context) error {
		reloadCalls++
		return reloadErr
	}
	runtimePath := filepath.Join(cfg.RuntimeDir, "rules", "china-ip.mrs")

	if _, err := a.PreviewChinaIPRules(t.Context(), server.ChinaIPRequest{Action: "preview"}); err == nil {
		t.Fatal("empty preview accepted")
	}
	if _, err := a.PreviewChinaIPRules(t.Context(), server.ChinaIPRequest{Data: bytes.Repeat([]byte{1}, maxChinaIPRuleBytes+1)}); err == nil {
		t.Fatal("oversize rules accepted")
	}
	// Payloads between the old 2 MiB cap and the new 4 MiB cap must be accepted.
	if p3m, err := a.PreviewChinaIPRules(t.Context(), server.ChinaIPRequest{Data: bytes.Repeat([]byte{1}, 3<<20)}); err != nil || p3m.Size != 3<<20 {
		t.Fatalf("3 MiB preview rejected: preview=%+v err=%v", p3m, err)
	}
	new1 := []byte("new-mrs-data-1")
	p1, err := a.PreviewChinaIPRules(t.Context(), server.ChinaIPRequest{Action: "preview", Data: new1})
	if err != nil {
		t.Fatalf("preview: %v", err)
	}
	if p1.Confirm == "" || p1.SHA256 != util.SHA256Hex(new1) || p1.Size != int64(len(new1)) || p1.CurrentSHA256 != util.SHA256Hex(old) {
		t.Fatalf("preview=%+v", p1)
	}
	if _, err := a.ApplyChinaIPRules(t.Context(), "bad-confirm"); err == nil {
		t.Fatal("bad confirm accepted")
	}
	applied, err := a.ApplyChinaIPRules(t.Context(), p1.Confirm)
	if err != nil || !applied.OK || !applied.Status.Exists || applied.Status.SHA256 != util.SHA256Hex(new1) {
		t.Fatalf("apply=%+v err=%v", applied, err)
	}
	if reloadCalls != 1 {
		t.Fatalf("reload calls=%d", reloadCalls)
	}
	if got, _ := os.ReadFile(path); !bytes.Equal(got, new1) {
		t.Fatal("new rules not written")
	}
	if got, _ := os.ReadFile(path + ".prev"); !bytes.Equal(got, old) {
		t.Fatal("old rules not backed up")
	}
	if got, _ := os.ReadFile(runtimePath); !bytes.Equal(got, new1) {
		t.Fatal("runtime staged rules not updated")
	}
	if _, err := a.ApplyChinaIPRules(t.Context(), p1.Confirm); err == nil {
		t.Fatal("confirm token was not one-shot")
	}

	// Reload failure must restore previous rules and the previous backup.
	new2 := []byte("new-mrs-data-2")
	p2, err := a.PreviewChinaIPRules(t.Context(), server.ChinaIPRequest{Data: new2})
	if err != nil {
		t.Fatal(err)
	}
	reloadErr = errors.New("injected reload failure")
	if _, err := a.ApplyChinaIPRules(t.Context(), p2.Confirm); err == nil || !strings.Contains(err.Error(), "回退") {
		t.Fatalf("reload failure err=%v", err)
	}
	if got, _ := os.ReadFile(path); !bytes.Equal(got, new1) {
		t.Fatal("reload failure did not restore old rules")
	}
	if got, _ := os.ReadFile(path + ".prev"); !bytes.Equal(got, old) {
		t.Fatal("reload failure did not preserve previous backup")
	}
	if got, _ := os.ReadFile(runtimePath); !bytes.Equal(got, new1) {
		t.Fatal("reload failure did not restore runtime rules")
	}

	reloadErr = nil
	new3 := []byte("new-mrs-data-3")
	p3, err := a.PreviewChinaIPRules(t.Context(), server.ChinaIPRequest{Data: new3})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.ApplyChinaIPRules(t.Context(), p3.Confirm); err != nil {
		t.Fatal(err)
	}
	rb, err := a.RollbackChinaIPRules(t.Context(), "回退")
	if err != nil || !rb.OK || rb.Status.SHA256 != util.SHA256Hex(new1) {
		t.Fatalf("rollback=%+v err=%v", rb, err)
	}
	if got, _ := os.ReadFile(path); !bytes.Equal(got, new1) {
		t.Fatal("rollback did not restore backup")
	}
	if got, _ := os.ReadFile(runtimePath); !bytes.Equal(got, new1) {
		t.Fatal("rollback did not restage runtime rules")
	}
	if reloadCalls != 4 {
		t.Fatalf("reload calls=%d", reloadCalls)
	}
	if err := os.Remove(path + ".prev"); err != nil {
		t.Fatal(err)
	}
	if _, err := a.RollbackChinaIPRules(t.Context(), ""); err == nil {
		t.Fatal("rollback without backup accepted")
	}
}

func TestChinaIPPreviewRulesURLAndSpace(t *testing.T) {
	a, path := newRulesApp(t, nil)
	a.opts.UpdateURLValidator = func(raw string) error {
		if !strings.HasPrefix(raw, "https://") {
			return errors.New("https required")
		}
		return nil
	}
	payload := []byte("fetched-china-ip")
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(payload)
	}))
	defer srv.Close()
	a.opts.UpdateHTTPClient = srv.Client()
	p, err := a.PreviewChinaIPRules(t.Context(), server.ChinaIPRequest{Action: "preview", URL: srv.URL + "/china-ip.mrs"})
	if err != nil || p.Source != "fetch" || p.SHA256 != util.SHA256Hex(payload) {
		t.Fatalf("url preview=%+v err=%v", p, err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(path, payload, 0o600)
	res, err := a.ApplyChinaIPRules(t.Context(), p.Confirm)
	if err != nil || !res.OK {
		t.Fatalf("apply fetched rules=%+v err=%v", res, err)
	}

	free := &atomic.Int64{}
	free.Store(config.DefaultFlashFloorBytes - 1)
	b, _ := newRulesApp(t, free)
	if _, err := b.PreviewChinaIPRules(t.Context(), server.ChinaIPRequest{Data: []byte("x")}); err == nil {
		t.Fatal("preview accepted below flash floor")
	}
}

func TestChinaIPDirectUpdateAndNoOpSkipsFlashWrite(t *testing.T) {
	a, path := newRulesApp(t, nil)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	old := []byte("old-mrs-rules")
	if err := os.WriteFile(path, old, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := a.stageChinaIPRules(a.Store().Get()); err != nil {
		t.Fatal(err)
	}
	reloadCalls := 0
	a.opts.RulesReloader = func(context.Context) error {
		reloadCalls++
		return nil
	}
	a.opts.UpdateURLValidator = func(string) error { return nil }
	payload := []byte("fresh-mrs-rules-v2")
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(payload)
	}))
	defer srv.Close()
	a.opts.UpdateHTTPClient = srv.Client()

	res, err := a.UpdateChinaIPRules(t.Context(), server.ChinaIPRequest{Action: "update", URL: srv.URL + "/cn.mrs"})
	if err != nil || !res.OK || res.Unchanged || res.Status.SHA256 != util.SHA256Hex(payload) {
		t.Fatalf("first update=%+v err=%v", res, err)
	}
	if reloadCalls != 1 {
		t.Fatalf("reloadCalls=%d want 1", reloadCalls)
	}
	// Backdate mtime to detect any redundant flash write on identical content.
	past := time.Now().Add(-2 * time.Hour).Truncate(time.Second)
	if err := os.Chtimes(path, past, past); err != nil {
		t.Fatal(err)
	}
	res2, err := a.UpdateChinaIPRules(t.Context(), server.ChinaIPRequest{Action: "update", URL: srv.URL + "/cn.mrs"})
	if err != nil || !res2.OK || !res2.Unchanged {
		t.Fatalf("second identical update=%+v err=%v", res2, err)
	}
	if reloadCalls != 1 {
		t.Fatalf("identical update reloaded core: reloadCalls=%d", reloadCalls)
	}
	st, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if !st.ModTime().Equal(past) {
		t.Fatalf("identical update rewrote flash: mtime=%v want=%v", st.ModTime(), past)
	}
}

func TestChinaIPStatusNonBlockingDuringSlowReload(t *testing.T) {
	a, path := newRulesApp(t, nil)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("initial-rules"), 0o600); err != nil {
		t.Fatal(err)
	}
	entered := make(chan struct{})
	release := make(chan struct{})
	a.opts.RulesReloader = func(context.Context) error {
		close(entered)
		<-release
		return nil
	}
	done := make(chan error, 1)
	go func() {
		_, err := a.UpdateChinaIPRules(t.Context(), server.ChinaIPRequest{Action: "update", Data: []byte("updated-rules")})
		done <- err
	}()
	<-entered
	start := time.Now()
	st := a.ChinaIPRulesStatus()
	elapsed := time.Since(start)
	close(release)
	if err := <-done; err != nil {
		t.Fatalf("update failed: %v", err)
	}
	if !st.Exists || elapsed > 500*time.Millisecond {
		t.Fatalf("status blocked during reload: exists=%v elapsed=%v", st.Exists, elapsed)
	}
}

func TestChinaIPHotReloadAndRejectCorruptWithoutFlashWrite(t *testing.T) {
	a, path := newRulesApp(t, nil)
	a.opts.RulesReloader = nil
	if err := a.Store().Update(func(c *config.Config) error {
		c.Proxy.Mode = model.ModeHybrid
		c.Core.Driver = "meow-rs"
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	cfg := a.Store().Get()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	initial := []byte("valid-mrs-v1")
	if err := os.WriteFile(path, initial, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := a.stageChinaIPRules(cfg); err != nil {
		t.Fatal(err)
	}
	rtPath := filepath.Join(cfg.RuntimeDir, "rules", "china-ip.mrs")

	var putCalls atomic.Int32
	var rejectNext atomic.Bool
	ctrl := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPut && r.URL.Path == "/providers/rules/china-ip":
			putCalls.Add(1)
			if rejectNext.Load() {
				w.WriteHeader(http.StatusServiceUnavailable)
				_, _ = w.Write([]byte(`{"message":"Rule provider refresh failed"}`))
				return
			}
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodGet && r.URL.Path == "/providers/rules":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"providers": map[string]any{
					"china-ip": map[string]any{"ruleCount": 5431},
				},
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer ctrl.Close()

	// Wire driver to the mock controller and mark it alive via a tiny dummy helper process.
	var port int
	if _, err := parseHostPortInt(ctrl.Listener.Addr().String(), &port); err != nil {
		t.Fatal(err)
	}
	a.drv = core.New(core.DriverConfig{
		Name: "meow-rs", BinDir: filepath.Join(cfg.RuntimeDir, "bin"),
		ConfigDir: filepath.Join(cfg.RuntimeDir, "core"), LogDir: filepath.Join(cfg.RuntimeDir, "logs"),
		RuntimeDir: cfg.RuntimeDir, APIPort: port, APISecret: cfg.Core.APISecret, PinCPU: -1,
		HTTPClient: ctrl.Client(),
	})
	// Start a sleeping dummy binary so a.drv.Alive() is true.
	sleepBin := filepath.Join(cfg.RuntimeDir, "bin", "meow-rs")
	if err := os.WriteFile(sleepBin, []byte("#!/bin/sh\nsleep 30\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := a.drv.Start(t.Context(), []byte("mode: rule\n")); err != nil {
		t.Fatal(err)
	}
	defer a.drv.Stop(context.Background())

	// 1. Corrupt ruleset must be rejected via PUT 503 with ZERO flash write.
	past := time.Now().Add(-time.Hour).Truncate(time.Second)
	if err := os.Chtimes(path, past, past); err != nil {
		t.Fatal(err)
	}
	rejectNext.Store(true)
	if _, err := a.UpdateChinaIPRules(t.Context(), server.ChinaIPRequest{Action: "update", Data: []byte("corrupt-mrs")}); err == nil || !strings.Contains(err.Error(), "拒绝加载") {
		t.Fatalf("corrupt update err=%v", err)
	}
	if got, _ := os.ReadFile(path); !bytes.Equal(got, initial) {
		t.Fatal("corrupt update mutated flash file")
	}
	if st, _ := os.Stat(path); !st.ModTime().Equal(past) {
		t.Fatalf("corrupt update touched flash mtime: %v != %v", st.ModTime(), past)
	}
	if got, _ := os.ReadFile(rtPath); !bytes.Equal(got, initial) {
		t.Fatal("corrupt update did not restore runtime file")
	}

	// 2. Valid ruleset hot-reloads via PUT 204 and writes flash + .prev.
	rejectNext.Store(false)
	v2 := []byte("valid-mrs-v2")
	res, err := a.UpdateChinaIPRules(t.Context(), server.ChinaIPRequest{Action: "update", Data: v2})
	if err != nil || !res.OK || res.Unchanged || res.Status.SHA256 != util.SHA256Hex(v2) {
		t.Fatalf("hot-reload update=%+v err=%v", res, err)
	}
	if putCalls.Load() != 2 {
		t.Fatalf("putCalls=%d want 2", putCalls.Load())
	}
	if got, _ := os.ReadFile(path); !bytes.Equal(got, v2) {
		t.Fatal("valid hot-reload did not persist flash")
	}
	if got, _ := os.ReadFile(path + ".prev"); !bytes.Equal(got, initial) {
		t.Fatal("valid hot-reload did not save .prev backup")
	}
	if res.Status.LoadedRules == nil || *res.Status.LoadedRules != 5431 {
		t.Fatalf("loaded_rules=%v want 5431", res.Status.LoadedRules)
	}
}

func parseHostPortInt(addr string, out *int) (string, error) {
	i := strings.LastIndexByte(addr, ':')
	if i < 0 {
		return "", errors.New("missing port")
	}
	var p int
	for _, ch := range addr[i+1:] {
		if ch < '0' || ch > '9' {
			return "", errors.New("invalid port")
		}
		p = p*10 + int(ch-'0')
	}
	*out = p
	return addr[:i], nil
}

func TestChinaIPSettingsAndAutoUpdateSchedule(t *testing.T) {
	a, path := newRulesApp(t, nil)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("old-rules"), 0o600); err != nil {
		t.Fatal(err)
	}
	st := a.ChinaIPRulesStatus()
	if !st.AutoUpdate || st.IntervalHours != config.DefaultChinaIPIntervalHours || st.PresetID != "metacubex-jsdelivr" {
		t.Fatalf("default auto-update status=%+v", st)
	}
	off := false
	st, err := a.UpdateChinaIPSettings(t.Context(), server.ChinaIPRequest{Action: "settings", AutoUpdate: &off})
	if err != nil || st.AutoUpdate || st.NextCheck != "" {
		t.Fatalf("disable auto-update=%+v err=%v", st, err)
	}
	on := true
	st, err = a.UpdateChinaIPSettings(t.Context(), server.ChinaIPRequest{
		Action: "settings", AutoUpdate: &on, PresetID: "metacubex-github", IntervalHours: 72,
	})
	if err != nil || !st.AutoUpdate || st.PresetID != "metacubex-github" || st.IntervalHours != 72 || st.NextCheck == "" {
		t.Fatalf("enable auto-update=%+v err=%v", st, err)
	}
	if _, err := a.UpdateChinaIPSettings(t.Context(), server.ChinaIPRequest{Action: "settings", PresetID: "unknown"}); err == nil {
		t.Fatal("unknown preset accepted")
	}
	if _, err := a.UpdateChinaIPSettings(t.Context(), server.ChinaIPRequest{Action: "settings", IntervalHours: 1}); err == nil {
		t.Fatal("out-of-range interval accepted")
	}

	// Fresh file (< interval) should defer nextCheck to modTime + interval.
	freshTime := time.Now().Add(-2 * time.Hour).Truncate(time.Second)
	if err := os.Chtimes(path, freshTime, freshTime); err != nil {
		t.Fatal(err)
	}
	next := a.computeInitialChinaIPNextCheck(a.Store().Get(), time.Now())
	if !next.After(time.Now().Add(60 * time.Hour)) {
		t.Fatalf("fresh file next check=%v want >60h from now", next)
	}
	// Stale file (> interval) should be due immediately.
	staleTime := time.Now().Add(-8 * 24 * time.Hour).Truncate(time.Second)
	if err := os.Chtimes(path, staleTime, staleTime); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	if got := a.computeInitialChinaIPNextCheck(a.Store().Get(), now); !got.Equal(now) {
		t.Fatalf("stale file next check=%v want %v", got, now)
	}
}

func TestChinaDomainRulesLifecycleHotReloadAndAutoUpdate(t *testing.T) {
	a, ipPath := newRulesApp(t, nil)
	domainPath := filepath.Join(filepath.Dir(ipPath), "china-domain.mrs")
	if err := a.Store().Update(func(c *config.Config) error {
		c.Proxy.Mode = model.ModeHybrid
		c.Proxy.Daily = true
		c.Core.Driver = "meow-rs"
		c.Core.ChinaDomainRulesPath = domainPath
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	// Missing china-domain.mrs stages silently without error and is immediately due for auto-update.
	if err := a.stageChinaDomainRules(a.Store().Get()); err != nil {
		t.Fatalf("stage missing china-domain: %v", err)
	}
	st := a.ChinaDomainRulesStatus()
	if st.Exists || st.RuntimeReady || !st.AutoUpdate || st.PresetID != "metacubex-domain-jsdelivr" || len(st.Presets) < 2 {
		t.Fatalf("initial china-domain status=%+v", st)
	}
	now := time.Now()
	if next := a.computeInitialRuleSetNextCheck(a.Store().Get(), ruleSetChinaDomain, now); !next.Equal(now) {
		t.Fatalf("missing china-domain next check=%v want immediate %v", next, now)
	}

	// Preview -> Apply -> buildCoreConfig includes china-domain -> Rollback.
	reloadCalls := 0
	a.opts.RulesReloader = func(context.Context) error {
		reloadCalls++
		return nil
	}
	v1 := []byte("domain-mrs-v1")
	p1, err := a.PreviewChinaDomainRules(t.Context(), server.ChinaIPRequest{Action: "preview", Data: v1})
	if err != nil || p1.Confirm == "" || p1.SHA256 != util.SHA256Hex(v1) {
		t.Fatalf("preview v1=%+v err=%v", p1, err)
	}
	res1, err := a.ApplyChinaDomainRules(t.Context(), p1.Confirm)
	if err != nil || !res1.OK || !res1.Status.Exists || !res1.Status.RuntimeReady || res1.Status.SHA256 != util.SHA256Hex(v1) {
		t.Fatalf("apply v1=%+v err=%v", res1, err)
	}
	rawCfg, err := a.buildCoreConfig(a.Store().Get())
	if err != nil || !strings.Contains(string(rawCfg), "china-domain:") || !strings.Contains(string(rawCfg), "RULE-SET,china-domain,DIRECT") {
		t.Fatalf("buildCoreConfig missing china-domain: err=%v\n%s", err, rawCfg)
	}

	// Direct update v2 creates .prev backup, identical repeat skips reload/flash write.
	v2 := []byte("domain-mrs-v2")
	res2, err := a.UpdateChinaDomainRules(t.Context(), server.ChinaIPRequest{Action: "update", Data: v2})
	if err != nil || !res2.OK || res2.Unchanged || res2.Status.Backup == nil || !res2.Status.Backup.Exists {
		t.Fatalf("update v2=%+v err=%v", res2, err)
	}
	res2Dup, err := a.UpdateChinaDomainRules(t.Context(), server.ChinaIPRequest{Action: "update", Data: v2})
	if err != nil || !res2Dup.OK || !res2Dup.Unchanged {
		t.Fatalf("dup v2=%+v err=%v", res2Dup, err)
	}
	if reloadCalls != 2 {
		t.Fatalf("reloadCalls=%d want 2", reloadCalls)
	}

	// Rollback restores v1.
	rb, err := a.RollbackChinaDomainRules(t.Context(), "test")
	if err != nil || !rb.OK || rb.Status.SHA256 != util.SHA256Hex(v1) {
		t.Fatalf("rollback=%+v err=%v", rb, err)
	}

	// Settings toggle and bounds check.
	off := false
	stOff, err := a.UpdateChinaDomainSettings(t.Context(), server.ChinaIPRequest{
		Action: "settings", AutoUpdate: &off, PresetID: "metacubex-domain-github", IntervalHours: 48,
	})
	if err != nil || stOff.AutoUpdate || stOff.PresetID != "metacubex-domain-github" || stOff.IntervalHours != 48 {
		t.Fatalf("settings=%+v err=%v", stOff, err)
	}
	if _, err := a.UpdateChinaDomainSettings(t.Context(), server.ChinaIPRequest{Action: "settings", PresetID: "bogus"}); err == nil {
		t.Fatal("unknown china-domain preset accepted")
	}

	// Hot-reload path via PUT /providers/rules/china-domain (reject corrupt 503 with zero flash write, accept valid 204).
	a.opts.RulesReloader = nil
	cfg := a.Store().Get()
	var putCalls atomic.Int32
	var rejectNext atomic.Bool
	ctrl := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPut && r.URL.Path == "/providers/rules/china-domain":
			putCalls.Add(1)
			if rejectNext.Load() {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodGet && r.URL.Path == "/providers/rules":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"providers": map[string]any{
					"china-domain": map[string]any{"ruleCount": 32840},
				},
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer ctrl.Close()
	var port int
	if _, err := parseHostPortInt(ctrl.Listener.Addr().String(), &port); err != nil {
		t.Fatal(err)
	}
	a.drv = core.New(core.DriverConfig{
		Name: "meow-rs", BinDir: filepath.Join(cfg.RuntimeDir, "bin"),
		ConfigDir: filepath.Join(cfg.RuntimeDir, "core"), LogDir: filepath.Join(cfg.RuntimeDir, "logs"),
		RuntimeDir: cfg.RuntimeDir, APIPort: port, APISecret: cfg.Core.APISecret, PinCPU: -1,
		HTTPClient: ctrl.Client(),
	})
	sleepBin := filepath.Join(cfg.RuntimeDir, "bin", "meow-rs")
	if err := os.WriteFile(sleepBin, []byte("#!/bin/sh\nexec sleep 30\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := a.drv.Start(t.Context(), []byte("mode: rule\n")); err != nil {
		t.Fatal(err)
	}
	defer a.drv.Stop(context.Background())

	rejectNext.Store(true)
	if _, err := a.UpdateChinaDomainRules(t.Context(), server.ChinaIPRequest{Action: "update", Data: []byte("corrupt")}); err == nil {
		t.Fatal("corrupt china-domain accepted")
	}
	if got, _ := os.ReadFile(domainPath); !bytes.Equal(got, v1) {
		t.Fatal("corrupt china-domain mutated flash")
	}
	rejectNext.Store(false)
	v3 := []byte("domain-mrs-v3")
	res3, err := a.UpdateChinaDomainRules(t.Context(), server.ChinaIPRequest{Action: "update", Data: v3})
	if err != nil || !res3.OK || res3.Status.LoadedRules == nil || *res3.Status.LoadedRules != 32840 {
		t.Fatalf("hot-reload v3=%+v err=%v", res3, err)
	}
	if putCalls.Load() != 2 {
		t.Fatalf("putCalls=%d want 2", putCalls.Load())
	}
}

type mockRulesCore struct {
	putRuleCalls      atomic.Int32
	putConfigCalls    atomic.Int32
	getProvidersCalls atomic.Int32
	providerStatus    atomic.Int32 // 404, 204, or 503
	loadedCount       atomic.Int32
	srv               *httptest.Server
}

func startMockSupervisedCore(t *testing.T, a *App, initialYAML []byte, initialProviderStatus int) *mockRulesCore {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("uses POSIX /bin/sh dummy helper process")
	}
	mc := &mockRulesCore{}
	mc.providerStatus.Store(int32(initialProviderStatus))
	mc.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/version":
			_, _ = w.Write([]byte(`{"version":"v0.31.1","meta":true}`))
		case r.Method == http.MethodGet && r.URL.Path == "/configs":
			_, _ = w.Write([]byte(`{"tun":{"stack":"system"}}`))
		case r.Method == http.MethodPut && r.URL.Path == "/configs":
			mc.putConfigCalls.Add(1)
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodGet && r.URL.Path == "/proxies/PROXY":
			_ = json.NewEncoder(w).Encode(map[string]any{"all": []string{"REJECT", "DIRECT"}, "now": "DIRECT"})
		case r.Method == http.MethodPut && r.URL.Path == "/proxies/PROXY":
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodGet && r.URL.Path == "/providers/rules":
			mc.getProvidersCalls.Add(1)
			if cnt := mc.loadedCount.Load(); cnt > 0 {
				_ = json.NewEncoder(w).Encode(map[string]any{
					"providers": map[string]any{
						"china-ip":     map[string]any{"ruleCount": cnt},
						"china-domain": map[string]any{"ruleCount": cnt},
					},
				})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"providers": map[string]any{}})
		case r.Method == http.MethodPut && (r.URL.Path == "/providers/rules/china-ip" || r.URL.Path == "/providers/rules/china-domain"):
			mc.putRuleCalls.Add(1)
			w.WriteHeader(int(mc.providerStatus.Load()))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(mc.srv.Close)

	cfg := a.Store().Get()
	var port int
	if _, err := parseHostPortInt(mc.srv.Listener.Addr().String(), &port); err != nil {
		t.Fatal(err)
	}
	binPath := filepath.Join(cfg.RuntimeDir, "bin", "meow-rs")
	if err := os.WriteFile(binPath, []byte("#!/bin/sh\nexec sleep 30\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	a.drv = core.New(core.DriverConfig{
		Name: "meow-rs", BinDir: filepath.Join(cfg.RuntimeDir, "bin"),
		ConfigDir: filepath.Join(cfg.RuntimeDir, "core"), LogDir: filepath.Join(cfg.RuntimeDir, "logs"),
		RuntimeDir: cfg.RuntimeDir, APIPort: port, APISecret: cfg.Core.APISecret,
		PinCPU: -1, Runner: noopCoreRunner{}, HTTPClient: mc.srv.Client(),
	})
	a.sup = supervisor.New(supervisor.Options{
		Runtime: &runtimeAdapter{drv: a.drv}, Dataplane: &dataplaneAdapter{dp: a.dp, a: a},
		RuntimeDir: cfg.RuntimeDir, ConfigDir: filepath.Join(cfg.RuntimeDir, "core"),
		ConfirmWindow: 80 * time.Millisecond, ProbeInterval: 5 * time.Millisecond,
		CoreVersion: "meow-rs", SkipInitialLKG: true,
	})
	t.Cleanup(func() { _ = a.sup.Stop(context.Background()) })

	if err := a.sup.Start(context.Background(), initialYAML); err != nil {
		t.Fatalf("sup.Start: %v", err)
	}
	return mc
}

func TestRuleSetUpdatesUnderGlobalRoutingAndNonSmartNoRestart(t *testing.T) {
	a, ipPath := newRulesApp(t, nil)
	domainPath := filepath.Join(filepath.Dir(ipPath), "china-domain.mrs")
	a.opts.RulesReloader = nil
	if err := a.Store().Update(func(c *config.Config) error {
		c.Proxy.Mode = model.ModeHybrid
		c.Proxy.Daily = true
		c.Proxy.Sites.Routing = model.RoutingGlobal
		c.Core.Driver = "meow-rs"
		c.Core.ChinaDomainRulesPath = domainPath
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	cfg := a.Store().Get()
	initialYAML, err := a.buildCoreConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(initialYAML), "china-ip:") || strings.Contains(string(initialYAML), "china-domain:") {
		t.Fatalf("global routing unexpectedly emitted china providers:\n%s", initialYAML)
	}

	mc := startMockSupervisedCore(t, a, initialYAML, http.StatusNotFound)
	pidBefore := a.drv.PID()

	cases := []struct {
		name      string
		kind      ruleSetKind
		flashPath string
		update    func(context.Context, server.ChinaIPRequest) (server.ChinaIPApplyResult, error)
		rollback  func(context.Context, string) (server.ChinaIPApplyResult, error)
	}{
		{"china-ip", ruleSetChinaIP, ipPath, a.UpdateChinaIPRules, a.RollbackChinaIPRules},
		{"china-domain", ruleSetChinaDomain, domainPath, a.UpdateChinaDomainRules, a.RollbackChinaDomainRules},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			v1 := []byte(tc.name + "-mrs-v1")
			res1, err := tc.update(t.Context(), server.ChinaIPRequest{Action: "update", Data: v1})
			if err != nil || !res1.OK || res1.Unchanged || res1.Status.SHA256 != util.SHA256Hex(v1) {
				t.Fatalf("first update=%+v err=%v", res1, err)
			}
			if got, _ := os.ReadFile(tc.flashPath); !bytes.Equal(got, v1) {
				t.Fatalf("flash file not persisted for %s", tc.name)
			}
			if got, _ := os.ReadFile(tc.kind.runtimePath(cfg)); !bytes.Equal(got, v1) {
				t.Fatalf("runtime file not staged for %s", tc.name)
			}
			if mc.putRuleCalls.Load() != 0 || mc.putConfigCalls.Load() != 0 {
				t.Fatalf("global routing touched core: putRule=%d putConfig=%d", mc.putRuleCalls.Load(), mc.putConfigCalls.Load())
			}
			if a.drv.PID() != pidBefore {
				t.Fatalf("core restarted: pid %d -> %d", pidBefore, a.drv.PID())
			}
			if a.customRules(a.Store().Get()) {
				t.Fatal("staging under global routing caused false customRules=true")
			}

			// ruleSetAlreadyActive must not query /providers/rules under non-smart routing.
			provBefore := mc.getProvidersCalls.Load()
			if !a.ruleSetAlreadyActive(t.Context(), a.Store().Get(), tc.kind, util.SHA256Hex(v1), false, false) {
				t.Fatal("ruleSetAlreadyActive returned false for staged identical file")
			}
			if mc.getProvidersCalls.Load() != provBefore {
				t.Fatalf("ruleSetAlreadyActive queried /providers/rules under !smart: %d -> %d", provBefore, mc.getProvidersCalls.Load())
			}

			// Identical repeat must return Unchanged:true with zero flash rewrite and zero reload/restart.
			past := time.Now().Add(-2 * time.Hour).Truncate(time.Second)
			if err := os.Chtimes(tc.flashPath, past, past); err != nil {
				t.Fatal(err)
			}
			resDup, err := tc.update(t.Context(), server.ChinaIPRequest{Action: "update", Data: v1})
			if err != nil || !resDup.OK || !resDup.Unchanged {
				t.Fatalf("repeat update=%+v err=%v", resDup, err)
			}
			if st, _ := os.Stat(tc.flashPath); !st.ModTime().Equal(past) {
				t.Fatalf("repeat update rewrote flash: mtime=%v want=%v", st.ModTime(), past)
			}
			if mc.putRuleCalls.Load() != 0 || mc.putConfigCalls.Load() != 0 || a.drv.PID() != pidBefore {
				t.Fatalf("repeat update mutated core: putRule=%d putConfig=%d pid=%d", mc.putRuleCalls.Load(), mc.putConfigCalls.Load(), a.drv.PID())
			}

			// Second update + rollback must also succeed without restarting core.
			v2 := []byte(tc.name + "-mrs-v2")
			if res2, err := tc.update(t.Context(), server.ChinaIPRequest{Action: "update", Data: v2}); err != nil || !res2.OK || res2.Unchanged {
				t.Fatalf("v2 update=%+v err=%v", res2, err)
			}
			if rb, err := tc.rollback(t.Context(), "test"); err != nil || !rb.OK || rb.Status.SHA256 != util.SHA256Hex(v1) {
				t.Fatalf("rollback=%+v err=%v", rb, err)
			}
			if got, _ := os.ReadFile(tc.flashPath); !bytes.Equal(got, v1) {
				t.Fatal("rollback did not restore flash")
			}
			if mc.putRuleCalls.Load() != 0 || mc.putConfigCalls.Load() != 0 || a.drv.PID() != pidBefore {
				t.Fatalf("rollback mutated core: putRule=%d putConfig=%d pid=%d", mc.putRuleCalls.Load(), mc.putConfigCalls.Load(), a.drv.PID())
			}
		})
	}

	// Selective routing and Daily=false must also stay non-smart with zero core restart.
	for _, mut := range []func(*config.Config){
		func(c *config.Config) { c.Proxy.Daily = true; c.Proxy.Sites.Routing = model.RoutingSelective },
		func(c *config.Config) { c.Proxy.Daily = false; c.Proxy.Sites.Routing = model.RoutingSmart },
	} {
		if err := a.Store().Update(func(c *config.Config) error {
			mut(c)
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		if ruleSetSmartRouting(a.Store().Get()) {
			t.Fatalf("ruleSetSmartRouting unexpectedly true for %+v", a.Store().Get().Proxy)
		}
		// Keep active config synced to managed YAML so this tests !smart (not wasCustom).
		managed, err := a.buildCoreConfig(a.Store().Get())
		if err != nil {
			t.Fatal(err)
		}
		a.sup.SyncActive(managed)
		vNext := []byte("non-smart-" + string(a.Store().Get().Proxy.Sites.Routing))
		if res, err := a.UpdateChinaIPRules(t.Context(), server.ChinaIPRequest{Action: "update", Data: vNext}); err != nil || !res.OK {
			t.Fatalf("non-smart update=%+v err=%v", res, err)
		}
		if mc.putRuleCalls.Load() != 0 || mc.putConfigCalls.Load() != 0 || a.drv.PID() != pidBefore {
			t.Fatalf("non-smart update mutated core: putRule=%d putConfig=%d pid=%d", mc.putRuleCalls.Load(), mc.putConfigCalls.Load(), a.drv.PID())
		}
	}
}

func TestRuleSetUpdatesUnderCustomCoreYAMLPreservesCustomConfig(t *testing.T) {
	customYAML := []byte("mixed-port: 7890\nredir-port: 7892\nexternal-controller: \"127.0.0.1:9090\"\nsecret: \"custom-test\"\n# user-custom-yaml-marker\ndns:\n  enable: true\n  listen: \"0.0.0.0:1053\"\n  nameserver:\n    - \"127.0.0.1:53\"\nrules:\n  - MATCH,DIRECT\n")

	t.Run("custom_yaml_without_provider_404", func(t *testing.T) {
		a, ipPath := newRulesApp(t, nil)
		domainPath := filepath.Join(filepath.Dir(ipPath), "china-domain.mrs")
		a.opts.RulesReloader = nil
		if err := a.Store().Update(func(c *config.Config) error {
			c.Proxy.Mode = model.ModeHybrid
			c.Proxy.Daily = true
			c.Proxy.Sites.Routing = model.RoutingSmart
			c.Core.Driver = "meow-rs"
			c.Core.ChinaDomainRulesPath = domainPath
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		cfg := a.Store().Get()
		mc := startMockSupervisedCore(t, a, customYAML, http.StatusNotFound)
		pidBefore := a.drv.PID()
		if !a.hasCustomCoreConfig(cfg) {
			t.Fatal("expected hasCustomCoreConfig=true for user custom YAML")
		}

		cases := []struct {
			name      string
			kind      ruleSetKind
			flashPath string
			update    func(context.Context, server.ChinaIPRequest) (server.ChinaIPApplyResult, error)
			rollback  func(context.Context, string) (server.ChinaIPApplyResult, error)
		}{
			{"china-ip", ruleSetChinaIP, ipPath, a.UpdateChinaIPRules, a.RollbackChinaIPRules},
			{"china-domain", ruleSetChinaDomain, domainPath, a.UpdateChinaDomainRules, a.RollbackChinaDomainRules},
		}

		for _, tc := range cases {
			putBefore := mc.putRuleCalls.Load()
			v1 := []byte("custom-404-" + tc.name + "-v1")
			res1, err := tc.update(t.Context(), server.ChinaIPRequest{Action: "update", Data: v1})
			if err != nil || !res1.OK || res1.Unchanged || res1.Status.SHA256 != util.SHA256Hex(v1) {
				t.Fatalf("%s first update=%+v err=%v", tc.name, res1, err)
			}
			// Must have tried ReloadRuleProvider once (getting 404), persisted flash + runtime,
			// and NEVER rebuilt/overwritten custom YAML or restarted core.
			if mc.putRuleCalls.Load() != putBefore+1 {
				t.Fatalf("%s putRuleCalls=%d want %d", tc.name, mc.putRuleCalls.Load(), putBefore+1)
			}
			if mc.putConfigCalls.Load() != 0 {
				t.Fatalf("%s called PUT /configs (%d) and clobbered custom YAML", tc.name, mc.putConfigCalls.Load())
			}
			if a.drv.PID() != pidBefore {
				t.Fatalf("%s restarted core: pid %d -> %d", tc.name, pidBefore, a.drv.PID())
			}
			if !bytes.Equal(a.sup.ActiveConfig(), customYAML) {
				t.Fatalf("%s active custom YAML was modified", tc.name)
			}
			if got, _ := os.ReadFile(tc.flashPath); !bytes.Equal(got, v1) {
				t.Fatalf("%s flash not written", tc.name)
			}
			if got, _ := os.ReadFile(tc.kind.runtimePath(cfg)); !bytes.Equal(got, v1) {
				t.Fatalf("%s runtime not staged", tc.name)
			}

			// Identical repeat must return Unchanged:true with zero flash write and zero PUT calls.
			past := time.Now().Add(-3 * time.Hour).Truncate(time.Second)
			if err := os.Chtimes(tc.flashPath, past, past); err != nil {
				t.Fatal(err)
			}
			putAfterV1 := mc.putRuleCalls.Load()
			resDup, err := tc.update(t.Context(), server.ChinaIPRequest{Action: "update", Data: v1})
			if err != nil || !resDup.OK || !resDup.Unchanged {
				t.Fatalf("%s repeat update=%+v err=%v", tc.name, resDup, err)
			}
			if st, _ := os.Stat(tc.flashPath); !st.ModTime().Equal(past) {
				t.Fatalf("%s repeat update touched flash mtime", tc.name)
			}
			if mc.putRuleCalls.Load() != putAfterV1 || mc.putConfigCalls.Load() != 0 || a.drv.PID() != pidBefore {
				t.Fatalf("%s repeat update touched core: putRule=%d putConfig=%d pid=%d", tc.name, mc.putRuleCalls.Load(), mc.putConfigCalls.Load(), a.drv.PID())
			}

			// Second update + rollback must also keep custom YAML intact and never restart.
			v2 := []byte("custom-404-" + tc.name + "-v2")
			if res2, err := tc.update(t.Context(), server.ChinaIPRequest{Action: "update", Data: v2}); err != nil || !res2.OK || res2.Unchanged {
				t.Fatalf("%s v2 update=%+v err=%v", tc.name, res2, err)
			}
			if rb, err := tc.rollback(t.Context(), "test"); err != nil || !rb.OK || rb.Status.SHA256 != util.SHA256Hex(v1) {
				t.Fatalf("%s rollback=%+v err=%v", tc.name, rb, err)
			}
			if mc.putConfigCalls.Load() != 0 || a.drv.PID() != pidBefore || !bytes.Equal(a.sup.ActiveConfig(), customYAML) {
				t.Fatalf("%s rollback clobbered custom YAML or restarted core", tc.name)
			}
		}
	})

	t.Run("custom_yaml_with_provider_204_and_503", func(t *testing.T) {
		a, ipPath := newRulesApp(t, nil)
		domainPath := filepath.Join(filepath.Dir(ipPath), "china-domain.mrs")
		a.opts.RulesReloader = nil
		if err := a.Store().Update(func(c *config.Config) error {
			c.Proxy.Mode = model.ModeHybrid
			c.Proxy.Daily = true
			// Even if managed routing is Global, custom YAML may declare the provider.
			c.Proxy.Sites.Routing = model.RoutingGlobal
			c.Core.Driver = "meow-rs"
			c.Core.ChinaDomainRulesPath = domainPath
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		mc := startMockSupervisedCore(t, a, customYAML, http.StatusNoContent)
		mc.loadedCount.Store(5431)
		pidBefore := a.drv.PID()

		// Hot-reload china-ip and china-domain via PUT 204 without touching custom YAML.
		v1IP := []byte("custom-204-ip-v1")
		resIP, err := a.UpdateChinaIPRules(t.Context(), server.ChinaIPRequest{Action: "update", Data: v1IP})
		if err != nil || !resIP.OK || resIP.Unchanged {
			t.Fatalf("custom 204 ip=%+v err=%v", resIP, err)
		}
		v1Dom := []byte("custom-204-domain-v1")
		resDom, err := a.UpdateChinaDomainRules(t.Context(), server.ChinaIPRequest{Action: "update", Data: v1Dom})
		if err != nil || !resDom.OK || resDom.Unchanged {
			t.Fatalf("custom 204 domain=%+v err=%v", resDom, err)
		}
		if mc.putRuleCalls.Load() != 2 || mc.putConfigCalls.Load() != 0 || a.drv.PID() != pidBefore || !bytes.Equal(a.sup.ActiveConfig(), customYAML) {
			t.Fatalf("custom 204 unexpected state: putRule=%d putConfig=%d pid=%d", mc.putRuleCalls.Load(), mc.putConfigCalls.Load(), a.drv.PID())
		}

		// Corrupt update gets 503 and must reject with zero flash write.
		mc.providerStatus.Store(http.StatusServiceUnavailable)
		if _, err := a.UpdateChinaIPRules(t.Context(), server.ChinaIPRequest{Action: "update", Data: []byte("corrupt")}); err == nil || !strings.Contains(err.Error(), "拒绝加载") {
			t.Fatalf("custom 503 err=%v", err)
		}
		if got, _ := os.ReadFile(ipPath); !bytes.Equal(got, v1IP) {
			t.Fatal("custom 503 mutated flash")
		}

		// Repeat identical update returns Unchanged:true without touching core.
		mc.providerStatus.Store(http.StatusNoContent)
		putBefore := mc.putRuleCalls.Load()
		resDup, err := a.UpdateChinaIPRules(t.Context(), server.ChinaIPRequest{Action: "update", Data: v1IP})
		if err != nil || !resDup.OK || !resDup.Unchanged || mc.putRuleCalls.Load() != putBefore {
			t.Fatalf("custom repeat=%+v err=%v putRule=%d", resDup, err, mc.putRuleCalls.Load())
		}
	})
}

func TestGFWAndCustomRuleSetsLifecycle(t *testing.T) {
	var reloads int
	a, ipPath := newRulesApp(t, nil)
	a.opts.RulesReloader = func(context.Context) error {
		reloads++
		return nil
	}
	gfwFile := filepath.Join(filepath.Dir(ipPath), "gfw.mrs")
	if err := a.Store().Update(func(c *config.Config) error {
		c.Core.GFWRulesPath = gfwFile
		c.Proxy.Chains[0] = config.Chain{Label: "住宅链", Exit: "[S1] exit"}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	// 1. GFW ruleset upload, unchanged skip, rollback, and selective routing emission.
	gfwV1 := []byte("gfw-mrs-v1")
	res1, err := a.UpdateGFWRules(t.Context(), server.ChinaIPRequest{Action: "update", Data: gfwV1})
	if err != nil || !res1.OK || res1.Unchanged || !res1.Status.Exists {
		t.Fatalf("gfw v1: %+v err=%v", res1, err)
	}
	res1Dup, err := a.UpdateGFWRules(t.Context(), server.ChinaIPRequest{Action: "update", Data: gfwV1})
	if err != nil || !res1Dup.OK || !res1Dup.Unchanged {
		t.Fatalf("gfw dup: %+v err=%v", res1Dup, err)
	}
	gfwV2 := []byte("gfw-mrs-v2")
	if res2, err := a.UpdateGFWRules(t.Context(), server.ChinaIPRequest{Action: "update", Data: gfwV2}); err != nil || !res2.OK || res2.Unchanged {
		t.Fatalf("gfw v2: %+v err=%v", res2, err)
	}
	if rb, err := a.RollbackGFWRules(t.Context(), "test"); err != nil || !rb.OK || rb.Status.SHA256 != util.SHA256Hex(gfwV1) {
		t.Fatalf("gfw rollback: %+v err=%v", rb, err)
	}
	// Verify GFW is active in both smart and selective routing.
	cfg := a.Store().Get()
	cfg.Proxy.Sites.Routing = model.RoutingSelective
	rawSel, err := a.buildCoreConfig(cfg)
	if err != nil || !strings.Contains(string(rawSel), "RULE-SET,gfw,PROXY") {
		t.Fatalf("selective mode missing gfw rule: err=%v\n%s", err, rawSel)
	}

	// 2. Custom ruleset add (local upload), patch exit/toggle, buildCoreConfig, and delete.
	view, err := a.AddCustomRuleSet(t.Context(), server.CustomRuleSetAddRequest{
		Action: "add", ID: "ai", Name: "AI 服务", Behavior: "domain", Exit: "region:US",
		Data: []byte("fake-ai-mrs-v1"),
	})
	if err != nil || len(view.Items) != 1 || view.Items[0].ID != "ai" || view.Items[0].Action != "region:US" {
		t.Fatalf("add custom ruleset: %+v err=%v", view, err)
	}
	// Create fake sub.yaml so BuildConfig emits ZTEPLUS-RS-ai select group.
	subPath := filepath.Join(a.Store().Get().RuntimeDir, "rules", "sub.yaml")
	if err := os.WriteFile(subPath, []byte("proxies: []\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	rawSmart, err := a.buildCoreConfig(a.Store().Get())
	if err != nil {
		t.Fatal(err)
	}
	s := string(rawSmart)
	for _, want := range []string{"name: ZTEPLUS-RS-ai", "custom-ai:", "RULE-SET,custom-ai,ZTEPLUS-RS-ai"} {
		if !strings.Contains(s, want) {
			t.Fatalf("buildCoreConfig missing %q:\n%s", want, s)
		}
	}

	// Patch exit to chain ZTEPLUS-R1 and verify YAML drops ZTEPLUS-RS-ai group and targets ZTEPLUS-R1.
	chainTarget := "ZTEPLUS-R1"
	view2, err := a.UpdateCustomRuleSet(t.Context(), "ai", server.CustomRuleSetPatch{Exit: &chainTarget})
	if err != nil || view2.Items[0].Action != "ZTEPLUS-R1" {
		t.Fatalf("patch exit: %+v err=%v", view2, err)
	}
	rawChain, err := a.buildCoreConfig(a.Store().Get())
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(rawChain), "name: ZTEPLUS-RS-ai") || !strings.Contains(string(rawChain), "RULE-SET,custom-ai,ZTEPLUS-R1") {
		t.Fatalf("chain exit YAML wrong:\n%s", rawChain)
	}

	// Disable custom ruleset -> omitted from core YAML.
	off := false
	if _, err := a.UpdateCustomRuleSet(t.Context(), "ai", server.CustomRuleSetPatch{Enabled: &off}); err != nil {
		t.Fatal(err)
	}
	rawOff, err := a.buildCoreConfig(a.Store().Get())
	if err != nil || strings.Contains(string(rawOff), "custom-ai") {
		t.Fatalf("disabled custom ruleset still emitted: err=%v\n%s", err, rawOff)
	}

	// Delete custom ruleset -> removed from config, flash, and runtime.
	viewDel, err := a.DeleteCustomRuleSet(t.Context(), "ai")
	if err != nil || len(viewDel.Items) != 0 {
		t.Fatalf("delete custom ruleset: %+v err=%v", viewDel, err)
	}
	if _, err := os.Stat(customRuleSetFlashPath(a.Store().Get(), "ai")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("flash file not deleted: %v", err)
	}
	if reloads == 0 {
		t.Fatal("expected reloads during custom ruleset lifecycle")
	}
}

func TestCustomRuleSetsCapacityAndFourMiBLimit(t *testing.T) {
	a, _ := newRulesApp(t, nil)
	a.opts.RulesReloader = func(context.Context) error { return nil }

	// Reject payload above 4 MiB, accept 3 MiB payload inside the 4 MiB cap.
	if _, err := a.AddCustomRuleSet(t.Context(), server.CustomRuleSetAddRequest{
		Action: "add", ID: "too-big", Name: "Too Big", Behavior: "domain", Exit: "proxy",
		Data: bytes.Repeat([]byte{0x01}, maxChinaIPRuleBytes+1),
	}); err == nil {
		t.Fatal("accepted custom ruleset exceeding 4 MiB")
	}

	// Fill all config.MaxCustomRuleSets slots (including a 3 MiB entry in slot 0)
	// and ensure slot MaxCustomRuleSets+1 is rejected cleanly.
	for i := 0; i < config.MaxCustomRuleSets; i++ {
		data := []byte("mrs-slot")
		if i == 0 {
			data = bytes.Repeat([]byte{0x02}, 3<<20)
		}
		id := "slot-" + string(rune('a'+i))
		view, err := a.AddCustomRuleSet(t.Context(), server.CustomRuleSetAddRequest{
			Action: "add", ID: id, Name: "Slot " + id, Behavior: "domain", Exit: "proxy",
			Data: data,
		})
		if err != nil {
			t.Fatalf("slot %d/%d rejected: %v", i+1, config.MaxCustomRuleSets, err)
		}
		if view.MaxItems != config.MaxCustomRuleSets || len(view.Items) != i+1 {
			t.Fatalf("slot %d view: max=%d items=%d", i, view.MaxItems, len(view.Items))
		}
	}
	if _, err := a.AddCustomRuleSet(t.Context(), server.CustomRuleSetAddRequest{
		Action: "add", ID: "overflow", Name: "Overflow", Behavior: "domain", Exit: "proxy",
		Data: []byte("overflow"),
	}); err == nil {
		t.Fatalf("accepted custom ruleset past MaxCustomRuleSets=%d", config.MaxCustomRuleSets)
	}
}
