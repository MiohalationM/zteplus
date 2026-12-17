package app

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"zteplus/internal/config"
	"zteplus/internal/server"
	"zteplus/internal/util"
)

type speedMonitor struct {
	mu      sync.Mutex
	expires time.Time
	status  server.SpeedStatus
	cancel  context.CancelFunc
}

func (a *App) speedAction(ctx context.Context, req server.OutletRequest) (server.OutletStatus, error) {
	var out server.OutletStatus
	m := &a.speed
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.status.Running && time.Now().After(m.expires) {
		m.status = server.SpeedStatus{}
	}
	switch req.Action {
	case "cancel":
		if m.status.Running && req.Name == m.status.ID {
			m.cancel()
		}
	case "download":
		if m.status.Running || a.health.busy() {
			return out, errors.New("路由器忙，请稍后测速")
		}
		if len(req.Names) == 0 || len(req.Names) > 5 || req.Size != 2 && req.Size != 8 {
			return out, errors.New("请选择 1 至 5 个节点和 2 或 8 MiB 测试量")
		}
		gen := a.outlet.generation.Load()
		cfg := a.store.Get()
		if a.customRules(cfg) || !a.drv.Alive() || a.sup.SafeMode() {
			return out, errors.New("当前核心配置无法测速")
		}
		group, err := a.drv.Group(ctx, "ZTEPLUS-SPEED")
		if err != nil {
			return out, errors.New("请检查核心测速组")
		}
		for i, name := range req.Names {
			if !eligible(name, config.OutletPolicy{}) || cfg.Proxy.Policy.Nodes[name].Disabled || slices.Contains(req.Names[:i], name) || !slices.Contains(group.All, name) {
				return out, errors.New("测速列表中有重复或不可用的节点")
			}
		}
		id, err := util.RandomToken(12)
		if err != nil {
			return out, err
		}
		task, cancel := context.WithCancel(context.Background())
		m.cancel = cancel
		m.status = server.SpeedStatus{ID: id, Running: true}
		go a.runSpeed(task, gen, req.Names, int64(req.Size)<<20, filepath.Join(filepath.Dir(a.store.Path()), "ca-certificates.crt"))
	}
	status := m.status
	status.Results = slices.Clone(status.Results)
	out.Speed = &status
	return out, nil
}

func (a *App) runSpeed(ctx context.Context, gen uint64, names []string, size int64, caFile string) {
	m := &a.speed
	defer func() {
		reset, stop := context.WithTimeout(context.Background(), 3*time.Second)
		defer stop()
		_ = a.drv.SelectGroup(reset, "ZTEPLUS-SPEED", "REJECT")
		m.mu.Lock()
		m.cancel()
		m.status.Running = false
		m.expires = time.Now().Add(30 * time.Minute)
		m.status.Current = ""
		m.mu.Unlock()
	}()
	for _, name := range names {
		if ctx.Err() != nil {
			break
		}
		m.mu.Lock()
		m.status.Current = name
		m.mu.Unlock()
		result := server.SpeedResult{Name: name}
		if a.health.busy() || a.outlet.generation.Load() != gen {
			result.Error = "负载或配置变化，测速已停止"
		} else {
			probe, cancel := context.WithTimeout(ctx, 20*time.Second)
			err := a.measureSpeed(probe, &result, size, caFile, gen)
			cancel()
			if err != nil {
				result.Error = err.Error()
			}
		}
		m.mu.Lock()
		if result.BPS > 0 {
			a.outlet.mu.Lock()
			if a.outlet.generation.Load() == gen {
				if h := a.outlet.historyFor(name); h != nil {
					h.speedAt = time.Now()
					h.speedBPS = result.BPS
				}
			}
			a.outlet.mu.Unlock()
		}
		m.status.Results = append(m.status.Results, result)
		m.mu.Unlock()
		if a.health.busy() || a.outlet.generation.Load() != gen {
			break
		}
	}
}

type speedEndpoint struct {
	name     string
	url      func(size int64) string
	useRange bool
}

// defaultSpeedEndpoints keeps Cloudflare as primary and falls back to Fastly's
// global anycast Debian mirror (HTTP 206 Partial Content via Range) whenever
// Cloudflare blocks a shared proxy exit IP with 403/429 or times out.
var defaultSpeedEndpoints = []speedEndpoint{
	{
		name:     "cloudflare",
		url:      func(size int64) string { return fmt.Sprintf("https://speed.cloudflare.com/__down?bytes=%d", size) },
		useRange: false,
	},
	{
		name:     "fastly",
		url:      func(int64) string { return "https://deb.debian.org/debian/dists/stable/main/Contents-amd64.gz" },
		useRange: true,
	},
}

func (a *App) measureSpeed(ctx context.Context, result *server.SpeedResult, size int64, caFile string, gen uint64) error {
	port, err := a.drv.SpeedPort(ctx)
	if err != nil || a.drv.SelectGroup(ctx, "ZTEPLUS-SPEED", result.Name) != nil {
		return errors.New("无法打开独立测速通道")
	}
	tr := &http.Transport{
		Proxy:                 http.ProxyURL(&url.URL{Scheme: "http", Host: fmt.Sprintf("127.0.0.1:%d", port)}),
		DisableKeepAlives:     true,
		DisableCompression:    true,
		TLSHandshakeTimeout:   6 * time.Second,
		ResponseHeaderTimeout: 8 * time.Second,
	}
	defer tr.CloseIdleConnections()
	if pem, err := os.ReadFile(caFile); err == nil {
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return errors.New("证书库无效")
		}
		tr.TLSClientConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
	}
	client := &http.Client{
		Transport:     tr,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	return measureSpeedWithEndpoints(ctx, client, defaultSpeedEndpoints, result, size, func() bool {
		return gen != a.outlet.generation.Load() || a.health.busy()
	})
}

func measureSpeedWithEndpoints(ctx context.Context, client *http.Client, endpoints []speedEndpoint, result *server.SpeedResult, size int64, stopCheck func() bool) error {
	var lastErr error
	for _, ep := range endpoints {
		if ctx.Err() != nil {
			if lastErr != nil {
				return lastErr
			}
			return errors.New("下载中止或超时")
		}
		if stopCheck != nil && stopCheck() {
			return errors.New("配置或负载变化，测速已停止")
		}
		result.Bytes = 0
		result.FirstMS = 0
		result.TotalMS = 0
		result.BPS = 0

		err := measureSpeedOnce(ctx, client, ep, result, size, stopCheck)
		if err == nil {
			return nil
		}
		lastErr = err
		if stopCheck != nil && stopCheck() {
			return err
		}
	}
	if lastErr != nil {
		return lastErr
	}
	return errors.New("测速站连接失败或超时")
}

func measureSpeedOnce(ctx context.Context, client *http.Client, ep speedEndpoint, result *server.SpeedResult, size int64, stopCheck func() bool) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, ep.url(size), nil)
	if err != nil {
		return err
	}
	if ep.useRange {
		req.Header.Set("Range", fmt.Sprintf("bytes=0-%d", size-1))
	}
	start := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		return errors.New("测速站连接失败或超时")
	}
	defer resp.Body.Close()

	if ep.useRange {
		if resp.StatusCode != http.StatusPartialContent {
			return errors.New("测速站未返回预期数据")
		}
		if resp.ContentLength >= 0 && resp.ContentLength != size {
			return errors.New("测速站未返回预期数据")
		}
		if cr := strings.TrimSpace(resp.Header.Get("Content-Range")); cr != "" {
			wantPrefix := fmt.Sprintf("bytes 0-%d/", size-1)
			if !strings.HasPrefix(cr, wantPrefix) {
				return errors.New("测速站未返回预期数据")
			}
		}
	} else {
		if resp.StatusCode != http.StatusOK || (resp.ContentLength >= 0 && resp.ContentLength != size) {
			return errors.New("测速站未返回预期数据")
		}
	}

	buf := make([]byte, 32<<10)
	body := io.LimitReader(resp.Body, size)
	for result.Bytes < size {
		n, rerr := body.Read(buf)
		if result.Bytes == 0 && n > 0 {
			result.FirstMS = time.Since(start).Milliseconds()
		}
		result.Bytes += int64(n)
		if stopCheck != nil && stopCheck() {
			return errors.New("配置或负载变化，测速已停止")
		}
		if rerr != nil {
			if result.Bytes < size {
				return errors.New("下载中止或超时")
			}
			break
		}
	}
	elapsed := time.Since(start)
	result.TotalMS = elapsed.Milliseconds()
	if secs := elapsed.Seconds(); secs > 0 {
		result.BPS = int64(float64(result.Bytes) / secs)
	} else {
		result.BPS = result.Bytes
	}
	return nil
}
