package core

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"zteplus/internal/util"
)

// The pinned meow release reports the parsed provider count even for an empty
// list. Validate in a separate directory so previews never change the live file.
var providerCount = regexp.MustCompile(`provider refreshed[^\n]*count(?:\x1b\[[0-9;]*m)*=(?:\x1b\[[0-9;]*m)*([0-9]+)`)

func (d *Driver) CheckProvider(ctx context.Context, data []byte) (int, error) {
	dir, err := os.MkdirTemp(d.cfg.RuntimeDir, "provider-")
	if err != nil {
		return 0, err
	}
	defer os.RemoveAll(dir)
	if err = os.WriteFile(filepath.Join(dir, "feed.yaml"), data, 0600); err != nil {
		return 0, err
	}
	const check = `strict: true
mode: rule
proxy-providers:
  subscription: {type: file, path: feed.yaml}
proxy-groups: [{name: PROXY, type: select, proxies: [DIRECT], use: [subscription]}]
rules: ["MATCH,PROXY"]
`
	path := filepath.Join(dir, "check.yaml")
	if err = os.WriteFile(path, []byte(check), 0600); err != nil {
		return 0, err
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	out, stderr, err := d.cfg.Runner.Run(ctx, d.BinaryPath(), "-d", dir, "-t", "-f", path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return 0, errors.New("核心程序缺失，无法验证节点")
		}
		return 0, errors.New("节点校验失败，请检查 Clash YAML 和协议类型")
	}
	match := providerCount.FindSubmatch(append(out, stderr...))
	if len(match) != 2 {
		return 0, errors.New("核心未报告节点数量")
	}
	n, err := strconv.Atoi(string(match[1]))
	if err != nil || n < 1 || n > 512 {
		return 0, errors.New("请导入包含 1 至 512 个节点的 Clash YAML")
	}
	return n, nil
}

// ErrRuleProviderNotFound reports that the running core has no china-ip rule
// provider declared yet (for example when china-ip.mrs did not exist at boot).
var ErrRuleProviderNotFound = errors.New("core: rule provider not found")

// ErrRuleProviderRejected reports that the running core rejected the updated
// rule file while keeping the previous rules active.
var ErrRuleProviderRejected = errors.New("core: rule provider rejected")

// RuleProviderCount reads the running core's rule count for a named provider.
// Zero means the provider is absent or empty. A failed API call is distinct
// from a confirmed empty provider.
func (d *Driver) RuleProviderCount(ctx context.Context, name string) (int, error) {
	var result struct {
		Providers map[string]struct {
			Count int `json:"ruleCount"`
		} `json:"providers"`
	}
	if err := d.getJSON(ctx, "/providers/rules", &result); err != nil {
		return 0, err
	}
	if result.Providers == nil {
		return 0, errors.New("core: missing rule providers")
	}
	return result.Providers[name].Count, nil
}

// ReloadRuleProvider asks the running core to hot-reload a file-backed rule
// provider in place without restarting or interrupting traffic.
func (d *Driver) ReloadRuleProvider(ctx context.Context, name string) (int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, d.APIBaseURL()+"/providers/rules/"+url.PathEscape(name), nil)
	if err != nil {
		return 0, err
	}
	if d.cfg.APISecret != "" {
		req.Header.Set("Authorization", "Bearer "+d.cfg.APISecret)
	}
	resp, err := d.cfg.HTTPClient.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode == http.StatusNotFound:
		return 0, ErrRuleProviderNotFound
	case resp.StatusCode == http.StatusServiceUnavailable || resp.StatusCode == http.StatusBadRequest:
		return 0, ErrRuleProviderRejected
	case resp.StatusCode/100 != 2:
		return 0, controllerStatus(resp.StatusCode)
	}
	n, err := d.RuleProviderCount(ctx, name)
	if err != nil {
		return 0, err
	}
	if n <= 0 {
		return 0, ErrRuleProviderRejected
	}
	return n, nil
}

// ChinaIPRuleCount reads the running core's china-ip rule count.
func (d *Driver) ChinaIPRuleCount(ctx context.Context) (int, error) {
	return d.RuleProviderCount(ctx, "china-ip")
}

// ReloadChinaIPRules hot-reloads the file-backed china-ip rule provider.
func (d *Driver) ReloadChinaIPRules(ctx context.Context) (int, error) {
	return d.ReloadRuleProvider(ctx, "china-ip")
}

// ChinaDomainRuleCount reads the running core's china-domain rule count.
func (d *Driver) ChinaDomainRuleCount(ctx context.Context) (int, error) {
	return d.RuleProviderCount(ctx, "china-domain")
}

// ReloadChinaDomainRules hot-reloads the file-backed china-domain rule provider.
func (d *Driver) ReloadChinaDomainRules(ctx context.Context) (int, error) {
	return d.ReloadRuleProvider(ctx, "china-domain")
}

// GFWRuleCount reads the running core's gfw rule count.
func (d *Driver) GFWRuleCount(ctx context.Context) (int, error) {
	return d.RuleProviderCount(ctx, "gfw")
}

// ReloadGFWRules hot-reloads the file-backed gfw rule provider.
func (d *Driver) ReloadGFWRules(ctx context.Context) (int, error) {
	return d.ReloadRuleProvider(ctx, "gfw")
}

// ReloadConfig asks the running core to hot-reload its YAML config from path
// via PUT /configs?force=true without killing the process.
func (d *Driver) ReloadConfig(ctx context.Context, path string) error {
	body, err := json.Marshal(map[string]string{"path": path})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, d.APIBaseURL()+"/configs?force=true", bytes.NewReader(body))
	if err != nil {
		return err
	}
	if d.cfg.APISecret != "" {
		req.Header.Set("Authorization", "Bearer "+d.cfg.APISecret)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := d.cfg.HTTPClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		if detail := strings.TrimSpace(string(msg)); detail != "" {
			return fmt.Errorf("core: reload config returned %d: %s", resp.StatusCode, detail)
		}
		return controllerStatus(resp.StatusCode)
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	return nil
}

// CanHotReloadConfig reports whether transitioning from prev to next YAML can
// safely use meow-rs PUT /configs?force=true without a full process restart.
// Empirically verified on ARM64 meow-rs v0.31.1: PUT /configs?force=true hot-swaps
// rules, rule-providers, proxy-groups, proxy-providers, and the DNS resolver
// (when dns.listen is unchanged), while ignoring changes to bound ports,
// listeners:, tun:, secret, external-controller, or dns.listen.
func CanHotReloadConfig(prev, next []byte) bool {
	if len(prev) == 0 || len(next) == 0 {
		return false
	}
	return reloadBindingFingerprint(prev) == reloadBindingFingerprint(next)
}

var reloadScalarKeys = map[string]bool{
	"port":                    true,
	"socks-port":              true,
	"mixed-port":              true,
	"redir-port":              true,
	"tproxy-port":             true,
	"allow-lan":               true,
	"bind-address":            true,
	"ipv6":                    true,
	"external-controller":     true,
	"external-controller-tls": true,
	"external-ui":             true,
	"secret":                  true,
	"find-process-mode":       true,
	"interface-name":          true,
	"routing-mark":            true,
}

var reloadBlockKeys = []string{"listeners", "tun", "geodata", "sniffer"}

func reloadBindingFingerprint(raw []byte) string {
	scalars := map[string]string{}
	blocks := map[string][]string{}
	block := ""
	dnsChildIndent := 0
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimRight(line, "\r")
		trim := strings.TrimSpace(line)
		if trim == "" || strings.HasPrefix(trim, "#") {
			continue
		}
		indent := len(line) - len(strings.TrimLeft(line, " \t"))
		if indent == 0 {
			block = ""
			dnsChildIndent = 0
			name, value, ok := strings.Cut(trim, ":")
			if !ok {
				continue
			}
			name = strings.TrimSpace(name)
			val := cleanYAMLScalar(value)
			block = name
			if reloadScalarKeys[name] {
				scalars[name] = val
			}
			if name == "dns" && val != "" {
				scalars["dns._inline"] = val
			}
			if slices.Contains(reloadBlockKeys, name) {
				blocks[name] = append(blocks[name], "header:"+val)
			}
			continue
		}
		if slices.Contains(reloadBlockKeys, block) {
			blocks[block] = append(blocks[block], strconv.Itoa(indent)+":"+trim)
			continue
		}
		if block == "dns" {
			if dnsChildIndent == 0 {
				dnsChildIndent = indent
			}
			if indent == dnsChildIndent {
				k, v, ok := strings.Cut(trim, ":")
				if ok {
					k = strings.TrimSpace(k)
					if k == "enable" || k == "listen" || k == "ipv6" {
						scalars["dns."+k] = cleanYAMLScalar(v)
					}
				}
			}
		}
	}
	var b strings.Builder
	keys := make([]string, 0, len(scalars))
	for k := range scalars {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		b.WriteString(k)
		b.WriteByte('=')
		b.WriteString(scalars[k])
		b.WriteByte('\n')
	}
	for _, name := range reloadBlockKeys {
		if lines := blocks[name]; len(lines) > 0 {
			b.WriteString("[")
			b.WriteString(name)
			b.WriteString("]\n")
			for _, l := range lines {
				b.WriteString(l)
				b.WriteByte('\n')
			}
		}
	}
	return b.String()
}

func cleanYAMLScalar(v string) string {
	v = strings.TrimSpace(v)
	if len(v) >= 2 && (v[0] == '"' || v[0] == '\'') {
		q := v[0]
		escaped := false
		for i := 1; i < len(v); i++ {
			if q == '"' && v[i] == '\\' && !escaped {
				escaped = true
				continue
			}
			if v[i] == q && !escaped {
				return v[1:i]
			}
			escaped = false
		}
		return v
	}
	if i := strings.Index(v, " #"); i >= 0 {
		v = strings.TrimSpace(v[:i])
	}
	return v
}

type Selector struct {
	All []string `json:"all"`
	Now string   `json:"now"`
}

// DNSAnswers uses the active resolver and never opens a connection to the site.
func (d *Driver) DNSAnswers(ctx context.Context, host string) ([]string, error) {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	var result struct {
		Status int
		Answer []struct {
			Data string
			Type int
		}
	}
	if err := d.getJSON(ctx, "/dns/query?type=A&name="+url.QueryEscape(host), &result); err != nil || result.Status != 0 {
		return nil, errors.New("核心解析失败")
	}
	var addresses []string
	for _, answer := range result.Answer {
		ip, err := netip.ParseAddr(answer.Data)
		if err == nil && ip.Is4() && answer.Type == 1 && !slices.Contains(addresses, answer.Data) {
			addresses = append(addresses, answer.Data)
			if len(addresses) == 8 {
				break
			}
		}
	}
	return addresses, nil
}

func (d *Driver) Selector(ctx context.Context) (Selector, error) {
	return d.Group(ctx, "PROXY")
}
func (d *Driver) Group(ctx context.Context, group string) (Selector, error) {
	var s Selector
	err := d.getJSON(ctx, "/proxies/"+url.PathEscape(group), &s)
	return s, err
}

type NodeBytes struct {
	Upload   uint64 `json:"upload"`
	Download uint64 `json:"download"`
}

// Read a single leaf, never the sum of nested proxy chains.
func (d *Driver) NodeTraffic(ctx context.Context, name string) (NodeBytes, bool) {
	var stats struct {
		Proxies map[string]NodeBytes `json:"proxies"`
	}
	if d.getJSON(ctx, "/statistics", &stats) != nil {
		return NodeBytes{}, false
	}
	entry, ok := stats.Proxies[name]
	return entry, ok
}

func (d *Driver) DevicePorts(ctx context.Context) ([5]int, error) {
	var ports [5]int
	var listeners []struct {
		Name string
		Port int
	}
	if err := d.getJSON(ctx, "/listeners", &listeners); err != nil {
		return ports, err
	}
	for slot := 1; slot <= 4; slot++ {
		for _, l := range listeners {
			if l.Name == DeviceGroup(slot) && l.Port > 0 && l.Port <= 65535 {
				ports[slot] = l.Port
			}
		}
	}
	return ports, nil
}

func (d *Driver) SpeedPort(ctx context.Context) (int, error) {
	var listeners []struct {
		Name, Listen string
		Port         int
	}
	if err := d.getJSON(ctx, "/listeners", &listeners); err != nil {
		return 0, err
	}
	for _, l := range listeners {
		if l.Name == "zteplus-speed" && l.Listen == "127.0.0.1" && l.Port > 0 && l.Port <= 65535 {
			return l.Port, nil
		}
	}
	return 0, errors.New("测速服务未就绪")
}
func (d *Driver) Select(ctx context.Context, name string) error {
	return d.SelectGroup(ctx, "PROXY", name)
}
func (d *Driver) SelectGroup(ctx context.Context, group, name string) error {
	if name == "" {
		return errors.New("请选择节点")
	}
	body, _ := json.Marshal(map[string]string{"name": name})
	if err := d.put(ctx, "/proxies/"+url.PathEscape(group), body); err != nil {
		return err
	}
	s, err := d.Group(ctx, group)
	if err != nil || s.Now != name || !slices.Contains(s.All, name) {
		return errors.New("无法确认节点选择")
	}
	return nil
}

// NodeDelay returns milliseconds, zero for an unsuccessful node probe, or
// -1 when the controller could not supply a measurement.
func (d *Driver) NodeDelay(ctx context.Context, name string, alternate bool) int {
	if name == "" || name == "DIRECT" || name == "REJECT" || name == "." || name == ".." {
		return 0
	}
	target := "https://www.gstatic.com/generate_204"
	if alternate {
		target = "https://cp.cloudflare.com/generate_204"
	}
	var result struct {
		Delay int `json:"delay"`
	}
	path := "/proxies/" + url.PathEscape(name) + "/delay?timeout=2500&url=" + url.QueryEscape(target)
	err := d.getJSON(ctx, path, &result)
	if err == controllerStatus(http.StatusGatewayTimeout) || err == controllerStatus(http.StatusServiceUnavailable) {
		return 0
	}
	if err != nil || result.Delay < 1 {
		return -1
	}
	return result.Delay
}

func (d *Driver) put(ctx context.Context, path string, data []byte) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, d.APIBaseURL()+path, bytes.NewReader(data))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+d.cfg.APISecret)
	if len(data) > 0 {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := d.cfg.HTTPClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		return errors.New("核心拒绝更新订阅")
	}
	return nil
}

func (d *Driver) ReloadProvider(ctx context.Context, src Source, data []byte, expected int, selected string) error {
	if err := util.AtomicWriteFile(filepath.Join(d.cfg.RuntimeDir, "rules", src.File), data, 0600); err != nil {
		return err
	}
	if !d.Alive() {
		return nil
	}
	if err := d.put(ctx, "/providers/proxies/"+src.Provider, nil); err != nil {
		return err
	}
	s, err := d.Selector(ctx)
	count := 0
	for _, name := range s.All {
		if strings.HasPrefix(name, src.Prefix) {
			count++
		}
	}
	if err != nil || count != expected || !slices.Contains(s.All, "DIRECT") || !slices.Contains(s.All, "REJECT") {
		return errors.New("核心节点列表与预览不一致")
	}
	want := selected
	if !slices.Contains(s.All, selected) {
		want = "REJECT"
	}
	if s.Now != want {
		return d.Select(ctx, want)
	}
	return nil
}
