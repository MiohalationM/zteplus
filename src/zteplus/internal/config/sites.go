package config

import (
	"errors"
	"fmt"
	"strings"

	"zteplus/internal/dnsguard"
	"zteplus/internal/model"
)

// SiteScenes overrides the grey-zone policy for services that mix mainland
// CDN endpoints with overseas accounts.  "" and "direct" both mean the shipped
// default, so an old config.json without scenes stays byte-identical after a
// Normalize round-trip; only "proxy" changes behaviour.
type SiteScenes struct {
	Apple     string `json:"apple,omitempty"`     // "" (default: direct CDN) | "proxy"
	Microsoft string `json:"microsoft,omitempty"` // "" (default: direct CDN) | "proxy"
	Steam     string `json:"steam,omitempty"`     // "" (default: store/community proxy, downloads direct) | "proxy"
}

// Canonical newline-separated suffixes keep ProxyConfig comparable, including
// when a selection probe races a change to the routing policy.
type SiteRules struct {
	Routing model.Routing `json:"routing,omitempty"`
	Routes  [4]string     `json:"routes,omitzero"`
	Scenes  SiteScenes    `json:"scenes,omitzero"`
	Proxy   string        `json:"proxy"`
	Direct  string        `json:"direct"`
}

// SiteHost accepts one website hostname, excluding filter syntax and IP literals.
func SiteHost(raw string) (string, bool) {
	name, err := dnsguard.NormalizeDomain(raw)
	dot := strings.LastIndexByte(name, '.')
	return name, err == nil && dot > 0 && strings.Trim(name[dot+1:], "0123456789") != "" &&
		!strings.Contains(name, "_") && strings.EqualFold(name, strings.TrimSuffix(raw, "."))
}

// normalizeScene canonicalises one grey-zone choice.  "direct" collapses onto
// the zero value so config comparisons and optimistic concurrency stay exact.
func normalizeScene(label, value string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "", "direct":
		return "", nil
	case "proxy":
		return "proxy", nil
	}
	return "", fmt.Errorf("%s 策略无效：请选择「默认直连」或「全部代理」", label)
}

func (s SiteRules) Normalize() (SiteRules, error) {
	switch s.Routing {
	case model.RoutingSmart, model.RoutingGlobal, model.RoutingSelective:
	default:
		return SiteRules{}, errors.New("请选择有效的分流策略")
	}
	if len(s.Proxy)+len(s.Direct)+len(strings.Join(s.Routes[:], "")) > 16384 {
		return SiteRules{}, errors.New("网站规则总长度不能超过 16384 字节")
	}
	var err error
	if s.Scenes.Apple, err = normalizeScene("Apple 服务", s.Scenes.Apple); err != nil {
		return SiteRules{}, err
	}
	if s.Scenes.Microsoft, err = normalizeScene("Microsoft 服务", s.Scenes.Microsoft); err != nil {
		return SiteRules{}, err
	}
	if s.Scenes.Steam, err = normalizeScene("Steam", s.Scenes.Steam); err != nil {
		return SiteRules{}, err
	}
	seen := make(map[string]bool)
	fields := []*string{&s.Proxy, &s.Direct}
	for i := range s.Routes {
		fields = append(fields, &s.Routes[i])
	}
	for _, field := range fields {
		var names []string
		for _, raw := range strings.Fields(*field) {
			name, ok := SiteHost(raw)
			if !ok {
				return SiteRules{}, fmt.Errorf("请填写完整域名，例如 example.com（第 %d 项）", len(seen)+1)
			}
			if seen[name] {
				return SiteRules{}, fmt.Errorf("域名 %s 重复，请只保留一条规则", name)
			}
			if len(seen) >= 256 {
				return SiteRules{}, errors.New("最多添加 256 个自定义域名")
			}
			seen[name] = true
			names = append(names, name)
		}
		*field = strings.Join(names, "\n")
	}
	return s, nil
}
