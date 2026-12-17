package server

import (
	"context"
	"errors"
	"io"
	"mime/multipart"
	"net/http"
	"strings"
)

// MaxChinaIPRuleBytes is the compressed/raw .mrs size ceiling.
const MaxChinaIPRuleBytes int64 = 4 << 20

// ChinaIPBackup describes <rules-path>.prev.
type ChinaIPBackup struct {
	Path    string `json:"path"`
	Exists  bool   `json:"exists"`
	Size    int64  `json:"size"`
	SHA256  string `json:"sha256,omitempty"`
	ModTime string `json:"mod_time,omitempty"`
}

// ChinaIPPreset is a curated, one-click mainland IP ruleset source.
type ChinaIPPreset struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	URL  string `json:"url"`
	Note string `json:"note,omitempty"`
}

// ChinaIPPresets returns the curated mainland IP ruleset shortlist.  A fresh
// slice is returned on every call so callers may keep or reorder it freely.
func ChinaIPPresets() []ChinaIPPreset {
	return []ChinaIPPreset{
		{
			ID: "metacubex-jsdelivr", Name: "MetaCubeX 大陆 IP（jsDelivr 加速）",
			URL:  "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geoip/cn.mrs",
			Note: "jsDelivr 国内 CDN 加速，下载更快",
		},
		{
			ID: "metacubex-fastly", Name: "MetaCubeX 大陆 IP（Fastly CDN 加速）",
			URL:  "https://fastly.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geoip/cn.mrs",
			Note: "Fastly 线路加速，主 CDN 波动时更稳",
		},
		{
			ID: "metacubex-github", Name: "MetaCubeX 大陆 IP（GitHub 官方）",
			URL:  "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geoip/cn.mrs",
			Note: "GitHub 官方源，更新最及时",
		},
	}
}

// ChinaIPPresetByID returns a curated preset by ID.
func ChinaIPPresetByID(id string) (ChinaIPPreset, bool) {
	id = strings.TrimSpace(id)
	for _, p := range ChinaIPPresets() {
		if p.ID == id {
			return p, true
		}
	}
	return ChinaIPPreset{}, false
}

// ChinaIPPresetIDForURL returns the preset ID matching raw URL, or "".
func ChinaIPPresetIDForURL(raw string) string {
	raw = strings.TrimSpace(raw)
	for _, p := range ChinaIPPresets() {
		if p.URL == raw {
			return p.ID
		}
	}
	return ""
}

// ChinaDomainPresets returns the curated mainland domain ruleset shortlist
// (MetaCubeX geosite/cn.mrs, full ~220k domestic domains).
func ChinaDomainPresets() []ChinaIPPreset {
	return []ChinaIPPreset{
		{
			ID: "metacubex-domain-jsdelivr", Name: "MetaCubeX 国内全量域名（jsDelivr 加速）",
			URL:  "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/cn.mrs",
			Note: "jsDelivr 国内 CDN 加速，下载更快（约 520 KiB，含全量国内域名）",
		},
		{
			ID: "metacubex-domain-fastly", Name: "MetaCubeX 国内全量域名（Fastly CDN 加速）",
			URL:  "https://fastly.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/cn.mrs",
			Note: "Fastly 线路加速，主 CDN 波动时更稳",
		},
		{
			ID: "metacubex-domain-github", Name: "MetaCubeX 国内全量域名（GitHub 官方）",
			URL:  "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/cn.mrs",
			Note: "GitHub 官方源，更新最及时",
		},
	}
}

// ChinaDomainPresetByID returns a curated domestic domain preset by ID.
func ChinaDomainPresetByID(id string) (ChinaIPPreset, bool) {
	id = strings.TrimSpace(id)
	for _, p := range ChinaDomainPresets() {
		if p.ID == id {
			return p, true
		}
	}
	return ChinaIPPreset{}, false
}

// ChinaDomainPresetIDForURL returns the domestic domain preset ID matching raw URL, or "".
func ChinaDomainPresetIDForURL(raw string) string {
	raw = strings.TrimSpace(raw)
	for _, p := range ChinaDomainPresets() {
		if p.URL == raw {
			return p.ID
		}
	}
	return ""
}

// GFWPresets returns the curated overseas GFW domain ruleset shortlist
// (MetaCubeX geosite/gfw.mrs, ~8,900 domains).
func GFWPresets() []ChinaIPPreset {
	return []ChinaIPPreset{
		{
			ID: "metacubex-gfw-jsdelivr", Name: "MetaCubeX 海外加速名单（jsDelivr 加速）",
			URL:  "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/gfw.mrs",
			Note: "jsDelivr 国内 CDN 加速，下载更快（约 34 KiB）",
		},
		{
			ID: "metacubex-gfw-fastly", Name: "MetaCubeX 海外加速名单（Fastly CDN 加速）",
			URL:  "https://fastly.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/gfw.mrs",
			Note: "Fastly 线路加速，主 CDN 波动时更稳",
		},
		{
			ID: "metacubex-gfw-github", Name: "MetaCubeX 海外加速名单（GitHub 官方）",
			URL:  "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/gfw.mrs",
			Note: "GitHub 官方源，更新最及时",
		},
	}
}

// GFWPresetByID returns a curated GFW domain preset by ID.
func GFWPresetByID(id string) (ChinaIPPreset, bool) {
	id = strings.TrimSpace(id)
	for _, p := range GFWPresets() {
		if p.ID == id {
			return p, true
		}
	}
	return ChinaIPPreset{}, false
}

// GFWPresetIDForURL returns the GFW domain preset ID matching raw URL, or "".
func GFWPresetIDForURL(raw string) string {
	raw = strings.TrimSpace(raw)
	for _, p := range GFWPresets() {
		if p.URL == raw {
			return p.ID
		}
	}
	return ""
}

// CustomRuleSetPreset describes one curated, lightweight scene .mrs ruleset
// that can be enabled with a dedicated exit policy (direct/proxy/region/chain/node).
type CustomRuleSetPreset struct {
	ID            string `json:"id"`
	Name          string `json:"name"`
	Behavior      string `json:"behavior"` // domain | ipcidr
	Path          string `json:"path"`     // relative path in MetaCubeX/meta-rules-dat@meta
	DefaultAction string `json:"default_action"`
	SizeHint      string `json:"size_hint"`
	Desc          string `json:"desc"`
}

// CustomRuleSetPresets returns the 8 curated lightweight scene .mrs presets.
func CustomRuleSetPresets() []CustomRuleSetPreset {
	return []CustomRuleSetPreset{
		{
			ID: "ai", Name: "AI 服务", Behavior: "domain",
			Path: "geo/geosite/category-ai-!cn.mrs", DefaultAction: "proxy",
			SizeHint: "约 2.5 KiB", Desc: "ChatGPT、Claude、Gemini、Perplexity 等，适合单独指定美国/日本出口",
		},
		{
			ID: "tiktok", Name: "TikTok", Behavior: "domain",
			Path: "geo/geosite/tiktok.mrs", DefaultAction: "proxy",
			SizeHint: "约 0.5 KiB", Desc: "TikTok 国际版，适合指定特定国家出口或双跳住宅代理链",
		},
		{
			ID: "netflix", Name: "Netflix", Behavior: "domain",
			Path: "geo/geosite/netflix.mrs", DefaultAction: "proxy",
			SizeHint: "约 0.3 KiB", Desc: "Netflix 流媒体，适合固定到解锁节点或地区",
		},
		{
			ID: "disney", Name: "Disney+", Behavior: "domain",
			Path: "geo/geosite/disney.mrs", DefaultAction: "proxy",
			SizeHint: "约 2.5 KiB", Desc: "Disney+ 流媒体，适合单独指定解锁地区",
		},
		{
			ID: "youtube", Name: "YouTube", Behavior: "domain",
			Path: "geo/geosite/youtube.mrs", DefaultAction: "proxy",
			SizeHint: "约 1.4 KiB", Desc: "YouTube 视频与音乐，可指定高速低延迟地区或去广告地区",
		},
		{
			ID: "telegram", Name: "Telegram", Behavior: "domain",
			Path: "geo/geosite/telegram.mrs", DefaultAction: "proxy",
			SizeHint: "约 0.3 KiB", Desc: "Telegram 域名与网页服务，可单独指定稳定出口",
		},
		{
			ID: "paypal", Name: "PayPal", Behavior: "domain",
			Path: "geo/geosite/paypal.mrs", DefaultAction: "proxy",
			SizeHint: "约 2.6 KiB", Desc: "PayPal 国际支付风控敏感，建议固定单一节点或直连",
		},
		{
			ID: "scholar", Name: "学术研究", Behavior: "domain",
			Path: "geo/geosite/category-scholar-!cn.mrs", DefaultAction: "proxy",
			SizeHint: "约 4.8 KiB", Desc: "Google Scholar、IEEE、arXiv、Springer 等海外学术站点",
		},
	}
}

// CustomRuleSetPresetByID looks up a curated scene ruleset preset by ID.
func CustomRuleSetPresetByID(id string) (CustomRuleSetPreset, bool) {
	id = strings.TrimSpace(id)
	for _, p := range CustomRuleSetPresets() {
		if p.ID == id {
			return p, true
		}
	}
	return CustomRuleSetPreset{}, false
}

// CustomRuleSetMirrorURL builds the MetaCubeX meta-rules-dat URL for a mirror
// ("jsdelivr" | "fastly" | "github").
func CustomRuleSetMirrorURL(relPath, mirror string) string {
	relPath = strings.TrimPrefix(strings.TrimSpace(relPath), "/")
	switch strings.ToLower(strings.TrimSpace(mirror)) {
	case "fastly":
		return "https://fastly.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/" + relPath
	case "github":
		return "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/" + relPath
	default:
		return "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/" + relPath
	}
}

// CustomRuleSetMirrorOrder returns mirror preference order starting with primary.
func CustomRuleSetMirrorOrder(primary string) []string {
	all := []string{"jsdelivr", "fastly", "github"}
	primary = strings.ToLower(strings.TrimSpace(primary))
	out := make([]string, 0, len(all))
	for _, m := range all {
		if m == primary {
			out = append(out, m)
		}
	}
	for _, m := range all {
		if m != primary {
			out = append(out, m)
		}
	}
	return out
}

// CustomRuleSetStatus is one installed scene / custom .mrs rule set's view.
type CustomRuleSetStatus struct {
	ID            string `json:"id"`
	Name          string `json:"name"`
	Behavior      string `json:"behavior"`
	PresetID      string `json:"preset_id,omitempty"`
	URL           string `json:"url,omitempty"`
	Action        string `json:"action"`
	Enabled       bool   `json:"enabled"`
	Exists        bool   `json:"exists"`
	Size          int64  `json:"size"`
	SHA256        string `json:"sha256,omitempty"`
	ModTime       string `json:"mod_time,omitempty"`
	RulesCount    int    `json:"rules_count"`
	LoadedRules   *int   `json:"loaded_rules,omitempty"`
	CurrentOutlet string `json:"current_outlet,omitempty"`
	LastError     string `json:"last_error,omitempty"`
}

// CustomRuleSetsView is the GET /api/v1/rules/custom response.
type CustomRuleSetsView struct {
	MaxItems         int                   `json:"max_items"`
	Mirror           string                `json:"mirror"`
	Items            []CustomRuleSetStatus `json:"items"`
	Presets          []CustomRuleSetPreset `json:"presets"`
	PluginFreeBytes  int64                 `json:"plugin_free_bytes,omitempty"`
	PluginFloorBytes int64                 `json:"plugin_floor_bytes,omitempty"`
}

// CustomRuleSetAddRequest is POST /api/v1/rules/custom.
type CustomRuleSetAddRequest struct {
	Action   string   `json:"action,omitempty"` // "" | "add" | "batch_presets" | "refresh_all"
	ID       string   `json:"id,omitempty"`
	Name     string   `json:"name,omitempty"`
	Behavior string   `json:"behavior,omitempty"` // domain | ipcidr
	PresetID string   `json:"preset_id,omitempty"`
	Presets  []string `json:"presets,omitempty"`
	Mirror   string   `json:"mirror,omitempty"`
	URL      string   `json:"url,omitempty"`
	Exit     string   `json:"exit,omitempty"`
	Enabled  *bool    `json:"enabled,omitempty"`
	Data     []byte   `json:"-"`
}

// CustomRuleSetPatch is PATCH /api/v1/rules/custom/{id}.
type CustomRuleSetPatch struct {
	Name    *string `json:"name,omitempty"`
	Exit    *string `json:"exit,omitempty"`
	URL     *string `json:"url,omitempty"`
	Enabled *bool   `json:"enabled,omitempty"`
	Refresh bool    `json:"refresh,omitempty"`
	Data    []byte  `json:"-"`
}

// ChinaIPStatus is the GET /api/v1/rules/china-ip view.
type ChinaIPStatus struct {
	Path             string          `json:"path"`
	Exists           bool            `json:"exists"`
	Size             int64           `json:"size"`
	SHA256           string          `json:"sha256,omitempty"`
	ModTime          string          `json:"mod_time,omitempty"`
	RulesCount       int             `json:"rules_count"`
	LoadedRules      *int            `json:"loaded_rules,omitempty"`
	Backup           *ChinaIPBackup  `json:"backup,omitempty"`
	RuntimePath      string          `json:"runtime_path,omitempty"`
	RuntimeReady     bool            `json:"runtime_ready"`
	PluginFreeBytes  int64           `json:"plugin_free_bytes,omitempty"`
	PluginFloorBytes int64           `json:"plugin_floor_bytes,omitempty"`
	Presets          []ChinaIPPreset `json:"presets"`
	AutoUpdate       bool            `json:"auto_update"`
	PresetID         string          `json:"preset_id,omitempty"`
	IntervalHours    int             `json:"interval_hours,omitempty"`
	LastCheck        string          `json:"last_check,omitempty"`
	NextCheck        string          `json:"next_check,omitempty"`
	LastError        string          `json:"last_error,omitempty"`
}

// ChinaIPRequest is the POST /api/v1/rules/china-ip body (or multipart form
// equivalent for preview uploads).
type ChinaIPRequest struct {
	Action        string `json:"action"`
	URL           string `json:"url,omitempty"`
	SHA256        string `json:"sha256,omitempty"`
	Confirm       string `json:"confirm,omitempty"`
	Reason        string `json:"reason,omitempty"`
	AutoUpdate    *bool  `json:"auto_update,omitempty"`
	PresetID      string `json:"preset_id,omitempty"`
	IntervalHours int    `json:"interval_hours,omitempty"`
	Data          []byte `json:"-"`
}

// ChinaIPPreview is the one-shot preview result bound to SHA-256.
type ChinaIPPreview struct {
	Confirm          string `json:"confirm"`
	ExpiresAt        string `json:"expires_at"`
	Source           string `json:"source,omitempty"`
	SHA256           string `json:"sha256"`
	Size             int64  `json:"size"`
	PluginFreeBytes  int64  `json:"plugin_free_bytes,omitempty"`
	PluginFloorBytes int64  `json:"plugin_floor_bytes,omitempty"`
	CurrentSHA256    string `json:"current_sha256,omitempty"`
	CurrentSize      int64  `json:"current_size,omitempty"`
}

// ChinaIPApplyResult is returned after update, apply or rollback.
type ChinaIPApplyResult struct {
	OK        bool          `json:"ok"`
	Unchanged bool          `json:"unchanged,omitempty"`
	Status    ChinaIPStatus `json:"status"`
}

func (s *Server) handleChinaIPStatus(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.be.ChinaIPRulesStatus())
}

func (s *Server) handleChinaDomainStatus(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.be.ChinaDomainRulesStatus())
}

func (s *Server) handleGFWStatus(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.be.GFWRulesStatus())
}

func (s *Server) handleCustomRuleSets(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.be.CustomRuleSets())
}

func readMultipartMRS(w http.ResponseWriter, r *http.Request) ([]byte, bool) {
	r.Body = http.MaxBytesReader(w, r.Body, MaxChinaIPRuleBytes+(128<<10))
	if err := r.ParseMultipartForm(5 << 20); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_upload", err.Error())
		return nil, false
	}
	hdr := (*multipart.FileHeader)(nil)
	if files, ok := r.MultipartForm.File["file"]; ok && len(files) > 0 {
		hdr = files[0]
	} else if files, ok := r.MultipartForm.File["package"]; ok && len(files) > 0 {
		hdr = files[0]
	}
	if hdr == nil {
		return nil, true
	}
	if !strings.HasSuffix(strings.ToLower(hdr.Filename), ".mrs") {
		writeError(w, http.StatusBadRequest, "invalid_rules", "规则库文件必须为 .mrs")
		return nil, false
	}
	f, err := hdr.Open()
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_upload", err.Error())
		return nil, false
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, MaxChinaIPRuleBytes+1))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_upload", err.Error())
		return nil, false
	}
	if int64(len(data)) > MaxChinaIPRuleBytes {
		writeError(w, http.StatusBadRequest, "rules_rejected", "规则库超过 4 MiB 限制")
		return nil, false
	}
	return data, true
}

func (s *Server) handleCustomRuleSetAdd(w http.ResponseWriter, r *http.Request) {
	var req CustomRuleSetAddRequest
	if strings.HasPrefix(strings.ToLower(r.Header.Get("Content-Type")), "multipart/form-data") {
		data, ok := readMultipartMRS(w, r)
		if !ok {
			return
		}
		req = CustomRuleSetAddRequest{
			Action:   "add",
			ID:       strings.TrimSpace(r.FormValue("id")),
			Name:     strings.TrimSpace(r.FormValue("name")),
			Behavior: strings.TrimSpace(r.FormValue("behavior")),
			URL:      strings.TrimSpace(r.FormValue("url")),
			Exit:     strings.TrimSpace(r.FormValue("exit")),
			Data:     data,
		}
	} else if !decodeJSON(w, r, &req, 16<<10) {
		return
	}
	view, err := s.be.AddCustomRuleSet(r.Context(), req)
	if err != nil {
		writeError(w, http.StatusConflict, "rules_rejected", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, view)
}

func (s *Server) handleCustomRuleSetPatch(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		writeError(w, http.StatusBadRequest, "invalid_id", "缺少规则库标识")
		return
	}
	var patch CustomRuleSetPatch
	if strings.HasPrefix(strings.ToLower(r.Header.Get("Content-Type")), "multipart/form-data") {
		data, ok := readMultipartMRS(w, r)
		if !ok {
			return
		}
		patch.Data = data
		if v := strings.TrimSpace(r.FormValue("name")); v != "" {
			patch.Name = &v
		}
		if v := strings.TrimSpace(r.FormValue("exit")); v != "" {
			patch.Exit = &v
		}
	} else if !decodeJSON(w, r, &patch, 16<<10) {
		return
	}
	view, err := s.be.UpdateCustomRuleSet(r.Context(), id, patch)
	if err != nil {
		writeError(w, http.StatusConflict, "rules_rejected", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, view)
}

func (s *Server) handleCustomRuleSetDelete(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		writeError(w, http.StatusBadRequest, "invalid_id", "缺少规则库标识")
		return
	}
	view, err := s.be.DeleteCustomRuleSet(r.Context(), id)
	if err != nil {
		writeError(w, http.StatusConflict, "rules_rejected", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, view)
}

type ruleSetOps struct {
	preview  func(context.Context, ChinaIPRequest) (ChinaIPPreview, error)
	update   func(context.Context, ChinaIPRequest) (ChinaIPApplyResult, error)
	apply    func(context.Context, string) (ChinaIPApplyResult, error)
	rollback func(context.Context, string) (ChinaIPApplyResult, error)
	settings func(context.Context, ChinaIPRequest) (ChinaIPStatus, error)
}

func (s *Server) handleChinaIPAction(w http.ResponseWriter, r *http.Request) {
	s.handleRuleSetAction(w, r, ruleSetOps{
		preview:  s.be.PreviewChinaIPRules,
		update:   s.be.UpdateChinaIPRules,
		apply:    s.be.ApplyChinaIPRules,
		rollback: s.be.RollbackChinaIPRules,
		settings: s.be.UpdateChinaIPSettings,
	})
}

func (s *Server) handleChinaDomainAction(w http.ResponseWriter, r *http.Request) {
	s.handleRuleSetAction(w, r, ruleSetOps{
		preview:  s.be.PreviewChinaDomainRules,
		update:   s.be.UpdateChinaDomainRules,
		apply:    s.be.ApplyChinaDomainRules,
		rollback: s.be.RollbackChinaDomainRules,
		settings: s.be.UpdateChinaDomainSettings,
	})
}

func (s *Server) handleGFWAction(w http.ResponseWriter, r *http.Request) {
	s.handleRuleSetAction(w, r, ruleSetOps{
		preview:  s.be.PreviewGFWRules,
		update:   s.be.UpdateGFWRules,
		apply:    s.be.ApplyGFWRules,
		rollback: s.be.RollbackGFWRules,
		settings: s.be.UpdateGFWSettings,
	})
}

func (s *Server) handleRuleSetAction(w http.ResponseWriter, r *http.Request, ops ruleSetOps) {
	if strings.HasPrefix(strings.ToLower(r.Header.Get("Content-Type")), "multipart/form-data") {
		r.Body = http.MaxBytesReader(w, r.Body, MaxChinaIPRuleBytes+(128<<10))
		if err := r.ParseMultipartForm(5 << 20); err != nil {
			writeError(w, http.StatusBadRequest, "invalid_upload", err.Error())
			return
		}
		req := ChinaIPRequest{
			Action: "preview",
			URL:    strings.TrimSpace(r.FormValue("url")),
			SHA256: strings.TrimSpace(r.FormValue("sha256")),
		}
		hdr := (*multipart.FileHeader)(nil)
		if files, ok := r.MultipartForm.File["file"]; ok && len(files) > 0 {
			hdr = files[0]
		} else if files, ok := r.MultipartForm.File["package"]; ok && len(files) > 0 {
			hdr = files[0]
		}
		if hdr != nil {
			if !strings.HasSuffix(strings.ToLower(hdr.Filename), ".mrs") {
				writeError(w, http.StatusBadRequest, "invalid_rules", "规则库文件必须为 .mrs")
				return
			}
			f, err := hdr.Open()
			if err != nil {
				writeError(w, http.StatusBadRequest, "invalid_upload", err.Error())
				return
			}
			defer f.Close()
			data, err := io.ReadAll(io.LimitReader(f, MaxChinaIPRuleBytes+1))
			if err != nil {
				writeError(w, http.StatusBadRequest, "invalid_upload", err.Error())
				return
			}
			if int64(len(data)) > MaxChinaIPRuleBytes {
				writeError(w, http.StatusBadRequest, "rules_rejected", "规则库超过 4 MiB 限制")
				return
			}
			req.Data = data
		}
		preview, err := ops.preview(r.Context(), req)
		if err != nil {
			writeError(w, http.StatusConflict, "rules_rejected", err.Error())
			return
		}
		writeJSON(w, http.StatusOK, preview)
		return
	}
	var req ChinaIPRequest
	if !decodeJSON(w, r, &req, 16<<10) {
		return
	}
	switch req.Action {
	case "preview":
		preview, err := ops.preview(r.Context(), req)
		if err != nil {
			writeError(w, http.StatusConflict, "rules_rejected", err.Error())
			return
		}
		writeJSON(w, http.StatusOK, preview)
	case "update":
		res, err := ops.update(r.Context(), req)
		if err != nil {
			writeError(w, http.StatusConflict, "rules_rejected", err.Error())
			return
		}
		writeJSON(w, http.StatusOK, res)
	case "apply":
		res, err := ops.apply(r.Context(), req.Confirm)
		if err != nil {
			writeError(w, http.StatusConflict, "rules_rejected", err.Error())
			return
		}
		writeJSON(w, http.StatusOK, res)
	case "rollback":
		res, err := ops.rollback(r.Context(), req.Reason)
		if err != nil {
			writeError(w, http.StatusConflict, "rules_rejected", err.Error())
			return
		}
		writeJSON(w, http.StatusOK, res)
	case "settings":
		st, err := ops.settings(r.Context(), req)
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid_settings", err.Error())
			return
		}
		writeJSON(w, http.StatusOK, st)
	case "":
		writeError(w, http.StatusBadRequest, "invalid_action", "缺少 action")
	default:
		writeError(w, http.StatusBadRequest, "invalid_action", errors.New("未知规则库操作").Error())
	}
}
