package main

import (
	"bytes"
	"errors"
	"math"
	"slices"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

// Minimal zero-reflection RFC 8259 JSON parser & writer (no encoding/json,
// no reflect, no strconv float tables) to fit armv5 .xz <= 1.50 MiB.

type jVal struct {
	t byte // 'n','b','i','s','a','o'
	b bool
	i int64
	s string
	a []jVal
	o map[string]jVal
}

const maxJSONNodes = 8192

type jParse struct {
	strict bool
	d      []byte
	p      int
	nodes  int
}

func parseJSONObject(data []byte) (map[string]jVal, error) {
	return parseObject(data, false)
}
func parseObject(data []byte, strict bool) (map[string]jVal, error) {
	jp := jParse{d: data, strict: strict}
	v, err := jp.val(0)
	if err != nil {
		return nil, err
	}
	if v.t != 'o' {
		return nil, errors.New("expected JSON object")
	}
	jp.ws()
	if jp.p != len(jp.d) {
		return nil, errors.New("trailing JSON")
	}
	return v.o, nil
}

func (jp *jParse) ws() {
	for jp.p < len(jp.d) {
		c := jp.d[jp.p]
		if c != ' ' && c != '\t' && c != '\r' && c != '\n' {
			return
		}
		jp.p++
	}
}

func (jp *jParse) val(depth int) (jVal, error) {
	if depth > 16 || jp.strict && depth > 7 {
		return jVal{}, errors.New("JSON too deep")
	}
	jp.nodes++
	if jp.nodes > maxJSONNodes {
		return jVal{}, errors.New("JSON too many nodes")
	}
	jp.ws()
	if jp.p >= len(jp.d) {
		return jVal{}, errors.New("unexpected EOF")
	}
	switch jp.d[jp.p] {
	case '{':
		jp.p++
		o := make(map[string]jVal)
		jp.ws()
		if jp.p < len(jp.d) && jp.d[jp.p] == '}' {
			jp.p++
			return jVal{t: 'o', o: o}, nil
		}
		for {
			jp.ws()
			if jp.p >= len(jp.d) || jp.d[jp.p] != '"' {
				return jVal{}, errors.New("expected key")
			}
			k, err := jp.str()
			if err != nil {
				return jVal{}, err
			}
			if _, dup := o[k]; dup {
				return jVal{}, errSlotFormat
			}
			if jp.strict {
				if k == "" || strings.IndexFunc(k, func(r rune) bool { return r < '!' || r > '~' || r >= 'A' && r <= 'Z' }) >= 0 {
					return jVal{}, errSlotFormat
				}
			}
			jp.ws()
			if jp.p >= len(jp.d) || jp.d[jp.p] != ':' {
				return jVal{}, errors.New("expected ':'")
			}
			jp.p++
			v, err := jp.val(depth + 1)
			if err != nil {
				return jVal{}, err
			}
			o[k] = v
			jp.ws()
			if jp.p >= len(jp.d) {
				return jVal{}, errors.New("unterminated object")
			}
			c := jp.d[jp.p]
			jp.p++
			if c == '}' {
				return jVal{t: 'o', o: o}, nil
			}
			if c != ',' {
				return jVal{}, errors.New("expected ',' or '}'")
			}
		}
	case '[':
		jp.p++
		var a []jVal
		jp.ws()
		if jp.p < len(jp.d) && jp.d[jp.p] == ']' {
			jp.p++
			return jVal{t: 'a', a: a}, nil
		}
		for {
			v, err := jp.val(depth + 1)
			if err != nil {
				return jVal{}, err
			}
			a = append(a, v)
			jp.ws()
			if jp.p >= len(jp.d) {
				return jVal{}, errors.New("unterminated array")
			}
			c := jp.d[jp.p]
			jp.p++
			if c == ']' {
				return jVal{t: 'a', a: a}, nil
			}
			if c != ',' {
				return jVal{}, errors.New("expected ',' or ']'")
			}
		}
	case '"':
		s, err := jp.str()
		if jp.strict && strings.ContainsAny(s, "\x00\ufffd") {
			return jVal{}, errSlotFormat
		}
		return jVal{t: 's', s: s}, err
	case 't':
		if jp.p+4 <= len(jp.d) && string(jp.d[jp.p:jp.p+4]) == "true" {
			jp.p += 4
			return jVal{t: 'b', b: true}, nil
		}
		return jVal{}, errors.New("bad literal")
	case 'f':
		if jp.p+5 <= len(jp.d) && string(jp.d[jp.p:jp.p+5]) == "false" {
			jp.p += 5
			return jVal{t: 'b', b: false}, nil
		}
		return jVal{}, errors.New("bad literal")
	case 'n':
		if jp.strict {
			return jVal{}, errSlotFormat
		}
		if jp.p+4 <= len(jp.d) && string(jp.d[jp.p:jp.p+4]) == "null" {
			jp.p += 4
			return jVal{t: 'n'}, nil
		}
		return jVal{}, errors.New("bad literal")
	default:
		start := jp.p
		if jp.d[jp.p] == '-' {
			jp.p++
		}
		if jp.p >= len(jp.d) || jp.d[jp.p] < '0' || jp.d[jp.p] > '9' {
			return jVal{}, errors.New("bad number")
		}
		for jp.p < len(jp.d) && jp.d[jp.p] >= '0' && jp.d[jp.p] <= '9' {
			jp.p++
		}
		intPart := string(jp.d[start:jp.p])
		if jp.strict {
			digits := strings.TrimPrefix(intPart, "-")
			if len(digits) > 1 && digits[0] == '0' {
				return jVal{}, errSlotFormat
			}
		}
		if jp.p < len(jp.d) && jp.d[jp.p] == '.' {
			if jp.strict {
				return jVal{}, errSlotFormat
			}
			jp.p++
			for jp.p < len(jp.d) && jp.d[jp.p] >= '0' && jp.d[jp.p] <= '9' {
				jp.p++
			}
		}
		n, err := strconv.ParseInt(intPart, 10, 64)
		if err != nil {
			return jVal{}, err
		}
		return jVal{t: 'i', i: n}, nil
	}
}

func (jp *jParse) hex4() (rune, error) {
	if jp.p+4 > len(jp.d) {
		return 0, errors.New("bad \\u")
	}
	v, err := strconv.ParseUint(string(jp.d[jp.p:jp.p+4]), 16, 16)
	jp.p += 4
	return rune(v), err
}

func (jp *jParse) str() (string, error) {
	jp.p++ // '"'
	var out bytes.Buffer
	for jp.p < len(jp.d) {
		c := jp.d[jp.p]
		jp.p++
		if c == '"' {
			return out.String(), nil
		}
		if c < 0x20 {
			return "", errors.New("control char")
		}
		if c != '\\' {
			out.WriteByte(c)
			continue
		}
		if jp.p >= len(jp.d) {
			return "", errors.New("bad escape")
		}
		e := jp.d[jp.p]
		jp.p++
		switch e {
		case '"', '\\', '/':
			out.WriteByte(e)
		case 'b':
			out.WriteByte('\b')
		case 'f':
			out.WriteByte('\f')
		case 'n':
			out.WriteByte('\n')
		case 'r':
			out.WriteByte('\r')
		case 't':
			out.WriteByte('\t')
		case 'u':
			r1, err := jp.hex4()
			if err != nil {
				return "", err
			}
			if r1 >= 0xD800 && r1 <= 0xDBFF {
				if jp.p+6 <= len(jp.d) && jp.d[jp.p] == '\\' && jp.d[jp.p+1] == 'u' {
					saved := jp.p
					jp.p += 2
					if r2, err := jp.hex4(); err == nil && r2 >= 0xDC00 && r2 <= 0xDFFF {
						out.WriteRune(utf16.DecodeRune(r1, r2))
						continue
					}
					jp.p = saved
				}
				out.WriteRune(utf8.RuneError)
				continue
			}
			if r1 >= 0xDC00 && r1 <= 0xDFFF {
				out.WriteRune(utf8.RuneError)
				continue
			}
			out.WriteRune(r1)
		default:
			return "", errors.New("bad escape")
		}
	}
	return "", errors.New("unterminated string")
}

func jStr(o map[string]jVal, k string) (string, bool, error) {
	v, ok := o[k]
	if !ok || v.t == 'n' {
		return "", false, nil
	}
	if v.t != 's' {
		return "", false, errors.New("expected string for " + k)
	}
	return v.s, true, nil
}

func jBool(o map[string]jVal, k string) (bool, bool, error) {
	v, ok := o[k]
	if !ok || v.t == 'n' {
		return false, false, nil
	}
	if v.t != 'b' {
		return false, false, errors.New("expected bool for " + k)
	}
	return v.b, true, nil
}

func jInt(o map[string]jVal, k string) (int, bool, error) {
	v, ok := o[k]
	if !ok || v.t == 'n' {
		return 0, false, nil
	}
	if v.t != 'i' {
		return 0, false, errors.New("expected int for " + k)
	}
	if v.i < math.MinInt32 || v.i > math.MaxInt32 {
		return 0, false, errors.New("int out of 32-bit range for " + k)
	}
	return int(v.i), true, nil
}

type jsonW struct {
	b bytes.Buffer
	c bool
}

func (w *jsonW) sep() {
	if w.c {
		w.b.WriteByte(',')
	}
	w.c = true
}
func (w *jsonW) o() { w.sep(); w.b.WriteByte('{'); w.c = false }
func (w *jsonW) e() { w.b.WriteByte('}'); w.c = true }
func (w *jsonW) a() { w.sep(); w.b.WriteByte('['); w.c = false }
func (w *jsonW) z() { w.b.WriteByte(']'); w.c = true }
func (w *jsonW) k(s string) {
	w.s(s)
	w.b.WriteByte(':')
	w.c = false
}
func (w *jsonW) s(s string) {
	w.sep()
	w.b.WriteByte('"')
	for i := 0; i < len(s); {
		c := s[i]
		if c < 0x80 {
			switch c {
			case '"':
				w.b.WriteString(`\"`)
			case '\\':
				w.b.WriteString(`\\`)
			case '\n':
				w.b.WriteString(`\n`)
			case '\r':
				w.b.WriteString(`\r`)
			case '\t':
				w.b.WriteString(`\t`)
			default:
				if c < 0x20 {
					const h = "0123456789abcdef"
					w.b.WriteString(`\u00`)
					w.b.WriteByte(h[c>>4])
					w.b.WriteByte(h[c&15])
				} else {
					w.b.WriteByte(c)
				}
			}
			i++
			continue
		}
		r, size := utf8.DecodeRuneInString(s[i:])
		if r == utf8.RuneError && size == 1 {
			w.b.WriteString(`\ufffd`)
		} else {
			w.b.WriteString(s[i : i+size])
		}
		i += size
	}
	w.b.WriteByte('"')
}
func (w *jsonW) bv(k string, v bool) {
	w.k(k)
	if v {
		w.b.WriteString("true")
	} else {
		w.b.WriteString("false")
	}
	w.c = true
}
func (w *jsonW) sv(k, v string) { w.k(k); w.s(v) }
func (w *jsonW) uv(k string, v uint64) {
	w.k(k)
	w.b.WriteString(strconv.FormatUint(v, 10))
	w.c = true
}
func (w *jsonW) iv(k string, v int64) {
	w.k(k)
	w.b.WriteString(strconv.FormatInt(v, 10))
	w.c = true
}
func (w *jsonW) fv2(k string, hundredths uint64) {
	w.k(k)
	w.b.WriteString(strconv.FormatUint(hundredths/100, 10))
	w.b.WriteByte('.')
	rem := hundredths % 100
	w.b.WriteByte('0' + byte(rem/10))
	w.b.WriteByte('0' + byte(rem%10))
	w.c = true
}
func (w *jsonW) sl(k string, list []string) {
	w.k(k)
	w.a()
	for _, x := range list {
		w.s(x)
	}
	w.z()
}
func (w *jsonW) sm(k string, m map[string]string) {
	keys := make([]string, 0, len(m))
	for mk := range m {
		keys = append(keys, mk)
	}
	sortStrings(keys)
	w.k(k)
	w.o()
	for _, mk := range keys {
		w.sv(mk, m[mk])
	}
	w.e()
}
func (w *jsonW) splitDNS(k string, list []SplitDNSRule) {
	w.k(k)
	w.a()
	for _, r := range list {
		w.o()
		w.sv("domain", r.Domain)
		w.sv("upstream", r.Upstream)
		w.e()
	}
	w.z()
}
func (w *jsonW) wol(k string, list []WOLPreset) {
	w.k(k)
	w.a()
	for _, p := range list {
		w.o()
		w.sv("name", p.Name)
		w.sv("mac", p.MAC)
		w.e()
	}
	w.z()
}
func (w *jsonW) writeCfg(c Config, includeSecrets bool) {
	w.o()
	w.sv("listen_http", c.ListenHTTP)
	w.sv("listen_dns", c.ListenDNS)
	w.bv("dns_hijack", c.DNSHijack)
	w.bv("ipv6_dns_guard", c.IPv6DNSGuard)
	w.bv("adblock_enabled", c.AdblockEnabled)
	w.iv("adblock_refresh_hours", int64(c.AdblockRefreshHours))
	w.sv("upstream_preset", c.UpstreamPreset)
	w.sv("custom_upstream", c.CustomUpstream)
	w.sv("block_mode", c.BlockMode)
	w.bv("allow_udp_fallback", c.AllowUDPFallbk)
	w.iv("max_rules", int64(c.MaxRules))
	w.iv("cache_size", int64(c.CacheSize))
	w.sv("adblock_url", c.AdblockURL)
	w.sl("whitelist", c.Whitelist)
	w.sl("blacklist", c.Blacklist)
	w.sm("hosts", c.Hosts)
	w.splitDNS("split_dns", c.SplitDNS)
	w.sl("bypass_macs", c.BypassMACs)
	w.sl("paused_macs", c.PausedMACs)
	w.wol("wol_presets", c.WOLPresets)
	w.sv("lan_interface", c.LANInterface)
	if includeSecrets {
		if c.PasswordSalt != "" {
			w.sv("password_salt", c.PasswordSalt)
		}
		if c.PasswordHash != "" {
			w.sv("password_hash", c.PasswordHash)
		}
	} else {
		w.bv("password_set", c.PasswordHash != "" && c.PasswordSalt != "")
	}
	w.e()
}
func (w *jsonW) writeDP(dp DataplaneStatus) {
	w.o()
	w.bv("ipv4_hijack_active", dp.IPv4HijackActive)
	if dp.IPv4Error != "" {
		w.sv("ipv4_error", dp.IPv4Error)
	}
	w.bv("ipv6_guard_active", dp.IPv6GuardActive)
	w.sv("ipv6_guard_status", dp.IPv6GuardStatus)
	if dp.IPv6Error != "" {
		w.sv("ipv6_error", dp.IPv6Error)
	}
	w.bv("lite_guard_active", dp.LiteGuardActive)
	if dp.LiteGuardError != "" {
		w.sv("lite_guard_error", dp.LiteGuardError)
	}
	w.bv("paused_active", dp.PausedActive)
	w.iv("paused_count", int64(dp.PausedCount))
	if dp.PausedError != "" {
		w.sv("paused_error", dp.PausedError)
	}
	if dp.LastReconcile != "" {
		w.sv("last_reconcile", dp.LastReconcile)
	}
	w.e()
}
func (w *jsonW) writeTraffic(t TrafficSnapshot) {
	w.o()
	w.sv("iface", t.Iface)
	w.uv("rx_bps", t.RxBps)
	w.uv("tx_bps", t.TxBps)
	w.uv("daily_rx_bytes", t.DailyRxBytes)
	w.uv("daily_tx_bytes", t.DailyTxBytes)
	w.iv("conntrack", int64(t.Conntrack))
	w.iv("ffe_flows", int64(t.FFEFlows))
	w.iv("ffe_max", int64(t.FFEMax))
	w.e()
}
func (w *jsonW) writeUU(u UUPluginStatus) {
	w.o()
	w.bv("supported", u.Supported)
	w.bv("enabled", u.Enabled)
	w.bv("running", u.Running)
	if u.PID > 0 {
		w.iv("pid", int64(u.PID))
	}
	w.uv("rss_kb", u.RSSKB)
	if u.Note != "" {
		w.sv("note", u.Note)
	}
	w.e()
}

func marshalConfigFile(c Config) []byte {
	var w jsonW
	w.writeCfg(c, true)
	w.b.WriteByte('\n')
	return w.b.Bytes()
}

func applyConfigObj(cfg *Config, o map[string]jVal, sec bool) error {
	for k, v := range o {
		if v.t == 'n' {
			continue
		}
		switch k {
		case "dns_hijack", "ipv6_dns_guard", "adblock_enabled", "allow_udp_fallback":
			if v.t != 'b' {
				return errors.New("expected bool: " + k)
			}
			switch k {
			case "dns_hijack":
				cfg.DNSHijack = v.b
			case "ipv6_dns_guard":
				cfg.IPv6DNSGuard = v.b
			case "adblock_enabled":
				cfg.AdblockEnabled = v.b
			default:
				cfg.AllowUDPFallbk = v.b
			}
		case "max_rules", "cache_size", "adblock_refresh_hours":
			if v.t != 'i' {
				return errors.New("expected int: " + k)
			}
			if v.i < math.MinInt32 || v.i > math.MaxInt32 {
				return errors.New("int out of 32-bit range: " + k)
			}
			switch k[0] {
			case 'm':
				cfg.MaxRules = int(v.i)
			case 'c':
				cfg.CacheSize = int(v.i)
			default:
				cfg.AdblockRefreshHours = int(v.i)
			}
		case "upstream_preset", "custom_upstream", "block_mode", "adblock_url", "lan_interface", "listen_http", "listen_dns", "password_salt", "password_hash":
			if v.t != 's' {
				return errors.New("expected string: " + k)
			}
			switch k {
			case "upstream_preset":
				cfg.UpstreamPreset = v.s
			case "custom_upstream":
				cfg.CustomUpstream = v.s
			case "block_mode":
				cfg.BlockMode = v.s
			case "adblock_url":
				if len(v.s) > maxAdblockURL {
					return errors.New("adblock_url too long")
				}
				cfg.AdblockURL = v.s
			case "lan_interface":
				cfg.LANInterface = v.s
			case "listen_http":
				if sec {
					cfg.ListenHTTP = v.s
				}
			case "listen_dns":
				if sec {
					cfg.ListenDNS = v.s
				}
			case "password_salt":
				if sec {
					cfg.PasswordSalt = v.s
				}
			case "password_hash":
				if sec {
					cfg.PasswordHash = v.s
				}
			}
		case "whitelist", "blacklist", "bypass_macs", "paused_macs":
			limit := maxListEntries
			if k == "bypass_macs" || k == "paused_macs" {
				limit = maxBypassMACs
			}
			if v.t != 'a' || len(v.a) > limit {
				return errors.New("invalid " + k)
			}
			l := make([]string, len(v.a))
			for i, it := range v.a {
				if it.t != 's' {
					return errors.New(k + " must be strings")
				}
				l[i] = it.s
			}
			switch k {
			case "whitelist":
				cfg.Whitelist = l
			case "blacklist":
				cfg.Blacklist = l
			case "bypass_macs":
				cfg.BypassMACs = l
			default:
				cfg.PausedMACs = l
			}
		case "split_dns":
			if v.t != 'a' || len(v.a) > maxSplitDNSEntries {
				return errors.New("invalid split_dns")
			}
			list := make([]SplitDNSRule, len(v.a))
			for i, it := range v.a {
				if it.t != 'o' {
					return errors.New("invalid split_dns item")
				}
				dom, _, err := jStr(it.o, "domain")
				if err != nil {
					return err
				}
				up, _, err := jStr(it.o, "upstream")
				if err != nil {
					return err
				}
				list[i] = SplitDNSRule{Domain: dom, Upstream: up}
			}
			cfg.SplitDNS = list
		case "hosts":
			if v.t != 'o' || len(v.o) > maxHostEntries {
				return errors.New("invalid hosts")
			}
			m := make(map[string]string, len(v.o))
			for mk, mv := range v.o {
				if mv.t != 's' {
					return errors.New("hosts values must be strings")
				}
				m[mk] = mv.s
			}
			cfg.Hosts = m
		case "wol_presets":
			if v.t != 'a' || len(v.a) > maxWOLPresets {
				return errors.New("invalid wol_presets")
			}
			list := make([]WOLPreset, len(v.a))
			for i, it := range v.a {
				if it.t != 'o' {
					return errors.New("invalid wol_presets item")
				}
				nm, _, err := jStr(it.o, "name")
				if err != nil {
					return err
				}
				mc, _, err := jStr(it.o, "mac")
				if err != nil {
					return err
				}
				list[i] = WOLPreset{Name: nm, MAC: mc}
			}
			cfg.WOLPresets = list
		}
	}
	return nil
}

// sortStrings reuses slices.SortFunc (already linked via stdlib) to save binary size.
func sortStrings(a []string) {
	slices.SortFunc(a, strings.Compare)
}
