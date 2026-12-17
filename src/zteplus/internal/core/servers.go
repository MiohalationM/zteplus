package core

import (
	"io"
	"net/netip"
	"os"
	"slices"
	"strings"
)

const (
	// maxProxyServerBypassRules bounds the number of auto-DIRECT subscription
	// proxy server rules emitted into core.yaml so huge providers stay lean.
	maxProxyServerBypassRules = 512
	maxProxyProviderReadBytes = 4 << 20
)

var nonRoutableProxyPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("100::/64"),
}

// ExtractProxyServerRules reads active subscription provider YAML files,
// extracts every valid public proxy server hostname or IP, deduplicates and
// sorts them deterministically (capped at 512 entries), and formats Clash
// DIRECT bypass rules so local VPN clients on LAN never double-proxy through
// the router's own subscription nodes.
func ExtractProxyServerRules(paths []string) []string {
	var rawServers []string
	for _, p := range paths {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		data, err := readBoundedFile(p, maxProxyProviderReadBytes)
		if err != nil || len(data) == 0 {
			continue
		}
		rawServers = append(rawServers, extractProxyServersFromYAML(data)...)
	}
	return buildProxyServerBypassRules(rawServers)
}

func readBoundedFile(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() == 0 {
		return nil, os.ErrNotExist
	}
	return io.ReadAll(io.LimitReader(f, limit))
}

func buildProxyServerBypassRules(candidates []string) []string {
	if len(candidates) == 0 {
		return nil
	}
	domainSet := make(map[string]struct{})
	v4Set := make(map[netip.Addr]struct{})
	v6Set := make(map[netip.Addr]struct{})

	for _, raw := range candidates {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		if len(s) >= 2 && s[0] == '[' && s[len(s)-1] == ']' {
			s = s[1 : len(s)-1]
		}
		if addr, err := netip.ParseAddr(s); err == nil {
			addr = addr.Unmap()
			if !isPublicProxyServerIP(addr) {
				continue
			}
			if addr.Is4() {
				v4Set[addr] = struct{}{}
			} else {
				v6Set[addr] = struct{}{}
			}
			continue
		}
		if host, ok := normalizeProxyServerHost(s); ok {
			domainSet[host] = struct{}{}
		}
	}

	domains := make([]string, 0, len(domainSet))
	for d := range domainSet {
		domains = append(domains, d)
	}
	slices.Sort(domains)

	v4s := make([]netip.Addr, 0, len(v4Set))
	for a := range v4Set {
		v4s = append(v4s, a)
	}
	slices.SortFunc(v4s, netip.Addr.Compare)

	v6s := make([]netip.Addr, 0, len(v6Set))
	for a := range v6Set {
		v6s = append(v6s, a)
	}
	slices.SortFunc(v6s, netip.Addr.Compare)

	total := len(domains) + len(v4s) + len(v6s)
	if total == 0 {
		return nil
	}
	if total > maxProxyServerBypassRules {
		total = maxProxyServerBypassRules
	}
	out := make([]string, 0, total)
	for _, d := range domains {
		if len(out) >= maxProxyServerBypassRules {
			return out
		}
		out = append(out, "DOMAIN,"+d+",DIRECT")
	}
	for _, a := range v4s {
		if len(out) >= maxProxyServerBypassRules {
			return out
		}
		out = append(out, "IP-CIDR,"+a.String()+"/32,DIRECT,no-resolve")
	}
	for _, a := range v6s {
		if len(out) >= maxProxyServerBypassRules {
			return out
		}
		out = append(out, "IP-CIDR6,"+a.String()+"/128,DIRECT,no-resolve")
	}
	return out
}

func isPublicProxyServerIP(addr netip.Addr) bool {
	if !addr.IsValid() || addr.Zone() != "" ||
		addr.IsUnspecified() || addr.IsLoopback() || addr.IsPrivate() ||
		addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() ||
		addr.IsMulticast() || addr.IsInterfaceLocalMulticast() ||
		!addr.IsGlobalUnicast() {
		return false
	}
	for _, pfx := range nonRoutableProxyPrefixes {
		if pfx.Contains(addr) {
			return false
		}
	}
	return true
}

func normalizeProxyServerHost(raw string) (string, bool) {
	host := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(raw), "."))
	if host == "" || len(host) > 253 || !strings.Contains(host, ".") {
		return "", false
	}
	if strings.ContainsAny(host, " \t\r\n:/,\\\"'{}[]") {
		return "", false
	}
	labels := strings.Split(host, ".")
	for _, label := range labels {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return "", false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-') {
				return "", false
			}
		}
	}
	// Reject numeric-only TLD (catches malformed IPv4 literals like 1.2.3.999).
	tld := labels[len(labels)-1]
	allDigits := true
	for i := 0; i < len(tld); i++ {
		if tld[i] < '0' || tld[i] > '9' {
			allDigits = false
			break
		}
	}
	if allDigits {
		return "", false
	}
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return "", false
	}
	for _, local := range LocalDomains() {
		if host == local || strings.HasSuffix(host, "."+local) {
			return "", false
		}
	}
	return host, true
}

// extractProxyServersFromYAML extracts proxy `server` values from a Clash
// proxy-provider YAML document using a stdlib-only parser. It supports both
// inline flow mappings (`- { name: ..., server: ... }`) and multi-line block
// mappings (`- name: ...\n  server: ...`), respecting quotes, comments, and
// nesting depth so nested keys (e.g. ws-opts.headers) or unrelated sections
// are never misread.
func extractProxyServersFromYAML(data []byte) []string {
	var out []string
	lines := strings.Split(string(data), "\n")
	inProxies := false
	sawTopSection := false
	listDashIndent := -1
	itemKeyIndent := -1

	for _, rawLine := range lines {
		line := strings.TrimRight(rawLine, "\r")
		trim := strings.TrimSpace(line)
		if trim == "" || strings.HasPrefix(trim, "#") {
			continue
		}
		indent := countLeadingIndent(line)

		if indent == 0 {
			if strings.HasPrefix(trim, "-") && (len(trim) == 1 || trim[1] == ' ' || trim[1] == '\t') {
				if !sawTopSection {
					// Top-level bare proxy list (provider file without a `proxies:` header).
					inProxies = true
					listDashIndent = 0
				}
			} else {
				sawTopSection = true
				k, v, ok := splitYAMLKeyValue(trim)
				if ok && k == "proxies" {
					inProxies = true
					listDashIndent = -1
					itemKeyIndent = -1
					val := strings.TrimSpace(stripYAMLComment(v))
					if strings.HasPrefix(val, "[") {
						out = append(out, extractFlowSeqServers(val)...)
						inProxies = false
					}
					continue
				}
				inProxies = false
				listDashIndent = -1
				itemKeyIndent = -1
				continue
			}
		}

		if !inProxies {
			continue
		}

		isDash := strings.HasPrefix(trim, "-") && (len(trim) == 1 || trim[1] == ' ' || trim[1] == '\t')
		if isDash && (listDashIndent == -1 || indent == listDashIndent) {
			listDashIndent = indent
			itemKeyIndent = -1
			afterDash := line[indent+1:]
			rest := strings.TrimSpace(afterDash)
			if rest == "" || strings.HasPrefix(rest, "#") {
				continue
			}
			if strings.HasPrefix(rest, "{") {
				if srv, ok := extractFlowMapServer(rest); ok {
					out = append(out, srv)
				}
				continue
			}
			// Block mapping starting on the same line as `- `: key indent equals
			// the column where the first key begins.
			itemKeyIndent = indent + 1 + countLeadingIndent(afterDash)
			if k, v, ok := splitYAMLKeyValue(rest); ok && k == "server" {
				if srv := cleanProxyYAMLScalar(v); srv != "" {
					out = append(out, srv)
				}
			}
			continue
		}

		if listDashIndent >= 0 && indent <= listDashIndent {
			// Dedented past the list level (e.g. malformed or sibling section).
			continue
		}
		if itemKeyIndent == -1 && listDashIndent >= 0 && indent > listDashIndent {
			if strings.HasPrefix(trim, "{") {
				if srv, ok := extractFlowMapServer(trim); ok {
					out = append(out, srv)
				}
				continue
			}
			itemKeyIndent = indent
		}
		if itemKeyIndent >= 0 && indent == itemKeyIndent {
			if k, v, ok := splitYAMLKeyValue(trim); ok && k == "server" {
				if srv := cleanProxyYAMLScalar(v); srv != "" {
					out = append(out, srv)
				}
			}
		}
	}
	return out
}

func countLeadingIndent(line string) int {
	n := 0
	for n < len(line) && (line[n] == ' ' || line[n] == '\t') {
		n++
	}
	return n
}

func splitYAMLKeyValue(s string) (key, val string, ok bool) {
	var quote byte
	escaped := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if quote != 0 {
			if quote == '"' && c == '\\' && !escaped {
				escaped = true
				continue
			}
			if c == quote && !escaped {
				quote = 0
			}
			escaped = false
			continue
		}
		if c == '"' || c == '\'' {
			quote = c
			continue
		}
		if c == '#' && (i == 0 || s[i-1] == ' ' || s[i-1] == '\t') {
			return "", "", false
		}
		if c == ':' && (i+1 == len(s) || s[i+1] == ' ' || s[i+1] == '\t') {
			k := cleanProxyYAMLScalar(s[:i])
			return k, s[i+1:], k != ""
		}
	}
	return "", "", false
}

func stripYAMLComment(v string) string {
	var quote byte
	escaped := false
	for i := 0; i < len(v); i++ {
		c := v[i]
		if quote != 0 {
			if quote == '"' && c == '\\' && !escaped {
				escaped = true
				continue
			}
			if c == quote && !escaped {
				quote = 0
			}
			escaped = false
			continue
		}
		if c == '"' || c == '\'' {
			quote = c
			continue
		}
		if c == '#' && (i == 0 || v[i-1] == ' ' || v[i-1] == '\t') {
			return strings.TrimSpace(v[:i])
		}
	}
	return strings.TrimSpace(v)
}

func cleanProxyYAMLScalar(v string) string {
	v = strings.TrimSpace(v)
	if v == "" {
		return ""
	}
	if v[0] == '"' {
		var b strings.Builder
		escaped := false
		for i := 1; i < len(v); i++ {
			c := v[i]
			if escaped {
				b.WriteByte(c)
				escaped = false
				continue
			}
			if c == '\\' {
				escaped = true
				continue
			}
			if c == '"' {
				return strings.TrimSpace(b.String())
			}
			b.WriteByte(c)
		}
		return ""
	}
	if v[0] == '\'' {
		var b strings.Builder
		for i := 1; i < len(v); i++ {
			if v[i] == '\'' {
				if i+1 < len(v) && v[i+1] == '\'' {
					b.WriteByte('\'')
					i++
					continue
				}
				return strings.TrimSpace(b.String())
			}
			b.WriteByte(v[i])
		}
		return ""
	}
	return stripYAMLComment(v)
}

// extractFlowSeqServers extracts server values from an inline YAML sequence of
// proxy flow maps such as `proxies: [{name: a, server: 1.1.1.1}]`.
func extractFlowSeqServers(seq string) []string {
	var out []string
	depth := 0
	var quote byte
	escaped := false
	mapStart := -1
	for i := 0; i < len(seq); i++ {
		c := seq[i]
		if quote != 0 {
			if quote == '"' && c == '\\' && !escaped {
				escaped = true
				continue
			}
			if quote == '\'' && c == '\'' && i+1 < len(seq) && seq[i+1] == '\'' {
				i++
				continue
			}
			if c == quote && !escaped {
				quote = 0
			}
			escaped = false
			continue
		}
		switch c {
		case '"', '\'':
			quote = c
		case '[':
			depth++
		case ']':
			depth--
			if depth <= 0 {
				return out
			}
		case '{':
			if depth == 1 && mapStart < 0 {
				mapStart = i
			}
			depth++
		case '}':
			depth--
			if depth == 1 && mapStart >= 0 {
				if srv, ok := extractFlowMapServer(seq[mapStart : i+1]); ok {
					out = append(out, srv)
				}
				mapStart = -1
			}
		}
	}
	return out
}

// extractFlowMapServer finds the top-level `server` key inside a YAML flow
// mapping `{ ... }`, ignoring quoted strings, comments, and nested braces.
func extractFlowMapServer(s string) (string, bool) {
	start := strings.IndexByte(s, '{')
	if start < 0 {
		return "", false
	}
	depth := 0
	var quote byte
	escaped := false
	entryStart := start + 1

	processEntry := func(entry string) (string, bool) {
		k, v, ok := splitFlowKeyValue(entry)
		if !ok || k != "server" {
			return "", false
		}
		srv := cleanProxyYAMLScalar(v)
		return srv, srv != ""
	}

	for i := start; i < len(s); i++ {
		c := s[i]
		if quote != 0 {
			if quote == '"' && c == '\\' && !escaped {
				escaped = true
				continue
			}
			if quote == '\'' && c == '\'' && i+1 < len(s) && s[i+1] == '\'' {
				i++
				continue
			}
			if c == quote && !escaped {
				quote = 0
			}
			escaped = false
			continue
		}
		switch c {
		case '"', '\'':
			quote = c
		case '#':
			if i == start || s[i-1] == ' ' || s[i-1] == '\t' {
				return "", false
			}
		case '{', '[':
			depth++
		case '}':
			if depth == 1 {
				if srv, ok := processEntry(s[entryStart:i]); ok {
					return srv, true
				}
				return "", false
			}
			depth--
		case ']':
			depth--
		case ',':
			if depth == 1 {
				if srv, ok := processEntry(s[entryStart:i]); ok {
					return srv, true
				}
				entryStart = i + 1
			}
		}
	}
	return "", false
}

// splitFlowKeyValue splits `key: value` inside a flow mapping entry. Unlike
// block YAML, values inside flow maps may lack a space after `:` when quoted
// (e.g. `server:"1.2.3.4"`) or contain colons (IPv6 literals).
func splitFlowKeyValue(entry string) (key, val string, ok bool) {
	entry = strings.TrimSpace(entry)
	if entry == "" {
		return "", "", false
	}
	var quote byte
	escaped := false
	for i := 0; i < len(entry); i++ {
		c := entry[i]
		if quote != 0 {
			if quote == '"' && c == '\\' && !escaped {
				escaped = true
				continue
			}
			if quote == '\'' && c == '\'' && i+1 < len(entry) && entry[i+1] == '\'' {
				i++
				continue
			}
			if c == quote && !escaped {
				quote = 0
			}
			escaped = false
			continue
		}
		if c == '"' || c == '\'' {
			quote = c
			continue
		}
		if c == ':' {
			k := cleanProxyYAMLScalar(entry[:i])
			return k, entry[i+1:], k != ""
		}
	}
	return "", "", false
}
