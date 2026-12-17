// Package core owns the Tier-1 proxy core lifecycle: verified xz extraction
// into tmpfs, Clash YAML generation, config validation, process isolation and
// the meow-rs / mihomo API normalisation layer.
package core

import (
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"zteplus/internal/model"
)

// CustomRuleSetSpec describes one user-enabled scene or custom .mrs rule set.
type CustomRuleSetSpec struct {
	ID       string // slug (a-z0-9-_), provider becomes "custom-"+ID
	Behavior string // "domain" | "ipcidr"
	Path     string // staged tmpfs path of the .mrs file
	Ready    bool   // test override so unit tests need not write files to disk
	Target   string // "DIRECT" | "PROXY" | "ZTEPLUS-R1..R4" | "ZTEPLUS-RS-<id>"
	Group    string // non-empty ("ZTEPLUS-RS-"+ID) when a select proxy-group is needed
}

// Spec is the complete input for one generated Clash configuration.
type Spec struct {
	Daily                bool
	Routing              model.Routing
	Core                 string // meow-rs | mihomo-lite
	Mode                 string // bypass | explicit | hybrid | tun_only
	MixedPort            int
	RedirPort            int
	APIPort              int
	FakeDNSPort          int
	DNSUpstream          string
	FakeIPCIDR           string
	TunName              string
	TunStack             string
	BindAddress          string
	AllowLAN             bool
	APISecret            string
	LogLevel             string
	Subscription         string   // file path of a proxy-provider YAML
	ProxyProviders       []string // optional override list of provider YAML paths for server extraction
	MultiSource          bool
	Chains               [4]bool
	AdsRules             string // file path of an .mrs domain ruleset
	AdsEnabled           bool
	ChinaIPRules         string              // file path of an .mrs mainland IP ruleset
	ChinaDomainRulesPath string              // file path of an .mrs mainland domain ruleset
	GFWRulesPath         string              // file path of an .mrs overseas GFW domain ruleset
	CustomRuleSets       []CustomRuleSetSpec // user-enabled scene / custom .mrs rulesets
	GeoIPPath            string              // Country.mmdb; empty skips GEOIP,CN and any download
	ResponseRule         bool
	ExtraRules           []string
	ExtraGroups          []string
	IPv6                 bool
	Scenes               Scenes // grey-zone service policy for smart routing

	// Provider readiness fields let tests declare in-memory rule artifacts
	// without writing files. Production relies on the on-disk check.
	SubscriptionReady     bool
	AdsRulesReady         bool
	ChinaIPRulesReady     bool
	ChinaDomainRulesReady bool
	GFWRulesReady         bool

	// Lightweight DNS optimiser wiring.  Every field is optional: leaving them
	// empty reproduces the pre-0.4.15 document byte for byte.
	DNSUpstreams     []string // enabled domestic upstreams; empty falls back to DNSUpstream
	DNSFallback      []string // overseas encrypted resolvers used through ?proxy=PROXY
	DNSAntiPollution bool
	DNSProxyDomains  []string // domains that must resolve through the overseas path
	DNSDirectDomains []string // domains that must resolve through the domestic path
	DNSStockFallback bool     // append the stock resolver to nameserver
}

// StockDNS adapts the legacy loopback default to the router's LAN listener.
func StockDNS(up, bind string) string {
	if ip := net.ParseIP(bind); up == "127.0.0.1:53" && ip.To4() != nil && ip.IsPrivate() {
		return net.JoinHostPort(bind, "53")
	}
	return up
}

// ValidateDNSUpstream enforces the runtime rule that meow-rs only accepts a
// compliant RFC1035 resolver, and production only points at the stock dnsmasq
// (loopback/private) or a validated encrypted endpoint (DoH / DoT).
// In meow-rs v0.31.1, encrypted entries use ?proxy=PROXY (and optional ?h3=...)
// before any #sni hostname fragment, while plaintext ip:port uses #PROXY.
func ValidateDNSUpstream(up string) error {
	up = strings.TrimSpace(up)
	if up == "" {
		return fmt.Errorf("core: dns upstream must not be empty")
	}
	if strings.ContainsAny(up, " \t\r\n") {
		return fmt.Errorf("core: invalid DNS upstream %q", up)
	}
	if strings.HasPrefix(up, "https://") {
		base, frag, hasFrag := strings.Cut(up, "#")
		if hasFrag {
			if validDialTag(frag) {
				return fmt.Errorf("core: invalid DoH upstream %q: '#%s' is TLS SNI in meow-rs; use '?proxy=%s'", up, frag, frag)
			}
			if !validSNI(frag) {
				return fmt.Errorf("core: invalid DoH SNI fragment in %q", up)
			}
		}
		if strings.HasSuffix(base, "?") || strings.Count(base, "?") > 1 {
			return fmt.Errorf("core: invalid DoH upstream %q", up)
		}
		u, err := url.Parse(base)
		if err != nil || u.Host == "" || u.User != nil || u.Fragment != "" {
			return fmt.Errorf("core: invalid DoH upstream %q", up)
		}
		if u.Path == "" || u.Path == "/" {
			return fmt.Errorf("core: invalid DoH upstream %q", up)
		}
		if p := u.Port(); p != "" {
			portNum, err := strconv.Atoi(p)
			if err != nil || portNum < 1 || portNum > 65535 {
				return fmt.Errorf("core: invalid DoH port in %q", up)
			}
		}
		if err := validateDNSQueryParams(u.RawQuery); err != nil {
			return fmt.Errorf("core: invalid DoH upstream %q: %w", up, err)
		}
		return nil
	}
	if strings.HasPrefix(up, "tls://") {
		base, frag, hasFrag := strings.Cut(up, "#")
		if hasFrag {
			if validDialTag(frag) {
				return fmt.Errorf("core: invalid DoT upstream %q: '#%s' is TLS SNI in meow-rs; use '?proxy=%s'", up, frag, frag)
			}
			if !validSNI(frag) {
				return fmt.Errorf("core: invalid DoT SNI fragment in %q", up)
			}
		}
		endpoint, rawQuery, hasQuery := strings.Cut(base, "?")
		if hasQuery {
			if rawQuery == "" {
				return fmt.Errorf("core: invalid DoT upstream %q", up)
			}
			if err := validateDNSQueryParams(rawQuery); err != nil {
				return fmt.Errorf("core: invalid DoT upstream %q: %w", up, err)
			}
		}
		rest := strings.TrimPrefix(endpoint, "tls://")
		if rest == "" || strings.ContainsAny(rest, "/?# \t\r\n") {
			return fmt.Errorf("core: invalid DoT upstream %q", up)
		}
		host, port, err := net.SplitHostPort(rest)
		if err != nil {
			host, port = rest, "853"
		}
		if host == "" {
			return fmt.Errorf("core: invalid DoT upstream %q", up)
		}
		portNum, err := strconv.Atoi(port)
		if err != nil || portNum < 1 || portNum > 65535 {
			return fmt.Errorf("core: invalid DoT port in %q", up)
		}
		return nil
	}
	if strings.Contains(up, "://") {
		return fmt.Errorf("core: unsupported DNS scheme in %q", up)
	}
	if strings.Contains(up, "?") {
		return fmt.Errorf("core: query parameters are only valid on encrypted DNS upstreams: %q", up)
	}
	base, tag, hasTag := strings.Cut(up, "#")
	if hasTag && !validDialTag(tag) {
		return fmt.Errorf("core: invalid dial tag in DNS upstream %q", up)
	}
	host, port, err := net.SplitHostPort(base)
	if err != nil {
		return fmt.Errorf("core: DNS upstream must be host:port or https DoH: %q", up)
	}
	portNum, err := strconv.Atoi(port)
	if err != nil {
		return fmt.Errorf("core: invalid DNS port in %q", up)
	}
	if portNum < 1 || portNum > 65535 {
		return fmt.Errorf("core: DNS port %d out of range 1..65535 in %q", portNum, up)
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return fmt.Errorf("core: DNS upstream host must be an IP address: %q", up)
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() {
		return nil
	}
	if !isPublicUnicastIP(ip) {
		return fmt.Errorf("core: invalid DNS upstream IP %q", up)
	}
	if portNum != 53 {
		return fmt.Errorf("core: public plaintext DNS %q must use port 53", up)
	}
	return nil
}

func isPublicUnicastIP(ip net.IP) bool {
	if ip == nil || ip.IsUnspecified() || ip.IsMulticast() || ip.IsLinkLocalMulticast() || ip.IsInterfaceLocalMulticast() || !ip.IsGlobalUnicast() {
		return false
	}
	if ip4 := ip.To4(); ip4 != nil && ip4.Equal(net.IPv4bcast) {
		return false
	}
	return true
}

// validateStockDNSUpstream keeps Spec.DNSUpstream (the router's stock fallback
// resolver) restricted to loopback/private/link-local ip:port or encrypted DoH/DoT.
func validateStockDNSUpstream(up string) error {
	if err := ValidateDNSUpstream(up); err != nil {
		return err
	}
	up = strings.TrimSpace(up)
	if strings.HasPrefix(up, "https://") || strings.HasPrefix(up, "tls://") {
		return nil
	}
	base, _, _ := strings.Cut(up, "#")
	host, _, err := net.SplitHostPort(base)
	if err != nil {
		return fmt.Errorf("core: invalid stock DNS upstream %q", up)
	}
	ip := net.ParseIP(host)
	if ip == nil || (!ip.IsLoopback() && !ip.IsPrivate() && !ip.IsLinkLocalUnicast()) {
		return fmt.Errorf("core: stock DNS upstream %q must be a local/private resolver or DoH/DoT", up)
	}
	return nil
}

// validateDNSQueryParams accepts only the meow-rs encrypted nameserver query
// parameters ('proxy' and 'h3') with validated values.
func validateDNSQueryParams(rawQuery string) error {
	if rawQuery == "" {
		return nil
	}
	parts := strings.Split(rawQuery, "&")
	seen := make(map[string]bool, len(parts))
	for _, part := range parts {
		k, v, ok := strings.Cut(part, "=")
		if !ok || k == "" || v == "" || seen[k] {
			return fmt.Errorf("invalid query parameter %q", part)
		}
		seen[k] = true
		switch k {
		case "proxy":
			if !validDialTag(v) {
				return fmt.Errorf("unsupported proxy tag %q", v)
			}
		case "h3":
			if v != "true" && v != "false" {
				return fmt.Errorf("invalid h3 value %q", v)
			}
		default:
			return fmt.Errorf("unsupported parameter %q", k)
		}
	}
	return nil
}

func validSNI(s string) bool {
	s = strings.ToLower(strings.TrimSuffix(s, "."))
	if s == "" || len(s) > 253 || !strings.Contains(s, ".") {
		return false
	}
	for _, label := range strings.Split(s, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, r := range label {
			if (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '-' {
				return false
			}
		}
	}
	return true
}

// isIPLiteral reports whether addr is a plaintext ip:port (no scheme).
func isIPLiteral(addr string) bool {
	if strings.Contains(addr, "://") {
		return false
	}
	host, _, err := net.SplitHostPort(addr)
	return err == nil && net.ParseIP(host) != nil
}

// splitDialTag separates a meow-rs "#PROXY" dial suffix from the endpoint.
func splitDialTag(up string) (base, tag string) {
	if i := strings.LastIndexByte(up, '#'); i >= 0 {
		return up[:i], up[i+1:]
	}
	return up, ""
}

func validDialTag(tag string) bool {
	switch tag {
	case "PROXY", "DIRECT", "REJECT", "COMPATIBLE", "PASS":
		return true
	}
	return false
}

// BuildConfig renders a Clash-compatible YAML document.  It deliberately uses a
// tiny purpose-built emitter instead of a general YAML dependency to keep the
// static ARM64 binary inside the 2.5 MiB xz budget.
func DeviceGroup(slot int) string { return "ZTEPLUS-D" + strconv.Itoa(slot) }

func RouteName(i int) string { return "ZTEPLUS-R" + strconv.Itoa(i+1) }

func CustomRuleProvider(id string) string { return "custom-" + id }

func CustomRuleGroup(id string) string { return "ZTEPLUS-RS-" + id }

func BuildConfig(s Spec) ([]byte, error) {
	s.DNSUpstream = StockDNS(s.DNSUpstream, s.BindAddress)
	if s.Core != "meow-rs" && s.Core != "mihomo-lite" {
		return nil, fmt.Errorf("core: unsupported driver %q", s.Core)
	}
	if s.Mode != "bypass" && s.Mode != "explicit" && s.Mode != "hybrid" && s.Mode != "tun_only" {
		return nil, fmt.Errorf("core: unsupported mode %q", s.Mode)
	}
	if err := validateStockDNSUpstream(s.DNSUpstream); err != nil {
		return nil, err
	}
	if s.TunStack == "" {
		s.TunStack = "system"
	}
	if !strings.EqualFold(s.TunStack, "system") {
		return nil, fmt.Errorf("core: tun.stack must be system, got %q (gVisor is forbidden)", s.TunStack)
	}
	if s.FakeIPCIDR == "" {
		s.FakeIPCIDR = "198.18.0.0/16"
	}
	if s.TunName == "" {
		s.TunName = "tun0"
	}
	if s.LogLevel == "" {
		s.LogLevel = "warning"
	}
	if s.APIPort == 0 {
		s.APIPort = 9090
	}
	if s.MixedPort == 0 {
		s.MixedPort = 7890
	}
	if s.FakeDNSPort == 0 {
		s.FakeDNSPort = 1053
	}
	if s.APISecret == "" {
		return nil, fmt.Errorf("core: API secret must not be empty")
	}
	// A provider block that points at a missing file makes meow-rs log a parse
	// failure on every reload; emit it only when the artifact really exists.
	hasSubscription := s.Subscription != "" && (s.SubscriptionReady || fileExists(s.Subscription))
	hasAds := s.AdsEnabled && s.AdsRules != "" && (s.AdsRulesReady || fileExists(s.AdsRules))
	smart := s.Daily && s.Routing == model.RoutingSmart
	hasChinaIP := smart && s.ChinaIPRules != "" && (s.ChinaIPRulesReady || nonEmptyFile(s.ChinaIPRules))
	hasChinaDomain := smart && s.ChinaDomainRulesPath != "" && (s.ChinaDomainRulesReady || nonEmptyFile(s.ChinaDomainRulesPath))
	hasGFW := s.Daily && s.Routing != model.RoutingGlobal && s.GFWRulesPath != "" && (s.GFWRulesReady || nonEmptyFile(s.GFWRulesPath))

	type activeCustomRS struct {
		provider string
		behavior string
		path     string
		target   string
		group    string
	}
	var customDomainRS, customIPRS, customAllRS []activeCustomRS
	if s.Daily {
		seenRS := make(map[string]bool, len(s.CustomRuleSets))
		for _, rs := range s.CustomRuleSets {
			id := strings.TrimSpace(rs.ID)
			if id == "" || seenRS[id] || rs.Path == "" || (!rs.Ready && !nonEmptyFile(rs.Path)) {
				continue
			}
			if rs.Behavior != "domain" && rs.Behavior != "ipcidr" {
				continue
			}
			target := strings.TrimSpace(rs.Target)
			group := strings.TrimSpace(rs.Group)
			if group != "" && (!hasSubscription || !s.MultiSource) {
				group = ""
				target = "PROXY"
			}
			if target == "" {
				target = "PROXY"
			}
			seenRS[id] = true
			entry := activeCustomRS{
				provider: CustomRuleProvider(id),
				behavior: rs.Behavior,
				path:     rs.Path,
				target:   target,
				group:    group,
			}
			customAllRS = append(customAllRS, entry)
			if rs.Behavior == "ipcidr" {
				customIPRS = append(customIPRS, entry)
			} else {
				customDomainRS = append(customDomainRS, entry)
			}
		}
	}

	providerPaths := s.ProxyProviders
	if len(providerPaths) == 0 && hasSubscription {
		if s.MultiSource {
			dir := filepath.Dir(s.Subscription)
			providerPaths = make([]string, 0, len(Sources))
			for _, src := range Sources {
				providerPaths = append(providerPaths, filepath.Join(dir, src.File))
			}
		} else {
			providerPaths = []string{s.Subscription}
		}
	}
	proxyServerRules := ExtractProxyServerRules(providerPaths)

	var b strings.Builder
	line := func(format string, args ...any) {
		b.WriteString(fmt.Sprintf(format, args...))
		b.WriteByte('\n')
	}
	q := yamlQuote
	line("mixed-port: %d", s.MixedPort)
	if s.Mode == "hybrid" || s.Mode == "tun_only" {
		line("redir-port: %d", s.RedirPort)
	}
	line("allow-lan: %t", s.AllowLAN)
	if s.BindAddress != "" {
		line("bind-address: %s", q(s.BindAddress))
	}
	line("mode: rule")
	line("log-level: %s", q(s.LogLevel))
	line("ipv6: %t", s.IPv6)
	line("external-controller: %s", q("127.0.0.1:"+strconv.Itoa(s.APIPort)))
	line("secret: %s", q(s.APISecret))
	line("find-process-mode: off")
	line("profile:")
	line("  store-selected: false")
	line("  store-fake-ip: false")
	line("dns:")
	line("  enable: true")
	line("  listen: %s", q("0.0.0.0:"+strconv.Itoa(s.FakeDNSPort)))
	if s.Core == "mihomo-lite" {
		line("  ipv6: %t", s.IPv6)
	}
	line("  enhanced-mode: fake-ip")
	line("  fake-ip-range: %s", q(s.FakeIPCIDR))
	line("  use-hosts: true")
	line("  respect-rules: true")
	// 4B8's stock resolver answers on the LAN address, but rejects loopback.
	bootstrap := s.DNSUpstream
	if strings.HasPrefix(bootstrap, "https://") || strings.HasPrefix(bootstrap, "tls://") {
		bootstrap = StockDNS("127.0.0.1:53", s.BindAddress)
	}
	// default-nameserver / proxy-server-nameserver must be pure IP literals:
	// a domain or a proxy tag here deadlocks startup because resolving the
	// resolver itself would need a working resolver.
	bootstraps := []string{bootstrap}
	domestic := normalizeUpstreams(s.DNSUpstreams, s.DNSUpstream)
	for _, up := range domestic {
		if isIPLiteral(up) && !slices.Contains(bootstraps, up) {
			bootstraps = append(bootstraps, up)
		}
	}
	line("  default-nameserver:")
	for _, b := range bootstraps {
		line("    - %s", q(b))
	}
	line("  proxy-server-nameserver:")
	for _, b := range bootstraps {
		line("    - %s", q(b))
	}
	line("  fake-ip-filter:")
	for _, f := range []string{"*.lan", "*.local", "*.localdomain", "*.home.arpa", "localhost.", "time.*", "ntp.*", "*.ntp.org", "192.168.*"} {
		line("    - %s", q(f))
	}
	nameservers := slices.Clone(domestic)
	if s.DNSStockFallback {
		stock := StockDNS(s.DNSUpstream, s.BindAddress)
		if !slices.Contains(nameservers, stock) {
			nameservers = append(nameservers, stock)
		}
	}
	if len(nameservers) == 0 {
		nameservers = []string{s.DNSUpstream}
	}
	// Anti-pollution: overseas encrypted resolvers only exist when a proxy
	// provider is present, because they are dialled through PROXY.
	rawFallback := normalizeUpstreams(s.DNSFallback, "")
	if !(s.DNSAntiPollution && len(rawFallback) > 0 && hasSubscription) {
		line("  nameserver:")
		for _, ns := range nameservers {
			line("    - %s", q(ns))
		}
	} else {
		overseas := make([]string, 0, len(rawFallback))
		for _, fb := range rawFallback {
			overseas = append(overseas, withProxyTag(fb))
		}
		line("  direct-nameserver:")
		for _, ns := range nameservers {
			line("    - %s", q(ns))
		}
		// Mode A (CN-whitelist / Global): overseas default nameserver gives 0%
		// domestic query leak while healthy, with domestic fallback so DNS
		// fails open instead of SERVFAIL if PROXY dies.
		// Mode B (Selective / before china-domain.mrs is installed): domestic
		// default nameserver with overseas bogon fallback plus explicit
		// nameserver-policy for GFW/custom/proxy domains.
		modeA := hasChinaDomain || s.Routing == model.RoutingGlobal
		if modeA {
			line("  nameserver:")
			for _, ov := range overseas {
				line("    - %s", q(ov))
			}
			line("  fallback:")
			for _, ns := range nameservers {
				line("    - %s", q(ns))
			}
			line("  fallback-filter:")
			// BE5100 deliberately ships no Country.mmdb, so GEOIP must stay off.
			line("    geoip: false")
			line("    ipcidr:")
			line("      - %s", q("0.0.0.0/8"))
		} else {
			line("  nameserver:")
			for _, ns := range nameservers {
				line("    - %s", q(ns))
			}
			line("  fallback:")
			for _, ov := range overseas {
				line("    - %s", q(ov))
			}
			line("  fallback-filter:")
			// BE5100 deliberately ships no Country.mmdb, so GEOIP must stay off.
			line("    geoip: false")
			line("    ipcidr:")
			for _, cidr := range []string{"0.0.0.0/8", "127.0.0.0/8", "240.0.0.0/4"} {
				line("      - %s", q(cidr))
			}
		}

		type policyEntry struct {
			key     string
			servers []string
		}
		var policies []policyEntry
		seenPolicy := make(map[string]bool)
		addPolicy := func(key string, servers []string) {
			if key == "" || len(servers) == 0 || seenPolicy[key] {
				return
			}
			seenPolicy[key] = true
			policies = append(policies, policyEntry{key: key, servers: servers})
		}

		// Strict YAML priority order (deduplicated so YAML never has duplicate keys):
		// 1) LocalDomains() -> nameservers
		for _, suffix := range LocalDomains() {
			addPolicy("+."+suffix, nameservers)
		}
		// 2) Proxy server bypass hostnames (DOMAIN,<host>,DIRECT) -> bootstraps
		for _, rule := range proxyServerRules {
			if rest, ok := strings.CutPrefix(rule, "DOMAIN,"); ok {
				if host, _, ok := strings.Cut(rest, ","); ok && host != "" {
					addPolicy(host, bootstraps)
				}
			}
		}
		// 3) Explicit direct domains (Sites.Direct + SceneDirectDomains) -> nameservers
		for _, d := range normalizeProxyDomains(s.DNSDirectDomains) {
			addPolicy(d, nameservers)
		}
		// 4) Explicit proxy domains (excluding any already claimed direct) -> overseas
		for _, d := range normalizeProxyDomains(s.DNSProxyDomains) {
			addPolicy(d, overseas)
		}
		// 5) Enabled custom domain .mrs rulesets -> nameservers (DIRECT) or overseas
		for _, rs := range customDomainRS {
			if strings.EqualFold(rs.target, "DIRECT") {
				addPolicy("rule-set:"+rs.provider, nameservers)
			} else {
				addPolicy("rule-set:"+rs.provider, overseas)
			}
		}
		// 6) GFW .mrs ruleset -> overseas (MUST precede china-domain for CN∩GFW overlaps)
		if hasGFW {
			addPolicy("rule-set:gfw", overseas)
		}
		// 7) Mainland china-domain .mrs ruleset -> nameservers
		if hasChinaDomain {
			addPolicy("rule-set:china-domain", nameservers)
		}

		if len(policies) > 0 {
			line("  nameserver-policy:")
			for _, p := range policies {
				line("    %s: %s", q(p.key), yamlFlowStringList(p.servers))
			}
		}
	}
	if s.ResponseRule && s.Core == "meow-rs" && hasAds {
		line("  response-rules:")
		line("    - match: %s", "'rule-set:ads'")
		line("      action: refused")
	}

	if s.Mode == "tun_only" {
		line("tun:")
		line("  enable: true")
		line("  stack: system")
		line("  device: %s", q(s.TunName))
		line("  auto-route: false")
		line("  auto-detect-interface: false")
		line("  strict-route: false")
		line("  dns-hijack: []")
	}

	if s.MultiSource && hasSubscription {
		line("listeners:")
		line("  - name: zteplus-speed")
		line("    type: http")
		line("    listen: 127.0.0.1")
		line("    port: 0")
		line("    max-connections: 1")
		line("    proxy: ZTEPLUS-SPEED")
		if s.Mode == "hybrid" {
			for slot := 1; slot <= 4; slot++ {
				line("  - name: %s", DeviceGroup(slot))
				line("    type: redir")
				if s.BindAddress != "" && s.BindAddress != "*" {
					line("    listen: %s", q(s.BindAddress))
				}
				line("    port: 0")
				line("    proxy: %s", DeviceGroup(slot))
			}
		}
	}
	line("proxies: []")
	line("proxy-groups:")
	if s.MultiSource && hasSubscription {
		for i := -1; i < len(s.Chains); i++ {
			if i >= 0 && !s.Chains[i] {
				continue
			}
			tag := RouteName(i)
			for _, leg := range []string{"-IN", "-OUT"} {
				line("  - name: %s", tag+leg)
				line("    type: select")
				line("    proxies: [REJECT]")
				line("    use:")
				for _, src := range Sources {
					line("      - %s", q(src.Provider))
				}
			}
			line("  - name: %s-PAIR", tag)
			line("    type: relay")
			line("    proxies: [%s-IN, %s-OUT]", tag, tag)
			if i >= 0 {
				line("  - name: %s", tag)
				line("    type: select")
				line("    proxies: [REJECT, %s-PAIR, %s-OUT]", tag, tag)
			}
		}
	}
	line("  - name: %s", q("PROXY"))
	line("    type: select")
	line("    proxies:")
	// meow falls back to the first member before Go can inspect a reload.
	if s.MultiSource {
		line("      - REJECT")
	}
	line("      - DIRECT")
	if s.MultiSource && hasSubscription {
		for i, exists := range s.Chains {
			if exists {
				line("      - %s", RouteName(i))
			}
		}
	}
	if hasSubscription {
		line("    use:")
		for _, src := range Sources {
			line("      - %s", q(src.Provider))
			if !s.MultiSource {
				break
			}
		}
	}
	for _, g := range s.ExtraGroups {
		if g != "" {
			line("    - %s", q(g))
		}
	}
	if hasSubscription {
		if s.MultiSource {
			if s.Mode == "hybrid" {
				for slot := 1; slot <= 4; slot++ {
					line("  - name: %s", DeviceGroup(slot))
					line("    type: select")
					line("    proxies:")
					line("      - REJECT")
					for i, enabled := range s.Chains {
						if enabled {
							line("      - %s", RouteName(i))
						}
					}
					line("    use:")
					for _, src := range Sources {
						line("      - %s", q(src.Provider))
					}
				}
			}
			for _, rs := range customAllRS {
				if rs.group == "" {
					continue
				}
				line("  - name: %s", rs.group)
				line("    type: select")
				line("    proxies:")
				line("      - REJECT")
				line("      - DIRECT")
				for i, enabled := range s.Chains {
					if enabled {
						line("      - %s", RouteName(i))
					}
				}
				line("    use:")
				for _, src := range Sources {
					line("      - %s", q(src.Provider))
				}
			}
			line("  - name: ZTEPLUS-SPEED")
			line("    type: select")
			line("    proxies: [REJECT]")
			line("    use:")
			for _, src := range Sources {
				line("      - %s", q(src.Provider))
			}
		}
		line("proxy-providers:")
		for _, src := range Sources {
			line("  %s:", src.Provider)
			line("    type: file")
			if s.MultiSource {
				line("    path: %s", q(filepath.Join(filepath.Dir(s.Subscription), src.File)))
				line("    override:")
				line("      additional-prefix: %s", q(src.Prefix))
			} else {
				line("    path: %s", q(s.Subscription))
			}
			line("    health-check:")
			line("      enable: false")
			if !s.MultiSource {
				break
			}
		}
	}
	if hasAds || hasGFW || hasChinaDomain || hasChinaIP || len(customAllRS) > 0 {
		line("rule-providers:")
		if hasAds {
			line("  ads:")
			line("    type: file")
			line("    behavior: domain")
			line("    format: mrs")
			line("    path: %s", q(s.AdsRules))
		}
		if hasGFW {
			line("  gfw:")
			line("    type: file")
			line("    behavior: domain")
			line("    format: mrs")
			line("    path: %s", q(s.GFWRulesPath))
		}
		if hasChinaDomain {
			line("  china-domain:")
			line("    type: file")
			line("    behavior: domain")
			line("    format: mrs")
			line("    path: %s", q(s.ChinaDomainRulesPath))
		}
		if hasChinaIP {
			line("  china-ip:")
			line("    type: file")
			line("    behavior: ipcidr")
			line("    format: mrs")
			line("    path: %s", q(s.ChinaIPRules))
		}
		for _, rs := range customAllRS {
			line("  %s:", rs.provider)
			line("    type: file")
			line("    behavior: %s", rs.behavior)
			line("    format: mrs")
			line("    path: %s", q(rs.path))
		}
	}
	if s.GeoIPPath != "" {
		line("geodata:")
		line("  mmdb-path: %s", q(s.GeoIPPath))
	}
	line("rules:")
	// The waterfall is deliberate: ads, then literal LAN short-circuits, then
	// proxy server bypasses, then the user's own domain exceptions, then
	// grey-zone scenes, then user-enabled scene/custom domain rulesets, then
	// overseas fast-path domains (DailyDomains + gfw.mrs), then mainland
	// domains (cn.mrs), then resolving LAN ranges + custom IP rulesets +
	// mainland IPs.
	if hasAds {
		line("  - RULE-SET,ads,REJECT")
	}
	for _, suffix := range LocalDomains() {
		line("  - DOMAIN-SUFFIX,%s,DIRECT", suffix)
	}
	// Literal LAN addresses must short-circuit before any resolver is asked.
	for _, cidr := range privateCIDRs {
		line("  - IP-CIDR,%s,DIRECT,no-resolve", cidr)
	}
	// Bypass active subscription proxy servers so a LAN device running its own
	// local VPN to a node in the router's subscription never double-proxies.
	for _, rule := range proxyServerRules {
		line("  - %s", rule)
	}
	for _, r := range s.ExtraRules {
		if r != "" {
			line("  - %s", q(r))
		}
	}
	if smart {
		for _, rule := range SceneRules(s.Scenes) {
			line("  - %s", rule)
		}
	}
	for _, rs := range customDomainRS {
		line("  - RULE-SET,%s,%s", rs.provider, rs.target)
	}
	if smart {
		// Kept internal on purpose: these services are matched by domain so the
		// console never advertises a hardcoded list and the first request never
		// waits for a polluted answer.
		for _, suffix := range DailyDomains() {
			line("  - DOMAIN-SUFFIX,%s,PROXY", suffix)
		}
	}
	if hasGFW {
		line("  - RULE-SET,gfw,PROXY")
	}
	// A GEOIP rule makes meow-rs block startup on a 60 s download when no
	// Country.mmdb is provisioned.  Only emit it when a database is explicitly
	// configured; the core remains usable (MATCH only) otherwise.
	if s.GeoIPPath != "" {
		line("  - GEOIP,CN,DIRECT")
	}
	if hasChinaDomain {
		line("  - RULE-SET,china-domain,DIRECT")
	}
	if hasChinaIP || len(customIPRS) > 0 {
		// Resolve once here so a LAN hostname behind a Fake-IP still matches a
		// private address before IP-CIDR rulesets claim the destination.
		for _, cidr := range privateCIDRs {
			line("  - IP-CIDR,%s,DIRECT", cidr)
		}
		for _, rs := range customIPRS {
			line("  - RULE-SET,%s,%s", rs.provider, rs.target)
		}
		if hasChinaIP {
			line("  - RULE-SET,china-ip,DIRECT")
		}
	}
	if s.Daily && !hasChinaIP && s.Routing != model.RoutingGlobal {
		line("  - MATCH,DIRECT")
	} else {
		line("  - MATCH,PROXY")
	}
	return []byte(b.String()), nil
}

// privateCIDRs are the LAN ranges that must never leave the router.
var privateCIDRs = []string{
	"10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
	"169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16",
}

func LocalDomains() []string {
	return []string{"lan", "local", "localdomain", "home.arpa"}
}

// DailyDomains supplies both the generated rules and the console preview.
func DailyDomains() []string {
	return strings.Fields(dailyDomains)
}

// Match these services before resolving their addresses for mainland IP routing.
const dailyDomains = `
google.com googleapis.com googleusercontent.com gstatic.com googlevideo.com
youtube.com youtu.be ytimg.com youtube-nocookie.com ggpht.com gmail.com
googleblog.com googlesource.com google.dev google.co.jp google.com.hk
openai.com chatgpt.com oaistatic.com oaiusercontent.com anthropic.com claude.ai
github.com github.io githubassets.com githubusercontent.com githubcopilot.com
gitlab.com huggingface.co hf.co docker.com docker.io golang.org go.dev
discord.com discord.gg discordapp.com discordapp.net telegram.org t.me
reddit.com redd.it redditmedia.com redditstatic.com wikipedia.org wikimedia.org
x.com twitter.com twimg.com t.co instagram.com cdninstagram.com facebook.com fbcdn.net
whatsapp.com whatsapp.net netflix.com nflxvideo.net nflximg.net spotify.com scdn.co
perplexity.ai cursor.sh grok.com x.ai copilot.microsoft.com notion.so figma.com
vercel.com npmjs.org pypi.org`

// normalizeUpstreams deduplicates the explicit list and, when it is empty,
// falls back to the single legacy upstream.  Order is preserved.
func normalizeUpstreams(list []string, fallback string) []string {
	out := make([]string, 0, len(list)+1)
	seen := make(map[string]bool, len(list)+1)
	for _, up := range list {
		up = strings.TrimSpace(up)
		if up == "" || seen[up] {
			continue
		}
		seen[up] = true
		out = append(out, up)
	}
	if len(out) == 0 && fallback != "" {
		out = append(out, fallback)
	}
	return out
}

// withProxyTag ensures an overseas fallback upstream is routed through PROXY.
// In meow-rs v0.31.1, encrypted entries (https://, tls://) take ?proxy=PROXY
// before any #sni fragment ("#PROXY" on encrypted entries is treated as TLS
// SNI and dials direct), while plaintext ip:port entries take #PROXY.
func withProxyTag(up string) string {
	if strings.HasPrefix(up, "https://") || strings.HasPrefix(up, "tls://") {
		beforeFrag, frag, hasFrag := strings.Cut(up, "#")
		proxyName := "PROXY"
		if hasFrag && validDialTag(frag) {
			proxyName = frag
			hasFrag = false
			frag = ""
		}
		endpoint, rawQuery, hasQuery := strings.Cut(beforeFrag, "?")
		if hasQuery && queryHasParam(rawQuery, "proxy") {
			if hasFrag && frag != "" {
				return beforeFrag + "#" + frag
			}
			return beforeFrag
		}
		var b strings.Builder
		b.WriteString(endpoint)
		if hasQuery && rawQuery != "" {
			b.WriteByte('?')
			b.WriteString(strings.TrimRight(rawQuery, "&"))
			b.WriteString("&proxy=")
			b.WriteString(proxyName)
		} else {
			b.WriteString("?proxy=")
			b.WriteString(proxyName)
		}
		if hasFrag && frag != "" {
			b.WriteByte('#')
			b.WriteString(frag)
		}
		return b.String()
	}
	_, tag := splitDialTag(up)
	if tag != "" {
		return up
	}
	return up + "#PROXY"
}

func queryHasParam(rawQuery, key string) bool {
	for _, part := range strings.Split(rawQuery, "&") {
		k, _, _ := strings.Cut(part, "=")
		if k == key {
			return true
		}
	}
	return false
}

// normalizeProxyDomains deduplicates a split-DNS domain list and emits "+."
// prefixes so meow-rs nameserver-policy matches both apex domains (e.g.
// google.com) and all subdomains (e.g. www.google.com).
func normalizeProxyDomains(list []string) []string {
	out := make([]string, 0, len(list))
	seen := make(map[string]bool, len(list))
	for _, d := range list {
		d = strings.ToLower(strings.TrimSpace(d))
		d = strings.TrimPrefix(d, "+.")
		d = strings.TrimPrefix(d, "*.")
		d = strings.Trim(d, ".")
		if d == "" || len(d) > 253 {
			continue
		}
		entry := "+." + d
		if seen[entry] {
			continue
		}
		seen[entry] = true
		out = append(out, entry)
	}
	return out
}

func fileExists(p string) bool {
	st, err := os.Stat(p)
	return err == nil && !st.IsDir()
}

func nonEmptyFile(p string) bool {
	st, err := os.Stat(p)
	return err == nil && st.Mode().IsRegular() && st.Size() > 0
}

// ValidateRuntimeInvariants rejects an editor-supplied YAML document that lost
// the structural pieces the dataplane depends on.  The parser is deliberately
// line-based and only understands the two-level shapes zteplus emits.
func ValidateRuntimeInvariants(yamlText, mode string) error {
	top := map[string]string{}
	inDNS := false
	dnsIndent := 0
	hasDNSListen := false
	inTun := false
	tunIndent := 0
	tunEnabled := false
	tunStack := ""
	for _, raw := range strings.Split(yamlText, "\n") {
		line := strings.TrimRight(raw, "\r")
		trim := strings.TrimSpace(line)
		if trim == "" || strings.HasPrefix(trim, "#") {
			continue
		}
		indent := len(line) - len(strings.TrimLeft(line, " "))
		if indent == 0 {
			inDNS, inTun = false, false
			if name, value, ok := strings.Cut(trim, ":"); ok {
				top[strings.TrimSpace(name)] = strings.TrimSpace(value)
			}
			if trim == "dns:" {
				inDNS, dnsIndent = true, indent
			}
			if trim == "tun:" {
				inTun, tunIndent = true, indent
			}
			continue
		}
		if inDNS && indent <= dnsIndent {
			inDNS = false
		}
		if inTun && indent <= tunIndent {
			inTun = false
		}
		if inDNS {
			if name, value, ok := strings.Cut(trim, ":"); ok {
				switch strings.TrimSpace(name) {
				case "listen":
					if strings.TrimSpace(value) != "" {
						hasDNSListen = true
					}
				}
			}
		}
		if inTun {
			if name, value, ok := strings.Cut(trim, ":"); ok {
				switch strings.TrimSpace(name) {
				case "enable":
					tunEnabled = strings.EqualFold(strings.TrimSpace(value), "true")
				case "stack":
					tunStack = strings.ToLower(strings.TrimSpace(value))
				}
			}
		}
	}
	if strings.TrimSpace(top["external-controller"]) == "" {
		return fmt.Errorf("core: external-controller is required")
	}
	if mode == "hybrid" || mode == "tun_only" {
		if _, ok := top["redir-port"]; !ok {
			return fmt.Errorf("core: redir-port is required in %s mode", mode)
		}
	}
	if !hasDNSListen {
		return fmt.Errorf("core: dns.listen is required")
	}
	if mode == "tun_only" {
		if !tunEnabled {
			return fmt.Errorf("core: tun.enable must be true in tun_only mode")
		}
		if tunStack != "system" {
			return fmt.Errorf("core: tun.stack must be system, got %q", tunStack)
		}
	}
	return nil
}

// yamlQuote emits a conservative double-quoted YAML scalar.
func yamlQuote(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	for _, r := range s {
		switch r {
		case '\\':
			b.WriteString(`\\`)
		case '"':
			b.WriteString(`\"`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		default:
			b.WriteRune(r)
		}
	}
	b.WriteByte('"')
	return b.String()
}

func yamlFlowStringList(items []string) string {
	var b strings.Builder
	b.WriteByte('[')
	for i, item := range items {
		if i > 0 {
			b.WriteString(", ")
		}
		b.WriteString(yamlQuote(item))
	}
	b.WriteByte(']')
	return b.String()
}
