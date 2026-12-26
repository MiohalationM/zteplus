package devmock

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"zteplus/internal/dnsguard"
	"zteplus/internal/model"
	"zteplus/internal/netcap"
	"zteplus/internal/server"
	"zteplus/internal/util"
)

// AIAuthConfig implements server.Backend.
func (b *Backend) AIAuthConfig() server.AIAuthConfig {
	b.mu.Lock()
	defer b.mu.Unlock()
	allowWrite := b.cfg.AI.AllowWriteEnabled()
	allowStock := false
	lockedReason := ""
	if allowWrite {
		if b.stock == nil {
			lockedReason = "原厂底层调优引擎未初始化"
		} else if b.cfg.AI.AllowStockTuning {
			allowStock = true
		}
	}
	allowStockWeb := false
	stockWebReason := ""
	if !b.stockWebSaved {
		stockWebReason = "尚未验证并保存原厂后台密码"
	} else if b.cfg.AI.AllowStockWeb {
		allowStockWeb = true
	}
	return server.AIAuthConfig{
		Enabled:                 b.cfg.AI.Enabled,
		AllowWrite:              allowWrite,
		AllowStockTuning:        allowStock,
		StockTuningLockedReason: lockedReason,
		AllowStockWeb:           allowStockWeb,
		StockWebLockedReason:    stockWebReason,
		Token:                   b.cfg.AI.Token,
		DisabledTools:           slices.Clone(b.cfg.AI.DisabledTools),
	}
}

// AIStatus implements server.Backend.
func (b *Backend) AIStatus() server.AIStatus {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.aiStatusLocked()
}

func (b *Backend) aiStatusLocked() server.AIStatus {
	var recent []server.AIAuditEvent
	if b.aiAudit != nil {
		recent = b.aiAudit.Tail(20)
		slices.Reverse(recent)
	}
	if recent == nil {
		recent = []server.AIAuditEvent{}
	}
	allowWrite := b.cfg.AI.AllowWriteEnabled()
	stStatus := b.StockTuningStatus()
	allowStock := allowWrite && b.cfg.AI.AllowStockTuning && b.stock != nil
	swStatus := b.stockWebStatusLocked()
	allowStockWeb := swStatus.Enabled
	tools, cleanDisabled, enabledRead, enabledWrite := server.BuildAIToolStatesWithStockWeb(allowWrite, allowStock, allowStockWeb, b.cfg.AI.DisabledTools)
	return server.AIStatus{
		Enabled:           b.cfg.AI.Enabled,
		AllowWrite:        allowWrite,
		AllowStockTuning:  allowStock,
		AllowStockWeb:     allowStockWeb,
		Configured:        b.cfg.AI.Token != "",
		Token:             b.cfg.AI.Token,
		MaskedToken:       server.MaskToken(b.cfg.AI.Token),
		EndpointPath:      server.AIEndpointPath,
		ToolCount:         server.AIToolCount,
		ReadTools:         server.AIReadToolCount,
		WriteTools:        server.AIWriteToolCount,
		StockTools:        server.AIStockToolCount,
		StockWebTools:     server.AIStockWebToolCount,
		EnabledToolCount:  enabledRead + enabledWrite,
		EnabledReadTools:  enabledRead,
		EnabledWriteTools: enabledWrite,
		DisabledTools:     cleanDisabled,
		Tools:             tools,
		StockTuning:       stStatus,
		StockWeb:          swStatus,
		LastUsedAt:        b.aiLastUsedAt,
		LastClientIP:      b.aiLastClientIP,
		TotalCalls:        b.aiTotalCalls,
		WriteCalls:        b.aiWriteCalls,
		RecentCalls:       recent,
	}
}

// UpdateAI implements server.Backend.
func (b *Backend) UpdateAI(patch server.AIPatch) (server.AIStatus, error) {
	var normalizedDisabled []string
	if patch.DisabledTools != nil {
		var err error
		normalizedDisabled, err = server.NormalizeDisabledTools(*patch.DisabledTools)
		if err != nil {
			return server.AIStatus{}, err
		}
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	// Match Store.Update: reject a conflicting patch without partially
	// changing the permissions shown by the console or tools/list.
	next := b.cfg.AI
	if patch.AllowWrite != nil {
		v := *patch.AllowWrite
		next.AllowWrite = &v
		if !v {
			next.AllowStockTuning = false
		}
	}
	if patch.AllowStockTuning != nil {
		if *patch.AllowStockTuning {
			if !next.AllowWriteEnabled() {
				return server.AIStatus{}, errors.New("请先开启「允许 AI 修改配置」，再启用原厂底层联合调优")
			}
			if b.stock == nil {
				return server.AIStatus{}, errors.New("原厂底层调优引擎未初始化")
			}
			next.AllowStockTuning = true
		} else {
			next.AllowStockTuning = false
		}
	}
	if patch.AllowStockWeb != nil {
		if *patch.AllowStockWeb {
			if !b.stockWebSaved {
				return server.AIStatus{}, errors.New("请先输入并验证路由器原厂管理密码，再开启原厂网页接口")
			}
			next.AllowStockWeb = true
		} else {
			next.AllowStockWeb = false
		}
	}
	if patch.DisabledTools != nil {
		next.DisabledTools = slices.Clone(normalizedDisabled)
	}
	if patch.Enabled != nil {
		next.Enabled = *patch.Enabled
		if next.Enabled && next.Token == "" {
			tok, err := util.RandomToken(32)
			if err != nil {
				return server.AIStatus{}, err
			}
			next.Token = tok
		}
	}
	b.cfg.AI = next
	return b.aiStatusLocked(), nil
}

// RotateAIToken implements server.Backend.
func (b *Backend) RotateAIToken() (server.AIStatus, error) {
	tok, err := util.RandomToken(32)
	if err != nil {
		return server.AIStatus{}, err
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.cfg.AI.Token = tok
	return b.aiStatusLocked(), nil
}

// DeleteAIToken implements server.Backend.
func (b *Backend) DeleteAIToken() (server.AIStatus, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.cfg.AI.Token = ""
	b.cfg.AI.Enabled = false
	b.cfg.AI.AllowStockTuning = false
	b.cfg.AI.AllowStockWeb = false
	return b.aiStatusLocked(), nil
}

// RecordAICall implements server.Backend.
func (b *Backend) RecordAICall(ev server.AIAuditEvent) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if ev.Time == "" {
		ev.Time = b.now().UTC().Format(time.RFC3339)
	}
	dryRun := strings.HasPrefix(strings.ToLower(strings.TrimSpace(ev.Summary)), "dry_run")
	isMutation := ev.Write && ev.OK && !dryRun

	b.aiTotalCalls++
	b.aiLastUsedAt = ev.Time
	if ev.ClientIP != "" {
		b.aiLastClientIP = ev.ClientIP
	}
	if isMutation {
		b.aiWriteCalls++
		msg := "[AI] " + ev.Tool
		if s := strings.TrimSpace(ev.Summary); s != "" {
			msg = fmt.Sprintf("[AI] %s: %s", ev.Tool, s)
		}
		b.alerts = append(b.alerts, model.Alert{
			ID:      fmt.Sprintf("ai-%d", b.now().UnixNano()),
			Level:   "info",
			Code:    "ai_mutation",
			Message: msg,
			Time:    b.now(),
		})
	}
	if b.aiAudit != nil {
		b.aiAudit.Add(ev)
	}
}

// NetCapture implements server.Backend with realistic simulated packets/flows.
func (b *Backend) NetCapture(_ context.Context, opts netcap.CaptureOpts) (netcap.CaptureReport, error) {
	iface := strings.TrimSpace(opts.Iface)
	if iface == "" {
		iface = "br0"
	}
	clientIP := strings.TrimSpace(opts.ClientIP)
	if clientIP == "" {
		clientIP = "192.168.5.12"
	}
	domain := strings.TrimSpace(opts.DomainContains)
	if domain == "" {
		domain = "api.openai.com"
	}
	includePkts := opts.IncludePackets == nil || *opts.IncludePackets

	allPackets := []netcap.PacketEvent{
		{
			OffsetMS: 12, Iface: iface, Direction: "in", Length: 74, SrcMAC: "02:11:22:33:44:02",
			Proto: "udp", SrcIP: clientIP, SrcPort: 53120, DstIP: "192.168.5.1", DstPort: 53,
			DNS: &netcap.DNSInfo{ID: 0x1a2b, IsResponse: false, QName: domain, QType: "A"},
		},
		{
			OffsetMS: 18, Iface: iface, Direction: "out", Length: 90,
			Proto: "udp", SrcIP: "192.168.5.1", SrcPort: 53, DstIP: clientIP, DstPort: 53120,
			DNS: &netcap.DNSInfo{ID: 0x1a2b, IsResponse: true, QName: domain, QType: "A", RCode: 0, RCodeName: "NOERROR", Answers: []string{"198.18.0.42"}, MinTTL: 1},
		},
		{
			OffsetMS: 25, Iface: iface, Direction: "in", Length: 74, SrcMAC: "02:11:22:33:44:02",
			Proto: "tcp", SrcIP: clientIP, SrcPort: 54120, DstIP: "198.18.0.42", DstPort: 443, TCPFlags: "SYN",
		},
		{
			OffsetMS: 27, Iface: iface, Direction: "out", Length: 74,
			Proto: "tcp", SrcIP: "198.18.0.42", SrcPort: 443, DstIP: clientIP, DstPort: 54120, TCPFlags: "SYN,ACK",
		},
		{
			OffsetMS: 34, Iface: iface, Direction: "in", Length: 517, SrcMAC: "02:11:22:33:44:02",
			Proto: "tcp", SrcIP: clientIP, SrcPort: 54120, DstIP: "198.18.0.42", DstPort: 443, TCPFlags: "PSH,ACK",
			TLS: &netcap.TLSInfo{SNI: domain, ALPN: []string{"h2", "http/1.1"}, Version: "TLS1.3"},
		},
	}

	protoFilter := strings.ToLower(strings.TrimSpace(opts.Proto))
	var matched []netcap.PacketEvent
	for _, p := range allPackets {
		if opts.Port > 0 && int(p.SrcPort) != opts.Port && int(p.DstPort) != opts.Port {
			continue
		}
		switch protoFilter {
		case "", "all":
		case "dns":
			if p.DNS == nil {
				continue
			}
		case "tls":
			if p.TLS == nil {
				continue
			}
		default:
			if p.Proto != protoFilter {
				continue
			}
		}
		matched = append(matched, p)
	}
	if opts.MaxPackets > 0 && len(matched) > opts.MaxPackets {
		matched = matched[:opts.MaxPackets]
	}

	flows := []netcap.FlowSummary{
		{
			Iface: iface, Proto: "tcp", SrcIP: clientIP, SrcPort: 54120, DstIP: "198.18.0.42", DstPort: 443,
			SrcMAC: "02:11:22:33:44:02", Packets: 3, Bytes: 665, FirstMS: 25, LastMS: 34,
			TCPFlags: "SYN,SYN,ACK,PSH,ACK", SYNs: 1, SYNACKs: 1,
			SNI: domain, ALPN: []string{"h2", "http/1.1"}, Anomalies: []string{"fake_ip_dst"},
		},
		{
			Iface: iface, Proto: "udp", SrcIP: clientIP, SrcPort: 53120, DstIP: "192.168.5.1", DstPort: 53,
			SrcMAC: "02:11:22:33:44:02", Packets: 2, Bytes: 164, FirstMS: 12, LastMS: 18,
			DNS: &netcap.DNSInfo{ID: 0x1a2b, IsResponse: true, QName: domain, QType: "A", RCode: 0, RCodeName: "NOERROR", Answers: []string{"198.18.0.42"}, MinTTL: 1},
		},
	}
	if len(matched) == 0 {
		flows = []netcap.FlowSummary{}
	}

	var notes []string
	if iface == "br0" || iface == "ppp0" || iface == "any" {
		notes = append(notes, "dev-mock capture: on real BE5100 hardware, FFE/NPU offloaded direct flows bypass Linux slowpath after initial handshake; DNS, SYN/TLS, ICMP, and proxy traffic are always visible.")
	}
	rep := netcap.CaptureReport{
		Stats: netcap.CaptureStats{
			Iface:         iface,
			ElapsedMS:     45,
			TotalSeen:     len(allPackets),
			TotalMatched:  len(matched),
			TimelineCount: len(matched),
			FlowCount:     len(flows),
		},
		Flows: flows,
		Notes: notes,
	}
	if includePkts {
		rep.Packets = matched
	} else {
		rep.Stats.TimelineCount = 0
	}
	return rep, nil
}

// NetProbe implements server.Backend with realistic simulated DNS and direct reachability probe data.
func (b *Backend) NetProbe(_ context.Context, opts netcap.ProbeOpts) (netcap.ProbeReport, error) {
	target := strings.TrimSpace(opts.Target)
	if target == "" {
		return netcap.ProbeReport{}, errors.New("probe target is required")
	}
	host := target
	port := opts.Port
	if strings.Contains(target, "://") {
		if u, err := url.Parse(target); err == nil && u.Hostname() != "" {
			host = u.Hostname()
			if port == 0 {
				if p, err := strconv.Atoi(u.Port()); err == nil && p > 0 {
					port = p
				} else if u.Scheme == "http" {
					port = 80
				}
			}
		}
	} else if h, pStr, err := net.SplitHostPort(target); err == nil {
		host = h
		if port == 0 {
			port, _ = strconv.Atoi(pStr)
		}
	}
	if port == 0 {
		port = 443
	}

	dnsResults := []netcap.DNSProbeOutcome{
		{Label: "real_1054", Address: "127.0.0.1:1054", Protocol: "udp", OK: true, RTTMS: 14, RCode: 0, RCodeName: "NOERROR", Answers: []string{"104.18.32.47"}},
		{Label: "stock_53", Address: "127.0.0.1:53", Protocol: "udp", OK: true, RTTMS: 19, RCode: 0, RCodeName: "NOERROR", Answers: []string{"104.18.32.47"}},
	}
	for _, extra := range opts.DNSTargets {
		proto := "udp"
		if strings.HasPrefix(extra.Address, "https://") {
			proto = "doh"
		} else if strings.HasPrefix(extra.Address, "tls://") {
			proto = "dot"
		}
		dnsResults = append(dnsResults, netcap.DNSProbeOutcome{
			Label: extra.Label, Address: extra.Address, Protocol: proto, ViaProxy: extra.ViaProxy,
			OK: true, RTTMS: 22, RCode: 0, RCodeName: "NOERROR", Answers: []string{"104.18.32.47"},
		})
	}

	checkDirect := opts.CheckDirect == nil || *opts.CheckDirect
	checkTLS := opts.CheckTLS == nil && port == 443 || (opts.CheckTLS != nil && *opts.CheckTLS)

	rep := netcap.ProbeReport{
		Target: target,
		Host:   host,
		Port:   port,
		DNS:    dnsResults,
	}
	if checkDirect {
		rep.RequestedStages = append(rep.RequestedStages, "direct")
		rep.ExecutedStages = append(rep.ExecutedStages, "direct")
		d := &netcap.ConnProbeOutcome{OK: true, ResolvedIP: "104.18.32.47", TCPMS: 38, TotalMS: 92}
		if checkTLS {
			d.TLS = &netcap.TLSProbeInfo{
				OK: true, Version: "TLS1.3", ALPN: "h2", ServerName: host,
				CertSubject: "CN=" + host, CertIssuer: "CN=WE1,O=Google Trust Services",
				CertNotAfter: b.now().Add(90 * 24 * time.Hour).UTC().Format(time.RFC3339), HandshakeMS: 54,
			}
		}
		if opts.CheckHTTP {
			d.HTTP = &netcap.HTTPProbeInfo{OK: true, StatusCode: 200, TTFBMS: 112, Server: "cloudflare"}
		}
		rep.Direct = d
	}
	if opts.CheckProxy != nil && *opts.CheckProxy {
		rep.RequestedStages = append(rep.RequestedStages, "proxy")
		if rep.SkippedStages == nil {
			rep.SkippedStages = map[string]string{}
		}
		rep.SkippedStages["proxy"] = "built-in proxy removed"
	}
	switch {
	case rep.Direct == nil:
		rep.Verdict = "dns_only"
	case rep.Direct.OK:
		rep.Verdict = "direct_ok"
	default:
		rep.Verdict = "direct_failed"
	}
	rep.Hints = []string{"dev-mock probe: direct-only mode (built-in proxy removed)"}
	return rep, nil
}

// ReadLogs implements server.Backend with realistic mock tmpfs logs.
func (b *Backend) ReadLogs(_ context.Context, opts netcap.LogTailOpts) (netcap.LogTailReport, error) {
	source := strings.ToLower(strings.TrimSpace(opts.Source))
	var lines []string
	var file string
	ts := b.now().UTC().Format("2006/01/02 15:04:05")
	switch source {
	case "init":
		file = "/var/run/zteplus/logs/init.log"
		lines = []string{
			ts + " init.sh: mounted 64M tmpfs at /var/run/zteplus",
			ts + " init.sh: started zteplus daemon in dev-mock simulation",
		}
	case "daemon":
		file = "/var/run/zteplus/logs/daemon.log"
		lines = []string{
			ts + " zteplus: console listening on 127.0.0.1:9099 (dev-mock)",
			ts + " zteplus: dnsguard :1054 real-IP listener active",
			ts + " zteplus: sec-guard active on 8085/8086",
		}
	case "core", "core_prev":
		file = "/var/run/zteplus/logs/" + source + ".log"
		lines = []string{
			ts + " zteplus: log source not present in standalone mode",
		}
	default:
		return netcap.LogTailReport{}, fmt.Errorf("unknown log source %q", opts.Source)
	}
	needle := strings.ToLower(strings.TrimSpace(opts.Contains))
	filtered := make([]string, 0, len(lines))
	for _, l := range lines {
		if needle != "" && !strings.Contains(strings.ToLower(l), needle) {
			continue
		}
		filtered = append(filtered, l)
	}
	limit := opts.Lines
	if limit <= 0 {
		limit = 100
	}
	if len(filtered) > limit {
		filtered = filtered[len(filtered)-limit:]
	}
	return netcap.LogTailReport{
		Source:    source,
		File:      file,
		Exists:    true,
		SizeBytes: int64(len(strings.Join(lines, "\n"))),
		Lines:     filtered,
	}, nil
}

// IptablesStats implements server.Backend with realistic BE5100 ZTEPLUS_* chain counters.
func (b *Backend) IptablesStats(_ context.Context, opts netcap.IPTablesOpts) (netcap.IPTablesReport, error) {
	wantTable := func(t string) bool {
		if len(opts.Tables) == 0 {
			return true
		}
		return slices.Contains(opts.Tables, t)
	}
	var chains []netcap.ChainCounters
	if wantTable("nat") {
		chains = append(chains,
			netcap.ChainCounters{
				Family: "ipv4", Table: "nat", Chain: "ZTEPLUS_DNS_REDIR", Present: true,
				Rules: []netcap.RuleCounter{
					{Num: 1, Packets: 1842, Bytes: 132_624, Target: "REDIRECT", Proto: "udp", InIface: "br0", OutIface: "*", Source: "192.168.5.0/24", Destination: "0.0.0.0/0", Extra: "udp dpt:53 redir ports 1055"},
					{Num: 2, Packets: 412, Bytes: 29_664, Target: "REDIRECT", Proto: "udp", InIface: "br0", OutIface: "*", Source: "192.168.5.13/32", Destination: "0.0.0.0/0", Extra: "udp dpt:53 redir ports 1054"},
				},
			},
			netcap.ChainCounters{
				Family: "ipv4", Table: "nat", Chain: "ZTEPLUS_TCP_REDIR", Present: true,
				Rules: []netcap.RuleCounter{
					{Num: 1, Packets: 48_920, Bytes: 2_935_200, Target: "REDIRECT", Proto: "tcp", InIface: "br0", OutIface: "*", Source: "192.168.5.0/24", Destination: "198.18.0.0/16", Extra: "tcp redir ports 7892"},
				},
			},
		)
	}
	if wantTable("mangle") {
		chains = append(chains, netcap.ChainCounters{
			Family: "ipv4", Table: "mangle", Chain: "ZTEPLUS_UDP_MARK", Present: false,
			Rules: []netcap.RuleCounter{},
		})
	}
	if wantTable("filter") {
		chains = append(chains,
			netcap.ChainCounters{
				Family: "ipv4", Table: "filter", Chain: "ZTEPLUS_SEC_GUARD", Present: true,
				Rules: []netcap.RuleCounter{
					{Num: 1, Packets: 14, Bytes: 840, Target: "DROP", Proto: "tcp", InIface: "!br0", OutIface: "*", Source: "0.0.0.0/0", Destination: "0.0.0.0/0", Extra: "tcp dpt:9099"},
				},
			},
			netcap.ChainCounters{
				Family: "ipv4", Table: "filter", Chain: "ZTEPLUS_FWD_GUARD", Present: true,
				Rules: []netcap.RuleCounter{
					{Num: 1, Packets: 320, Bytes: 41_600, Target: "REJECT", Proto: "udp", InIface: "br0", OutIface: "*", Source: "192.168.5.0/24", Destination: "0.0.0.0/0", Extra: "udp dpt:443 reject-with icmp-port-unreachable"},
				},
			},
			netcap.ChainCounters{
				Family: "ipv4", Table: "filter", Chain: "ZTEPLUS_PAUSED", Present: true, Rules: []netcap.RuleCounter{},
			},
		)
		if opts.IncludeIPv6 {
			chains = append(chains,
				netcap.ChainCounters{
					Family: "ipv6", Table: "filter", Chain: "ZTEPLUS_SEC_GUARD", Present: true,
					Rules: []netcap.RuleCounter{
						{Num: 1, Packets: 2, Bytes: 160, Target: "DROP", Proto: "tcp", InIface: "!br0", OutIface: "*", Source: "::/0", Destination: "::/0", Extra: "tcp dpt:9099"},
					},
				},
				netcap.ChainCounters{
					Family: "ipv6", Table: "filter", Chain: "ZTEPLUS_IPV6_ALLOW", Present: true,
					Rules: []netcap.RuleCounter{
						{Num: 1, Packets: 58, Bytes: 9_280, Target: "ACCEPT", Proto: "tcp", InIface: "*", OutIface: "br0", Source: "::/0", Destination: "::abcd:1234/::ffff:ffff:ffff:ffff", Extra: "tcp dpt:443"},
					},
				},
			)
		}
	}
	return netcap.IPTablesReport{Chains: chains}, nil
}

// ConntrackStats implements server.Backend.
func (b *Backend) ConntrackStats(opts netcap.ConntrackOpts) (netcap.ConntrackReport, error) {
	all := []netcap.ConntrackEntry{
		{Proto: "tcp", State: "ESTABLISHED", TimeoutS: 431800, OrigSrc: "192.168.5.12", OrigDst: "198.18.0.42", OrigSport: 54120, OrigDport: 443, ReplySrc: "192.168.5.1", ReplyDst: "192.168.5.12", Packets: 84, Bytes: 312_480, Assured: true},
		{Proto: "tcp", State: "ESTABLISHED", TimeoutS: 431200, OrigSrc: "192.168.5.11", OrigDst: "110.242.68.66", OrigSport: 53002, OrigDport: 443, ReplySrc: "110.242.68.66", ReplyDst: "203.0.113.5", Packets: 24, Bytes: 65_536, Assured: true},
		{Proto: "udp", State: "", TimeoutS: 28, OrigSrc: "192.168.5.14", OrigDst: "203.0.113.99", OrigSport: 55100, OrigDport: 14554, ReplySrc: "203.0.113.99", ReplyDst: "203.0.113.5", Packets: 512, Bytes: 410_000, Assured: true},
	}
	var matched []netcap.ConntrackEntry
	for _, e := range all {
		if opts.ClientIP != "" && e.OrigSrc != opts.ClientIP && e.OrigDst != opts.ClientIP {
			continue
		}
		if opts.Port > 0 && e.OrigSport != opts.Port && e.OrigDport != opts.Port {
			continue
		}
		if opts.Proto != "" && !strings.EqualFold(e.Proto, opts.Proto) {
			continue
		}
		matched = append(matched, e)
	}
	limit := opts.Limit
	if limit <= 0 {
		limit = 100
	}
	truncated := false
	if len(matched) > limit {
		matched = matched[:limit]
		truncated = true
	}
	if matched == nil {
		matched = []netcap.ConntrackEntry{}
	}
	return netcap.ConntrackReport{
		Total:     428,
		Max:       20000,
		Matched:   len(matched),
		Truncated: truncated,
		Entries:   matched,
	}, nil
}

// FilterDNSLogs implements server.Backend.
func (b *Backend) FilterDNSLogs(f dnsguard.LogFilter) []dnsguard.LogEntry {
	all := b.logs.Snapshot()
	needle := strings.ToLower(strings.TrimSpace(f.DomainContains))
	client := strings.TrimSpace(f.ClientIP)
	action := strings.ToLower(strings.TrimSpace(f.Action))
	listener := strings.ToLower(strings.TrimSpace(f.Listener))

	out := make([]dnsguard.LogEntry, 0, len(all))
	for _, e := range all {
		if needle != "" && !strings.Contains(strings.ToLower(e.Domain), needle) {
			continue
		}
		if client != "" && e.Client != client {
			continue
		}
		if action != "" && !strings.EqualFold(e.Action, action) {
			continue
		}
		if listener != "" && !strings.EqualFold(e.Listener, listener) {
			continue
		}
		out = append(out, e)
	}
	limit := f.Limit
	if limit <= 0 {
		limit = 100
	}
	if len(out) > limit {
		out = out[len(out)-limit:]
	}
	return out
}
