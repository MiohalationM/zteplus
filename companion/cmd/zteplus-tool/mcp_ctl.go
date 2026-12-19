package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"zteplus-companion/core/mcpclient"
	"zteplus-companion/core/workflow"
)

// mcpCompanionDeps optionally overrides workflow transports for companion_*
// local MCP tools (test seam; nil uses production webadapter.DefaultDeps).
var mcpCompanionDeps func(workflow.Request) workflow.Deps

type ctlCommonFlags struct {
	URL        string
	Token      string
	ProfileDir string
	Compact    bool
	Timeout    time.Duration
}

func (f *ctlCommonFlags) register(fs *flag.FlagSet) {
	fs.StringVar(&f.URL, "url", f.URL, "路由器地址或 MCP 端点（默认 ZTEPLUS_URL / ai-profile.json / http://192.168.5.1:9099/api/v1/mcp）")
	fs.StringVar(&f.Token, "token", f.Token, "AI Bearer 令牌（默认 ZTEPLUS_AI_TOKEN / ai-profile.json）")
	fs.StringVar(&f.ProfileDir, "profile-dir", f.ProfileDir, "AI 配置目录（默认系统应用配置目录）")
	fs.BoolVar(&f.Compact, "compact", f.Compact, "以单行紧凑 JSON 输出")
	fs.DurationVar(&f.Timeout, "timeout", f.Timeout, "单次 HTTP 请求超时")
}

func runMCP(args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return runMCPWithContext(ctx, args, stdin, stdout, stderr)
}

func runMCPWithContext(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("zteplus-tool mcp", flag.ContinueOnError)
	fs.SetOutput(stderr)

	urlFlag := fs.String("url", "", "路由器地址或 MCP 端点（默认 ZTEPLUS_URL / ai-profile.json / http://192.168.5.1:9099/api/v1/mcp）")
	tokenFlag := fs.String("token", "", "AI Bearer 令牌（默认 ZTEPLUS_AI_TOKEN / ai-profile.json）")
	profileDir := fs.String("profile-dir", "", "AI 与工具箱配置目录（默认系统应用配置目录）")
	workDir := fs.String("work-dir", "", "工具箱本地数据目录（backups/ 与 keys/，供 companion_* 工具使用）")
	timeout := fs.Duration("timeout", mcpclient.DefaultTimeout, "单次 HTTP 请求超时")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("mcp 不接受额外位置参数: %s", strings.Join(fs.Args(), " "))
	}

	cfg, err := mcpclient.ResolveConfig(mcpclient.ResolveOptions{
		FlagURL:    *urlFlag,
		FlagToken:  *tokenFlag,
		ProfileDir: *profileDir,
	})
	if err != nil {
		return err
	}
	client := newMCPClient(cfg, *timeout)

	defaultHost := ""
	if cfg.URLSource == "flag" || cfg.URLSource == "env" {
		if u, parseErr := url.Parse(cfg.EndpointURL); parseErr == nil {
			h := strings.TrimSpace(u.Hostname())
			if h != "" && !strings.EqualFold(h, "localhost") {
				if ip := net.ParseIP(h); ip == nil || !ip.IsLoopback() {
					defaultHost = h
				}
			}
		}
	}

	localTools := mcpclient.CompanionTools(mcpclient.CompanionToolConfig{
		WorkDir:     *workDir,
		ProfileDir:  *profileDir,
		DefaultHost: defaultHost,
		Deps:        mcpCompanionDeps,
	})
	return mcpclient.ServeStdioWithOptions(ctx, client, mcpclient.StdioOptions{
		LocalTools:    localTools,
		ServerName:    "zteplus-companion",
		ServerVersion: effectiveVersion(),
	}, stdin, stdout, stderr)
}

func runCtl(args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	common := ctlCommonFlags{Timeout: mcpclient.DefaultTimeout}
	topFS := flag.NewFlagSet("zteplus-tool ctl", flag.ContinueOnError)
	topFS.SetOutput(stderr)
	common.register(topFS)
	topFS.Usage = func() {
		fmt.Fprintln(stderr, ctlUsageText())
	}

	if err := topFS.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	rest := topFS.Args()
	if len(rest) == 0 {
		return ctlUsageError()
	}

	subcmd := rest[0]
	subArgs := rest[1:]

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	switch subcmd {
	case "help", "-h", "--help":
		fmt.Fprintln(stdout, ctlUsageText())
		return nil
	case "login":
		return runCtlLogin(ctx, common, subArgs, stdout, stderr)
	case "logout":
		return runCtlLogout(common, subArgs, stdout, stderr)
	case "tools":
		return runCtlTools(ctx, common, subArgs, stdout, stderr)
	case "status":
		return runCtlStatus(ctx, common, subArgs, stdout, stderr)
	case "doctor":
		return runCtlSimpleTool(ctx, "doctor", "router_doctor", common, subArgs, stdout, stderr)
	case "dns-logs":
		return runCtlDNSLogs(ctx, common, subArgs, stdout, stderr)
	case "adblock-lookup":
		return runCtlAdblockLookup(ctx, common, subArgs, stdout, stderr)
	case "connections":
		return runCtlConnections(ctx, common, subArgs, stdout, stderr)
	case "capture":
		return runCtlCapture(ctx, common, subArgs, stdout, stderr)
	case "probe":
		return runCtlProbe(ctx, common, subArgs, stdout, stderr)
	case "logs":
		return runCtlLogs(ctx, common, subArgs, stdout, stderr)
	case "iptables":
		return runCtlIptables(ctx, common, subArgs, stdout, stderr)
	case "export":
		return runCtlExport(ctx, common, subArgs, stdout, stderr)
	case "call":
		return runCtlCall(ctx, common, subArgs, stdin, stdout, stderr)
	default:
		return fmt.Errorf("未知 ctl 子命令 %q\n\n%s", subcmd, ctlUsageText())
	}
}

func newMCPClient(cfg mcpclient.ResolvedConfig, timeout time.Duration) *mcpclient.Client {
	if timeout <= 0 {
		timeout = mcpclient.DefaultTimeout
	}
	return &mcpclient.Client{
		EndpointURL:   cfg.EndpointURL,
		Token:         cfg.Token,
		HTTPClient:    &http.Client{Timeout: timeout},
		ClientName:    "zteplus-tool",
		ClientVersion: effectiveVersion(),
	}
}

func resolveClient(common ctlCommonFlags) (*mcpclient.Client, mcpclient.ResolvedConfig, error) {
	cfg, err := mcpclient.ResolveConfig(mcpclient.ResolveOptions{
		FlagURL:    common.URL,
		FlagToken:  common.Token,
		ProfileDir: common.ProfileDir,
	})
	if err != nil {
		return nil, mcpclient.ResolvedConfig{}, err
	}
	return newMCPClient(cfg, common.Timeout), cfg, nil
}

func runCtlLogin(ctx context.Context, common ctlCommonFlags, args []string, stdout, stderr io.Writer) error {
	fs := newSubFlagSet("login", &common, stderr)
	noVerify := fs.Bool("no-verify", false, "跳过连接校验直接保存")
	if ok, err := parseSubFlags(fs, args); err != nil || !ok {
		return err
	}

	// Allow URL/token to come from flags, env, or existing saved profile.
	cfg, err := mcpclient.ResolveConfig(mcpclient.ResolveOptions{
		FlagURL:    common.URL,
		FlagToken:  common.Token,
		ProfileDir: common.ProfileDir,
	})
	if err != nil {
		return err
	}
	if strings.TrimSpace(cfg.Token) == "" {
		return errors.New("login 需要提供 --token 或设置 ZTEPLUS_AI_TOKEN 环境变量")
	}

	result := map[string]any{
		"ok":           true,
		"endpoint":     cfg.EndpointURL,
		"masked_token": mcpclient.MaskToken(cfg.Token),
		"profile_path": cfg.ProfilePath,
		"verified":     !*noVerify,
	}

	if !*noVerify {
		client := newMCPClient(cfg, common.Timeout)
		initRes, err := client.Initialize(ctx)
		if err != nil {
			return fmt.Errorf("校验连接失败（可使用 --no-verify 跳过校验）: %w", err)
		}
		tools, err := client.ListTools(ctx)
		if err != nil {
			return fmt.Errorf("校验工具列表失败: %w", err)
		}
		readCount := 0
		for _, t := range tools {
			if t.IsReadOnly() {
				readCount++
			}
		}
		result["server"] = initRes.ServerInfo
		result["protocol_version"] = initRes.ProtocolVersion
		result["tool_count"] = len(tools)
		result["read_tools"] = readCount
		result["write_tools"] = len(tools) - readCount
	}

	if err := mcpclient.SaveProfile(common.ProfileDir, mcpclient.Profile{
		URL:   cfg.EndpointURL,
		Token: cfg.Token,
	}); err != nil {
		return err
	}
	return writeJSONValue(stdout, result, common.Compact)
}

func runCtlLogout(common ctlCommonFlags, args []string, stdout, stderr io.Writer) error {
	fs := newSubFlagSet("logout", &common, stderr)
	if ok, err := parseSubFlags(fs, args); err != nil || !ok {
		return err
	}
	removed, err := mcpclient.DeleteProfile(common.ProfileDir)
	if err != nil {
		return err
	}
	return writeJSONValue(stdout, map[string]any{
		"ok":           true,
		"removed":      removed,
		"profile_path": mcpclient.ProfilePath(common.ProfileDir),
	}, common.Compact)
}

func runCtlTools(ctx context.Context, common ctlCommonFlags, args []string, stdout, stderr io.Writer) error {
	fs := newSubFlagSet("tools", &common, stderr)
	if ok, err := parseSubFlags(fs, args); err != nil || !ok {
		return err
	}
	client, _, err := resolveClient(common)
	if err != nil {
		return err
	}
	tools, err := client.ListTools(ctx)
	if err != nil {
		return err
	}
	readCount := 0
	for _, t := range tools {
		if t.IsReadOnly() {
			readCount++
		}
	}
	return writeJSONValue(stdout, map[string]any{
		"count":       len(tools),
		"read_tools":  readCount,
		"write_tools": len(tools) - readCount,
		"tools":       tools,
	}, common.Compact)
}

func runCtlStatus(ctx context.Context, common ctlCommonFlags, args []string, stdout, stderr io.Writer) error {
	fs := newSubFlagSet("status", &common, stderr)
	includeSecurity := fs.Bool("security", false, "包含安全护盾详情")
	includeVendors := fs.Bool("vendors", false, "包含原厂状态信息")
	if ok, err := parseSubFlags(fs, args); err != nil || !ok {
		return err
	}
	params := map[string]any{}
	if *includeSecurity {
		params["include_security"] = true
	}
	if *includeVendors {
		params["include_vendors"] = true
	}
	return invokeAndPrintTool(ctx, common, "router_status", params, stdout)
}

func runCtlSimpleTool(ctx context.Context, subcmd, toolName string, common ctlCommonFlags, args []string, stdout, stderr io.Writer) error {
	fs := newSubFlagSet(subcmd, &common, stderr)
	if ok, err := parseSubFlags(fs, args); err != nil || !ok {
		return err
	}
	return invokeAndPrintTool(ctx, common, toolName, map[string]any{}, stdout)
}

func runCtlDNSLogs(ctx context.Context, common ctlCommonFlags, args []string, stdout, stderr io.Writer) error {
	fs := newSubFlagSet("dns-logs", &common, stderr)
	limit := fs.Int("limit", 0, "返回条数上限（1..500）")
	domain := fs.String("domain", "", "按域名子串筛选")
	clientIP := fs.String("client", "", "按客户端 IP 筛选")
	action := fs.String("action", "", "按动作筛选（如 blocked / allowed）")
	listener := fs.String("listener", "", "按监听端口筛选（real | smart）")
	errorsOnly := fs.Bool("errors-only", false, "仅返回错误记录")
	if ok, err := parseSubFlags(fs, args); err != nil || !ok {
		return err
	}
	params := map[string]any{}
	if *limit > 0 {
		params["limit"] = *limit
	}
	if s := strings.TrimSpace(*domain); s != "" {
		params["domain"] = s
	}
	if s := strings.TrimSpace(*clientIP); s != "" {
		params["client"] = s
	}
	if s := strings.TrimSpace(*action); s != "" {
		params["action"] = s
	}
	if s := strings.TrimSpace(*listener); s != "" {
		params["listener"] = s
	}
	if *errorsOnly {
		params["errors_only"] = true
	}
	return invokeAndPrintTool(ctx, common, "dns_logs", params, stdout)
}

func runCtlAdblockLookup(ctx context.Context, common ctlCommonFlags, args []string, stdout, stderr io.Writer) error {
	fs := newSubFlagSet("adblock-lookup", &common, stderr)
	domainFlag := fs.String("domain", "", "要查询的域名")
	if ok, err := parseSubFlags(fs, args); err != nil || !ok {
		return err
	}
	domain := strings.TrimSpace(*domainFlag)
	if domain == "" && fs.NArg() > 0 {
		domain = strings.TrimSpace(fs.Arg(0))
	}
	if domain == "" {
		return errors.New("用法: zteplus-tool ctl adblock-lookup <domain>")
	}
	return invokeAndPrintTool(ctx, common, "adblock_lookup", map[string]any{"domain": domain}, stdout)
}

func runCtlConnections(ctx context.Context, common ctlCommonFlags, args []string, stdout, stderr io.Writer) error {
	fs := newSubFlagSet("connections", &common, stderr)
	clientIP := fs.String("client-ip", "", "按客户端 IP 筛选")
	clientAlias := fs.String("client", "", "--client-ip 别名")
	host := fs.String("host", "", "按目标主机筛选")
	rule := fs.String("rule", "", "按命中规则筛选")
	chain := fs.String("chain", "", "按代理链路筛选")
	limit := fs.Int("limit", 0, "返回条数上限（1..200）")
	includeRules := fs.Bool("rules", false, "同时返回规则命中统计")
	includeRulesLong := fs.Bool("include-rules", false, "--rules 别名")
	if ok, err := parseSubFlags(fs, args); err != nil || !ok {
		return err
	}
	params := map[string]any{}
	if ip := firstNonEmpty(*clientIP, *clientAlias); ip != "" {
		params["client_ip"] = strings.TrimSpace(ip)
	}
	if s := strings.TrimSpace(*host); s != "" {
		params["host"] = s
	}
	if s := strings.TrimSpace(*rule); s != "" {
		params["rule"] = s
	}
	if s := strings.TrimSpace(*chain); s != "" {
		params["chain"] = s
	}
	if *limit > 0 {
		params["limit"] = *limit
	}
	if *includeRules || *includeRulesLong {
		params["include_rules"] = true
	}
	return invokeAndPrintTool(ctx, common, "proxy_connections", params, stdout)
}

func runCtlCapture(ctx context.Context, common ctlCommonFlags, args []string, stdout, stderr io.Writer) error {
	fs := newSubFlagSet("capture", &common, stderr)
	iface := fs.String("iface", "", "抓取网卡（br0 | wan | tun0 | sidestore | lo | any）")
	durationSec := fs.Int("duration", 0, "抓包时长（秒，1..30）")
	maxPackets := fs.Int("max-packets", 0, "最大包数（1..500）")
	clientIP := fs.String("client-ip", "", "按客户端 IP 过滤")
	clientAlias := fs.String("client", "", "--client-ip 别名")
	port := fs.Int("port", 0, "按端口过滤")
	proto := fs.String("proto", "", "按协议过滤（tcp | udp | icmp | dns）")
	domainContains := fs.String("domain", "", "按 DNS/SNI 域名子串过滤")
	includePackets := fs.Bool("packets", false, "输出逐包明细")
	includePacketsLong := fs.Bool("include-packets", false, "--packets 别名")
	if ok, err := parseSubFlags(fs, args); err != nil || !ok {
		return err
	}
	params := map[string]any{}
	if s := strings.TrimSpace(*iface); s != "" {
		params["iface"] = s
	}
	if *durationSec > 0 {
		params["duration_sec"] = *durationSec
	}
	if *maxPackets > 0 {
		params["max_packets"] = *maxPackets
	}
	if ip := firstNonEmpty(*clientIP, *clientAlias); ip != "" {
		params["client_ip"] = strings.TrimSpace(ip)
	}
	if *port > 0 {
		params["port"] = *port
	}
	if s := strings.TrimSpace(*proto); s != "" {
		params["proto"] = s
	}
	if s := strings.TrimSpace(*domainContains); s != "" {
		params["domain_contains"] = s
	}
	if *includePackets || *includePacketsLong {
		params["include_packets"] = true
	}
	return invokeAndPrintTool(ctx, common, "net_capture", params, stdout)
}

func runCtlProbe(ctx context.Context, common ctlCommonFlags, args []string, stdout, stderr io.Writer) error {
	fs := newSubFlagSet("probe", &common, stderr)
	targetFlag := fs.String("target", "", "探测目标域名或 IP")
	port := fs.Int("port", 0, "目标端口（默认 443）")
	qtype := fs.String("qtype", "", "DNS 查询类型（A | AAAA）")
	mode := fs.String("mode", "", "探测路径（both | direct | proxy | dns）")
	dnsServer := fs.String("dns-server", "", "指定 DNS 服务器地址")
	httpHead := fs.Bool("http-head", false, "执行 HTTP(S) HEAD 请求探测")
	httpPath := fs.String("http-path", "", "HTTP HEAD 路径（默认 /）")
	timeoutMS := fs.Int("timeout-ms", 0, "探测超时毫秒（500..15000）")
	if ok, err := parseSubFlags(fs, args); err != nil || !ok {
		return err
	}
	target := strings.TrimSpace(*targetFlag)
	if target == "" && fs.NArg() > 0 {
		target = strings.TrimSpace(fs.Arg(0))
	}
	if target == "" {
		return errors.New("用法: zteplus-tool ctl probe <target> [--mode both|direct|proxy|dns] [--port 443] [--http-head]")
	}
	params := map[string]any{"target": target}
	if *port > 0 {
		params["port"] = *port
	}
	if s := strings.TrimSpace(*qtype); s != "" {
		params["qtype"] = s
	}
	if s := strings.TrimSpace(*mode); s != "" {
		params["mode"] = s
	}
	if s := strings.TrimSpace(*dnsServer); s != "" {
		params["dns_server"] = s
	}
	if *httpHead {
		params["http_head"] = true
	}
	if s := strings.TrimSpace(*httpPath); s != "" {
		params["http_path"] = s
	}
	if *timeoutMS > 0 {
		params["timeout_ms"] = *timeoutMS
	}
	return invokeAndPrintTool(ctx, common, "net_probe", params, stdout)
}

func runCtlLogs(ctx context.Context, common ctlCommonFlags, args []string, stdout, stderr io.Writer) error {
	fs := newSubFlagSet("logs", &common, stderr)
	source := fs.String("source", "", "日志源（all | init | daemon | core | core_prev | alerts | ai）")
	lines := fs.Int("lines", 0, "每个日志源返回行数（1..300）")
	contains := fs.String("contains", "", "关键字过滤")
	if ok, err := parseSubFlags(fs, args); err != nil || !ok {
		return err
	}
	params := map[string]any{}
	if s := strings.TrimSpace(*source); s != "" {
		params["source"] = s
	}
	if *lines > 0 {
		params["lines"] = *lines
	}
	if s := strings.TrimSpace(*contains); s != "" {
		params["contains"] = s
	}
	return invokeAndPrintTool(ctx, common, "router_logs", params, stdout)
}

func runCtlIptables(ctx context.Context, common ctlCommonFlags, args []string, stdout, stderr io.Writer) error {
	fs := newSubFlagSet("iptables", &common, stderr)
	includeIPv6 := fs.Bool("ipv6", false, "包含 ip6tables 统计")
	tablesCSV := fs.String("tables", "", "逗号分隔表名（如 nat,mangle,filter）")
	includeConntrack := fs.Bool("conntrack", false, "包含 conntrack 连接追踪摘要")
	clientIP := fs.String("client-ip", "", "按客户端 IP 筛选 conntrack")
	clientAlias := fs.String("client", "", "--client-ip 别名")
	port := fs.Int("port", 0, "按端口筛选 conntrack")
	proto := fs.String("proto", "", "按协议筛选 conntrack")
	conntrackLimit := fs.Int("conntrack-limit", 0, "conntrack 条数上限")
	if ok, err := parseSubFlags(fs, args); err != nil || !ok {
		return err
	}
	params := map[string]any{}
	if *includeIPv6 {
		params["include_ipv6"] = true
	}
	if s := strings.TrimSpace(*tablesCSV); s != "" {
		var tables []string
		for _, part := range strings.Split(s, ",") {
			if t := strings.TrimSpace(part); t != "" {
				tables = append(tables, t)
			}
		}
		if len(tables) > 0 {
			params["tables"] = tables
		}
	}
	if *includeConntrack {
		params["include_conntrack"] = true
	}
	if ip := firstNonEmpty(*clientIP, *clientAlias); ip != "" {
		params["client_ip"] = strings.TrimSpace(ip)
	}
	if *port > 0 {
		params["port"] = *port
	}
	if s := strings.TrimSpace(*proto); s != "" {
		params["proto"] = s
	}
	if *conntrackLimit > 0 {
		params["conntrack_limit"] = *conntrackLimit
	}
	return invokeAndPrintTool(ctx, common, "router_iptables_stats", params, stdout)
}

func runCtlExport(ctx context.Context, common ctlCommonFlags, args []string, stdout, stderr io.Writer) error {
	fs := newSubFlagSet("export", &common, stderr)
	outPath := fs.String("out", "", "将导出的 JSON 写入指定文件（0600）")
	if ok, err := parseSubFlags(fs, args); err != nil || !ok {
		return err
	}
	client, _, err := resolveClient(common)
	if err != nil {
		return err
	}
	raw, err := client.CallTool(ctx, "config_export", map[string]any{})
	if err != nil {
		return err
	}
	formatted, err := formatRawJSON(raw, common.Compact)
	if err != nil {
		return err
	}
	if p := strings.TrimSpace(*outPath); p != "" {
		if dir := filepath.Dir(p); dir != "" && dir != "." {
			if err := os.MkdirAll(dir, 0o700); err != nil {
				return err
			}
		}
		if err := os.WriteFile(p, formatted, 0o600); err != nil {
			return err
		}
		return writeJSONValue(stdout, map[string]any{
			"ok":    true,
			"path":  p,
			"bytes": len(formatted),
		}, common.Compact)
	}
	_, err = stdout.Write(formatted)
	return err
}

func runCtlCall(ctx context.Context, common ctlCommonFlags, args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	fs := newSubFlagSet("call", &common, stderr)
	argsFile := fs.String("args-file", "", "从 JSON 文件读取参数对象（传 - 表示从标准输入读取）")
	if ok, err := parseSubFlags(fs, args); err != nil || !ok {
		return err
	}
	if fs.NArg() < 1 {
		return errors.New("用法: zteplus-tool ctl call <tool> ['<json>'] [--args-file FILE|-]")
	}
	toolName := strings.TrimSpace(fs.Arg(0))
	if toolName == "" {
		return errors.New("工具名称不能为空")
	}

	var rawArgs []byte
	if file := strings.TrimSpace(*argsFile); file != "" {
		if fs.NArg() > 1 {
			return errors.New("不能同时提供位置 JSON 参数和 --args-file")
		}
		var err error
		if file == "-" {
			rawArgs, err = io.ReadAll(io.LimitReader(stdin, mcpclient.MaxResponseBytes))
		} else {
			rawArgs, err = os.ReadFile(file)
		}
		if err != nil {
			return fmt.Errorf("读取 --args-file 失败: %w", err)
		}
	} else if fs.NArg() >= 2 {
		rawArgs = []byte(fs.Arg(1))
	}

	params := map[string]any{}
	if trimmed := bytes.TrimSpace(rawArgs); len(trimmed) > 0 {
		if err := json.Unmarshal(trimmed, &params); err != nil {
			return fmt.Errorf("解析工具参数 JSON 失败（需为 JSON 对象）: %w", err)
		}
		if params == nil {
			params = map[string]any{}
		}
	}
	return invokeAndPrintTool(ctx, common, toolName, params, stdout)
}

func invokeAndPrintTool(ctx context.Context, common ctlCommonFlags, toolName string, params map[string]any, stdout io.Writer) error {
	client, _, err := resolveClient(common)
	if err != nil {
		return err
	}
	raw, err := client.CallTool(ctx, toolName, params)
	if err != nil {
		return err
	}
	formatted, err := formatRawJSON(raw, common.Compact)
	if err != nil {
		return err
	}
	_, err = stdout.Write(formatted)
	return err
}

func newSubFlagSet(name string, common *ctlCommonFlags, stderr io.Writer) *flag.FlagSet {
	fs := flag.NewFlagSet("zteplus-tool ctl "+name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	common.register(fs)
	return fs
}

// parseSubFlags reorders flags placed after positional arguments (e.g.
// `probe github.com --mode proxy`) so Go's stdlib FlagSet parses them cleanly.
// Returns (false, nil) when --help was requested.
func parseSubFlags(fs *flag.FlagSet, args []string) (bool, error) {
	reordered := reorderFlags(fs, args)
	if err := fs.Parse(reordered); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return false, nil
		}
		return false, err
	}
	return true, nil
}

type boolFlag interface {
	IsBoolFlag() bool
}

func reorderFlags(fs *flag.FlagSet, args []string) []string {
	var flagsOut []string
	var posOut []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			posOut = append(posOut, args[i+1:]...)
			break
		}
		if len(a) < 2 || a[0] != '-' {
			posOut = append(posOut, a)
			continue
		}
		// Strip one or two leading dashes to inspect the flag name.
		trimmed := strings.TrimPrefix(a, "-")
		trimmed = strings.TrimPrefix(trimmed, "-")
		if trimmed == "" {
			posOut = append(posOut, a)
			continue
		}
		if eq := strings.IndexByte(trimmed, '='); eq >= 0 {
			flagsOut = append(flagsOut, a)
			continue
		}
		f := fs.Lookup(trimmed)
		flagsOut = append(flagsOut, a)
		if f == nil {
			// Unknown flag (or -h/-help): let fs.Parse handle it directly.
			continue
		}
		if bf, ok := f.Value.(boolFlag); ok && bf.IsBoolFlag() {
			continue
		}
		if i+1 < len(args) {
			i++
			flagsOut = append(flagsOut, args[i])
		}
	}
	if len(posOut) == 0 {
		return flagsOut
	}
	out := make([]string, 0, len(flagsOut)+len(posOut)+1)
	out = append(out, flagsOut...)
	out = append(out, "--")
	out = append(out, posOut...)
	return out
}

func writeJSONValue(w io.Writer, v any, compact bool) error {
	var (
		data []byte
		err  error
	)
	if compact {
		data, err = json.Marshal(v)
	} else {
		data, err = json.MarshalIndent(v, "", "  ")
	}
	if err != nil {
		return err
	}
	data = append(data, '\n')
	_, err = w.Write(data)
	return err
}

func formatRawJSON(raw json.RawMessage, compact bool) ([]byte, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return []byte("{}\n"), nil
	}
	var buf bytes.Buffer
	if compact {
		if err := json.Compact(&buf, trimmed); err != nil {
			return append(trimmed, '\n'), nil
		}
	} else {
		if err := json.Indent(&buf, trimmed, "", "  "); err != nil {
			return append(trimmed, '\n'), nil
		}
	}
	buf.WriteByte('\n')
	return buf.Bytes(), nil
}

func ctlUsageError() error {
	return errors.New(ctlUsageText())
}

func ctlUsageText() string {
	return `用法:
  zteplus-tool mcp [--url URL] [--token TOKEN] [--profile-dir DIR] [--work-dir DIR]
      启动 Stdio JSON-RPC 2.0 桥接，将路由器 /api/v1/mcp 工具与 6 个本地工具
      （companion_backups_list / companion_inspect / companion_backup_stock /
      companion_install / companion_restore_stock / companion_rollback_stock_tuning）合并暴露；即使路由器 MCP 离线仍可使用本地工具。

  zteplus-tool ctl [通用选项] <子命令> [子命令参数]

通用选项（配置优先级: 参数 > 环境变量 ZTEPLUS_URL/ZTEPLUS_AI_TOKEN > ai-profile.json > 默认值）:
  --url URL            路由器地址或 MCP 端点（默认 http://192.168.5.1:9099/api/v1/mcp）
  --token TOKEN        AI Bearer 令牌
  --profile-dir DIR    覆盖 ai-profile.json 存放目录
  --compact            以单行紧凑 JSON 输出
  --timeout DURATION   单次 HTTP 请求超时（默认 60s）

子命令:
  login                校验并保存路由器 URL 与 AI 令牌（--url --token [--no-verify]）
  logout               删除本机保存的 ai-profile.json
  tools                列出当前可用的 MCP 工具（受路由器只读/完整模式控制）
  status               查询路由器状态（[--security] [--vendors]）
  doctor               执行一键体检（router_doctor）
  dns-logs             查询 DNS 日志（[--limit] [--domain] [--client] [--action] [--listener real|smart] [--errors-only]）
  adblock-lookup <域>  查询域名是否被去广告拦截或被内网 hosts 覆盖
  connections          查看代理实时连接与命中规则（[--client] [--host] [--rule] [--chain] [--limit] [--rules]）
  capture              按需短时抓包（[--iface] [--duration] [--max-packets] [--client] [--port] [--proto] [--domain] [--packets]）
  probe <目标>         双路径网络探测（[--mode both|direct|proxy|dns] [--port] [--qtype] [--http-head] [--http-path] [--timeout-ms]）
  logs                 查看脱敏运行日志（[--source all|init|daemon|core|core_prev|alerts|ai] [--lines] [--contains]）
  iptables             查看防火墙与 conntrack 统计（[--ipv6] [--tables] [--conntrack] [--client] [--port] [--proto]）
  export               导出脱敏声明式配置（[--out FILE]）
  call <工具> ['<json>']  直接调用任意 MCP 工具（支持 --args-file FILE 或 - 从 stdin 读取 JSON）`
}
