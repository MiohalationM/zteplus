package netcap

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type fakeCmdRunner struct {
	calls   [][]string
	outputs map[string]struct {
		stdout string
		stderr string
		err    error
	}
}

func (f *fakeCmdRunner) Run(_ context.Context, name string, args ...string) ([]byte, []byte, error) {
	call := append([]string{name}, args...)
	f.calls = append(f.calls, call)
	key := strings.Join(call, " ")
	if resp, ok := f.outputs[key]; ok {
		return []byte(resp.stdout), []byte(resp.stderr), resp.err
	}
	return nil, []byte("iptables: No chain/target/match by that name."), errors.New("exit status 1")
}

func TestIPTablesSnapshotNeverPassesWaitAndParsesV4V6(t *testing.T) {
	r := &fakeCmdRunner{
		outputs: map[string]struct {
			stdout string
			stderr string
			err    error
		}{
			"iptables -t nat -v -n -x -L PREROUTING": {
				stdout: `Chain PREROUTING (policy ACCEPT 0 packets, 0 bytes)
    pkts      bytes target     prot opt in     out     source               destination
       5      300 STOCK_RULE all  --  *      *       0.0.0.0/0            0.0.0.0/0
      42     2940 ZTEPLUS_DNS_REDIR all  --  br0    *       0.0.0.0/0            0.0.0.0/0
     120     7200 ZTEPLUS_TCP_REDIR tcp  --  br0    *       0.0.0.0/0            0.0.0.0/0
`,
			},
			"iptables -t nat -v -n -x -L ZTEPLUS_TCP_REDIR": {
				stdout: `Chain ZTEPLUS_TCP_REDIR (1 references)
    pkts      bytes target     prot opt in     out     source               destination
      10      600 RETURN     all  --  *      *       0.0.0.0/0            192.168.0.0/16
     110     6600 REDIRECT   tcp  --  br0    *       0.0.0.0/0            0.0.0.0/0            MAC AA:BB:CC:DD:EE:FF redir ports 7892
`,
			},
			"iptables -t filter -v -n -x -L FORWARD": {
				stdout: `Chain FORWARD (policy ACCEPT 0 packets, 0 bytes)
    pkts      bytes target     prot opt in     out     source               destination
      15      900 ACCEPT     all  --  br0    sidestore 0.0.0.0/0          10.7.0.1
       9      540 OTHER_CHAIN all  --  *      *       0.0.0.0/0            0.0.0.0/0
      88     5280 ZTEPLUS_FWD_GUARD all  --  br0    *       0.0.0.0/0            0.0.0.0/0
`,
			},
			"ip6tables -t filter -v -n -x -L ZTEPLUS_IPV6_ALLOW": {
				stdout: `Chain ZTEPLUS_IPV6_ALLOW (1 references)
    pkts      bytes target     prot in     out     source               destination
      77     9240 ACCEPT     tcp      *      *       ::/0                 ::1234/::ffff:ffff:ffff:ffff  multiport dports 443
`,
			},
		},
	}

	rep, err := IPTablesSnapshot(context.Background(), r, IPTablesOpts{IncludeIPv6: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Errors) != 0 {
		t.Fatalf("unexpected errors (missing chains should not error): %v", rep.Errors)
	}
	// Hard BE5100 redline: NEVER pass -w or --wait.
	for _, call := range r.calls {
		for _, arg := range call {
			if arg == "-w" || arg == "--wait" || strings.HasPrefix(arg, "--wait=") {
				t.Fatalf("forbidden iptables wait flag in call %v", call)
			}
		}
	}

	findChain := func(family, table, chain string) *ChainCounters {
		for i := range rep.Chains {
			c := &rep.Chains[i]
			if c.Family == family && c.Table == table && c.Chain == chain {
				return c
			}
		}
		return nil
	}

	// PREROUTING must filter out STOCK_RULE and preserve real 1-based rule numbers (2 and 3).
	pre := findChain("ipv4", "nat", "PREROUTING")
	if pre == nil || !pre.Present || len(pre.Rules) != 2 || pre.Rules[0].Num != 2 || pre.Rules[0].Target != "ZTEPLUS_DNS_REDIR" || pre.Rules[1].Num != 3 {
		t.Fatalf("PREROUTING mismatch: %+v", pre)
	}
	tcp := findChain("ipv4", "nat", "ZTEPLUS_TCP_REDIR")
	if tcp == nil || !tcp.Present || len(tcp.Rules) != 2 || tcp.Rules[1].Packets != 110 || tcp.Rules[1].Bytes != 6600 || !strings.Contains(tcp.Rules[1].Extra, "redir ports 7892") {
		t.Fatalf("ZTEPLUS_TCP_REDIR mismatch: %+v", tcp)
	}
	// FORWARD keeps both sidestore 10.7.0.1 rule and ZTEPLUS_FWD_GUARD jump.
	fwd := findChain("ipv4", "filter", "FORWARD")
	if fwd == nil || len(fwd.Rules) != 2 || fwd.Rules[0].OutIface != "sidestore" || fwd.Rules[1].Target != "ZTEPLUS_FWD_GUARD" {
		t.Fatalf("FORWARD mismatch: %+v", fwd)
	}
	// Missing optional chain marked Present=false.
	paused := findChain("ipv4", "filter", "ZTEPLUS_PAUSED")
	if paused == nil || paused.Present || len(paused.Rules) != 0 {
		t.Fatalf("ZTEPLUS_PAUSED mismatch: %+v", paused)
	}
	// IPv6 without opt column parsed cleanly.
	v6 := findChain("ipv6", "filter", "ZTEPLUS_IPV6_ALLOW")
	if v6 == nil || !v6.Present || len(v6.Rules) != 1 || v6.Rules[0].Packets != 77 || v6.Rules[0].Destination != "::1234/::ffff:ffff:ffff:ffff" || v6.Rules[0].Extra != "multiport dports 443" {
		t.Fatalf("IPv6 chain mismatch: %+v", v6)
	}

	// Table filter + IncludeIPv6=false.
	repNat, err := IPTablesSnapshot(context.Background(), r, IPTablesOpts{IncludeIPv6: false, Tables: []string{"nat"}})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range repNat.Chains {
		if c.Family != "ipv4" || c.Table != "nat" {
			t.Fatalf("unexpected chain with nat-only ipv4 filter: %+v", c)
		}
	}
}

func TestIPTablesSnapshotLegacyIP6TablesBlankOpt(t *testing.T) {
	r := &fakeCmdRunner{
		outputs: map[string]struct {
			stdout string
			stderr string
			err    error
		}{
			"ip6tables -t filter -v -n -x -L INPUT": {
				stdout: `Chain INPUT (policy ACCEPT 10 packets, 800 bytes)
    pkts      bytes target     prot opt in     out     source               destination
       3      240 STOCK_V6   all      *      *       ::/0                 ::/0
       0        0 ZTEPLUS_SEC_GUARD tcp      *      *       ::/0                 ::/0                 multiport dports 1053,1054,1055,8085,8086,9099
      12      960 ZTEPLUS_DNS6_GUARD udp      br0    *       ::/0                 ::/0                 udp dpt:53
`,
			},
			"ip6tables -t filter -v -n -x -L ZTEPLUS_SEC_GUARD": {
				stdout: `Chain ZTEPLUS_SEC_GUARD (1 references)
    pkts      bytes target     prot opt in     out     source               destination
       0        0 RETURN     all      lo     *       ::/0                 ::/0
       5      400 DROP       all      *      *       ::/0                 ::/0
`,
			},
			"ip6tables -t filter -v -n -x -L ZTEPLUS_DNS6_GUARD": {
				stdout: `Chain ZTEPLUS_DNS6_GUARD (4 references)
    pkts      bytes target     prot opt in     out     source               destination
      12      960 REJECT     udp      *      *       ::/0                 ::/0                 udp dpt:53 reject-with icmp6-port-unreachable
`,
			},
		},
	}

	rep, err := IPTablesSnapshot(context.Background(), r, IPTablesOpts{IncludeIPv6: true, Tables: []string{"filter"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Errors) != 0 {
		t.Fatalf("unexpected errors: %v", rep.Errors)
	}

	findChain := func(family, table, chain string) *ChainCounters {
		for i := range rep.Chains {
			c := &rep.Chains[i]
			if c.Family == family && c.Table == table && c.Chain == chain {
				return c
			}
		}
		return nil
	}

	inp := findChain("ipv6", "filter", "INPUT")
	if inp == nil || !inp.Present || len(inp.Rules) != 2 {
		t.Fatalf("ipv6 INPUT mismatch: %+v", inp)
	}
	gotIn := inp.Rules[0]
	wantIn := RuleCounter{
		Num:         2,
		Packets:     0,
		Bytes:       0,
		Target:      "ZTEPLUS_SEC_GUARD",
		Proto:       "tcp",
		InIface:     "*",
		OutIface:    "*",
		Source:      "::/0",
		Destination: "::/0",
		Extra:       "multiport dports 1053,1054,1055,8085,8086,9099",
	}
	if gotIn != wantIn {
		t.Fatalf("ipv6 INPUT rule mismatch:\n got: %+v\nwant: %+v", gotIn, wantIn)
	}
	wantDNS6Jump := RuleCounter{
		Num:         3,
		Packets:     12,
		Bytes:       960,
		Target:      "ZTEPLUS_DNS6_GUARD",
		Proto:       "udp",
		InIface:     "br0",
		OutIface:    "*",
		Source:      "::/0",
		Destination: "::/0",
		Extra:       "udp dpt:53",
	}
	if inp.Rules[1] != wantDNS6Jump {
		t.Fatalf("ipv6 INPUT ZTEPLUS_DNS6_GUARD jump mismatch:\n got: %+v\nwant: %+v", inp.Rules[1], wantDNS6Jump)
	}

	dns6 := findChain("ipv6", "filter", "ZTEPLUS_DNS6_GUARD")
	if dns6 == nil || !dns6.Present || len(dns6.Rules) != 1 {
		t.Fatalf("ipv6 ZTEPLUS_DNS6_GUARD mismatch: %+v", dns6)
	}
	wantDNS6 := RuleCounter{
		Num:         1,
		Packets:     12,
		Bytes:       960,
		Target:      "REJECT",
		Proto:       "udp",
		InIface:     "*",
		OutIface:    "*",
		Source:      "::/0",
		Destination: "::/0",
		Extra:       "udp dpt:53 reject-with icmp6-port-unreachable",
	}
	if dns6.Rules[0] != wantDNS6 {
		t.Fatalf("ipv6 ZTEPLUS_DNS6_GUARD rule mismatch:\n got: %+v\nwant: %+v", dns6.Rules[0], wantDNS6)
	}

	sec := findChain("ipv6", "filter", "ZTEPLUS_SEC_GUARD")
	if sec == nil || !sec.Present || len(sec.Rules) != 2 {
		t.Fatalf("ipv6 ZTEPLUS_SEC_GUARD mismatch (must not drop 8-token rules): %+v", sec)
	}
	wantSec := []RuleCounter{
		{Num: 1, Packets: 0, Bytes: 0, Target: "RETURN", Proto: "all", InIface: "lo", OutIface: "*", Source: "::/0", Destination: "::/0"},
		{Num: 2, Packets: 5, Bytes: 400, Target: "DROP", Proto: "all", InIface: "*", OutIface: "*", Source: "::/0", Destination: "::/0"},
	}
	for i, want := range wantSec {
		if sec.Rules[i] != want {
			t.Fatalf("ipv6 ZTEPLUS_SEC_GUARD rule[%d] mismatch:\n got: %+v\nwant: %+v", i, sec.Rules[i], want)
		}
	}
}

func TestParseIPTablesRulesIPv6WithExplicitOptTokens(t *testing.T) {
	out := `Chain ZTEPLUS_IPV6_ALLOW (1 references)
    pkts      bytes target     prot opt in     out     source               destination
      12      960 ACCEPT     tcp  --  br0    ppp0    ::/0                 2001:db8::/32        multiport dports 443
       4      320 DROP       all  -f  *      *       ::/0                 ::/0
       1       80 RETURN     udp  !f  lo     *       ::1/128              ::1/128
`
	rules := parseIPTablesRules(out, "ipv6")
	if len(rules) != 3 {
		t.Fatalf("expected 3 rules, got %d: %+v", len(rules), rules)
	}
	want := []RuleCounter{
		{Num: 1, Packets: 12, Bytes: 960, Target: "ACCEPT", Proto: "tcp", InIface: "br0", OutIface: "ppp0", Source: "::/0", Destination: "2001:db8::/32", Extra: "multiport dports 443"},
		{Num: 2, Packets: 4, Bytes: 320, Target: "DROP", Proto: "all", InIface: "*", OutIface: "*", Source: "::/0", Destination: "::/0"},
		{Num: 3, Packets: 1, Bytes: 80, Target: "RETURN", Proto: "udp", InIface: "lo", OutIface: "*", Source: "::1/128", Destination: "::1/128"},
	}
	for i := range want {
		if rules[i] != want[i] {
			t.Fatalf("rule[%d] mismatch:\n got: %+v\nwant: %+v", i, rules[i], want[i])
		}
	}
}

func TestConntrackSnapshotStreamingAndFilters(t *testing.T) {
	dir := t.TempDir()
	ctPath := filepath.Join(dir, "nf_conntrack")
	maxPath := filepath.Join(dir, "nf_conntrack_max")
	fixture := strings.Join([]string{
		"ipv4     2 tcp      6 431999 ESTABLISHED src=192.168.5.10 dst=142.250.1.1 sport=52001 dport=443 packets=10 bytes=1200 src=142.250.1.1 dst=100.64.0.2 sport=443 dport=52001 packets=12 bytes=8400 [ASSURED] mark=0x100000 use=2",
		"ipv4     2 udp      17 28 src=192.168.5.10 dst=192.168.5.1 sport=53000 dport=53 packets=1 bytes=64 src=192.168.5.1 dst=192.168.5.10 sport=53 dport=53000 packets=1 bytes=96 mark=0 use=2",
		"ipv4     2 udp      17 170 src=192.168.5.20 dst=1.1.1.1 sport=54000 dport=443 packets=4 bytes=500 src=1.1.1.1 dst=100.64.0.2 sport=443 dport=54000 packets=3 bytes=400 [ASSURED] mark=0 use=2",
		"ipv6     10 tcp     6 300 TIME_WAIT src=2001:db8::10 dst=2606:4700::1 sport=55000 dport=443 src=2606:4700::1 dst=2001:db8::10 sport=443 dport=55000 [ASSURED] mark=0 use=1",
	}, "\n") + "\n"
	if err := os.WriteFile(ctPath, []byte(fixture), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(maxPath, []byte("20000\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	rep, err := ConntrackSnapshot(ConntrackOpts{
		ProcPath: ctPath,
		MaxPath:  maxPath,
		ClientIP: "192.168.5.10",
		Port:     443,
		Proto:    "tcp",
	})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Total != 4 || rep.Max != 20000 || rep.Matched != 1 || rep.Truncated || len(rep.Entries) != 1 {
		t.Fatalf("filtered conntrack mismatch: %+v", rep)
	}
	e := rep.Entries[0]
	if e.Proto != "tcp" || e.State != "ESTABLISHED" || e.TimeoutS != 431999 ||
		e.OrigSrc != "192.168.5.10" || e.OrigDst != "142.250.1.1" || e.OrigSport != 52001 || e.OrigDport != 443 ||
		e.ReplySrc != "142.250.1.1" || e.ReplyDst != "100.64.0.2" ||
		e.Packets != 22 || e.Bytes != 9600 || e.Mark != "0x100000" || !e.Assured {
		t.Fatalf("entry mismatch: %+v", e)
	}

	// Limit truncation test.
	rep2, err := ConntrackSnapshot(ConntrackOpts{ProcPath: ctPath, MaxPath: maxPath, Limit: 2})
	if err != nil {
		t.Fatal(err)
	}
	if rep2.Total != 4 || rep2.Matched != 4 || !rep2.Truncated || len(rep2.Entries) != 2 {
		t.Fatalf("truncation mismatch: %+v", rep2)
	}
}

func TestTailLogsAllowlistTruncationFilterAndScrub(t *testing.T) {
	dir := t.TempDir()
	logDir := filepath.Join(dir, "logs")
	if err := os.MkdirAll(logDir, 0o755); err != nil {
		t.Fatal(err)
	}

	// Invalid / traversal / retired sources must be rejected.
	for _, bad := range []string{"", "../etc/passwd", "shadow", "core", "core_prev", "core.log"} {
		if _, err := TailLogs(LogTailOpts{RuntimeDir: dir, Source: bad}); err == nil {
			t.Fatalf("accepted forbidden log source %q", bad)
		}
	}

	// Missing allowlisted file returns Exists=false without error.
	missing, err := TailLogs(LogTailOpts{RuntimeDir: dir, Source: "init"})
	if err != nil || missing.Exists || missing.File != "init.log" || len(missing.Lines) != 0 {
		t.Fatalf("missing log mismatch: %+v err=%v", missing, err)
	}

	lines := []string{
		"line 01 startup ok",
		"line 02 Authorization: Bearer super-secret-token-123",
		"line 03 WARN password=my-pass secret=\"top-secret\" token=abc123 api_key=xyz999",
		"line 04 INFO core ready",
		"line 05 WARN dns timeout",
	}
	body := strings.Join(lines, "\n") + "\n"
	if err := os.WriteFile(filepath.Join(logDir, "daemon.log"), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}

	// Scrubbing + line cap.
	rep, err := TailLogs(LogTailOpts{
		RuntimeDir:   dir,
		Source:       "daemon",
		Lines:        4,
		ScrubSecrets: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !rep.Exists || !rep.Truncated || len(rep.Lines) != 4 || rep.SizeBytes != int64(len(body)) {
		t.Fatalf("tail mismatch: %+v", rep)
	}
	joined := strings.Join(rep.Lines, "\n")
	for _, leaked := range []string{"super-secret-token-123", "my-pass", "top-secret", "abc123", "xyz999"} {
		if strings.Contains(joined, leaked) {
			t.Fatalf("secret %q leaked after ScrubSecrets:\n%s", leaked, joined)
		}
	}
	if !strings.Contains(joined, "[REDACTED]") {
		t.Fatalf("expected [REDACTED] markers:\n%s", joined)
	}

	// Substring filter.
	repWarn, err := TailLogs(LogTailOpts{
		RuntimeDir: dir,
		Source:     "daemon",
		Contains:   "warn",
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(repWarn.Lines) != 2 || !strings.Contains(repWarn.Lines[1], "dns timeout") {
		t.Fatalf("contains filter mismatch: %+v", repWarn.Lines)
	}

	// MaxBytes seek truncation drops partial first line.
	repBytes, err := TailLogs(LogTailOpts{
		RuntimeDir: dir,
		Source:     "daemon",
		MaxBytes:   45,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !repBytes.Truncated || len(repBytes.Lines) != 1 || repBytes.Lines[0] != "line 05 WARN dns timeout" {
		t.Fatalf("max_bytes seek mismatch: %+v", repBytes)
	}
}

func TestScrubSecretsRedactsJSONHATokensAndQueryParams(t *testing.T) {
	raw := `{"ha_token":"synth-ha-secret-111","token":"synth-json-tok-222","password":"synth-pw-333"} ` +
		`Authorization: Bearer synth-bearer-444 ` +
		`https://example.invalid/feed?token=synth-qs-555&foo=bar ` +
		`https://api.telegram.org/bot123456:SYNTH_BOT_TOKEN_666/sendMessage ` +
		`https://user:synth-pass-777@host.invalid/path`
	got := ScrubSecrets(raw)
	for _, secret := range []string{
		"synth-ha-secret-111",
		"synth-json-tok-222",
		"synth-pw-333",
		"synth-bearer-444",
		"synth-qs-555",
		"SYNTH_BOT_TOKEN_666",
		"synth-pass-777",
	} {
		if strings.Contains(got, secret) {
			t.Fatalf("ScrubSecrets leaked %q in %q", secret, got)
		}
	}
	if !strings.Contains(got, "[REDACTED]") {
		t.Fatalf("expected [REDACTED] markers in %q", got)
	}
}
