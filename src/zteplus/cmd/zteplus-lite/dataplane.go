package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	chainDNSRedir  = "ZTEPLUS_DNS_REDIR"
	chainDNS6Guard = "ZTEPLUS_DNS6_GUARD"
	chainLiteGuard = "ZTEPLUS_LITE_GUARD"
	chainPaused    = "ZTEPLUS_PAUSED"
)

type CmdRunner interface {
	Run(ctx context.Context, name string, args ...string) (string, error)
}

type OSRunner struct{}

func findBin(name string) string {
	if strings.ContainsRune(name, '/') {
		return name
	}
	for _, dir := range []string{"/sbin", "/usr/sbin", "/bin", "/usr/bin"} {
		p := dir + "/" + name
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			return p
		}
	}
	return name
}

func isXtablesLockErr(name string, exitCode int, out string) bool {
	base := name
	if idx := strings.LastIndexByte(base, '/'); idx >= 0 {
		base = base[idx+1:]
	}
	if base != "iptables" && base != "ip6tables" {
		return false
	}
	if exitCode == 4 {
		return true
	}
	low := strings.ToLower(out)
	return strings.Contains(low, "xtables lock") ||
		strings.Contains(low, "resource temporarily unavailable") ||
		strings.Contains(low, "eagain")
}

func isLockError(bin string, err error) bool {
	if err == nil {
		return false
	}
	msg := err.Error()
	if isXtablesLockErr(bin, 0, msg) {
		return true
	}
	return strings.Contains(msg, ": exit 4 (") || strings.HasSuffix(msg, ": exit 4")
}

func (OSRunner) Run(ctx context.Context, name string, args ...string) (string, error) {
	const maxRetries = 3
	for attempt := 0; ; attempt++ {
		out, exitCode, err := runCmdOnce(ctx, name, args...)
		if err == nil || attempt >= maxRetries || ctx.Err() != nil || !isXtablesLockErr(name, exitCode, out) {
			return out, err
		}
		delay := time.Duration(50<<attempt) * time.Millisecond
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return out, err
		case <-timer.C:
		}
	}
}

func runCmdOnce(ctx context.Context, name string, args ...string) (string, int, error) {
	bin := findBin(name)
	pr, pw, err := os.Pipe()
	if err != nil {
		return "", -1, err
	}
	devNull, _ := os.Open(os.DevNull)
	argv := append([]string{bin}, args...)
	proc, err := os.StartProcess(bin, argv, &os.ProcAttr{
		Files: []*os.File{devNull, pw, pw},
		Env:   os.Environ(),
	})
	_ = pw.Close()
	if devNull != nil {
		_ = devNull.Close()
	}
	if err != nil {
		_ = pr.Close()
		return "", -1, fmt.Errorf("%s: %w", name, err)
	}
	done := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			_ = proc.Kill()
		case <-done:
		}
	}()
	outBytes, _ := io.ReadAll(io.LimitReader(pr, 32<<10))
	_ = pr.Close()
	st, werr := proc.Wait()
	close(done)
	out := string(outBytes)
	if werr != nil {
		return out, -1, fmt.Errorf("%s: %w (%s)", name, werr, strings.TrimSpace(out))
	}
	if !st.Success() {
		return out, st.ExitCode(), fmt.Errorf("%s %s: exit %d (%s)", name, strings.Join(args, " "), st.ExitCode(), strings.TrimSpace(out))
	}
	return out, 0, nil
}

type DataplaneStatus struct {
	IPv4HijackActive bool   `json:"ipv4_hijack_active"`
	IPv4Error        string `json:"ipv4_error,omitempty"`
	IPv6GuardActive  bool   `json:"ipv6_guard_active"`
	IPv6GuardStatus  string `json:"ipv6_guard_status"` // "active", "off", "unavailable"
	IPv6Error        string `json:"ipv6_error,omitempty"`
	LiteGuardActive  bool   `json:"lite_guard_active"`
	LiteGuardError   string `json:"lite_guard_error,omitempty"`
	PausedActive     bool   `json:"paused_active"`
	PausedCount      int    `json:"paused_count"`
	PausedError      string `json:"paused_error,omitempty"`
	LastReconcile    string `json:"last_reconcile,omitempty"`
}

type Dataplane struct {
	runner     CmdRunner
	mu         sync.Mutex
	closed     bool
	status     DataplaneStatus
	lastLogSig string
	lastHadErr bool
}

func NewDataplane(runner CmdRunner) *Dataplane {
	if runner == nil {
		runner = OSRunner{}
	}
	return &Dataplane{
		runner: runner,
		status: DataplaneStatus{IPv6GuardStatus: "off"},
	}
}

func (d *Dataplane) Status() DataplaneStatus {
	d.mu.Lock()
	st := d.status
	d.mu.Unlock()
	return st
}

// Reconcile converges iptables/ip6tables rules to match cfg without flushing healthy chains.
// ZTEPLUS_LITE_GUARD restricts HTTP/DNS ports to lo and LAN regardless of dns_hijack and fails closed.
// If dns_hijack is false, both IPv4 redirect and IPv6 DNS guard are removed cleanly.
func (d *Dataplane) Reconcile(ctx context.Context, cfg Config) DataplaneStatus {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		return d.status
	}

	lan := cfg.LANInterface
	if lan == "" {
		lan = "br0"
	}
	bypassMACs := cleanBypassMACs(cfg.BypassMACs)
	pausedMACs := cleanBypassMACs(cfg.PausedMACs)
	httpPort := extractPort(cfg.ListenHTTP, DefaultHTTPPort)
	dnsPort := extractPort(cfg.ListenDNS, DefaultDNSPort)
	st := DataplaneStatus{
		IPv6GuardStatus: "off",
		LastReconcile:   time.Now().Format("15:04:05"),
	}

	if err := d.applyGuardLocked(ctx, lan, httpPort, dnsPort); err != nil {
		st.LiteGuardError = err.Error()
		// Fail-closed: never tear down an existing ZTEPLUS_LITE_GUARD on error.
	} else {
		st.LiteGuardActive = true
	}

	if len(pausedMACs) > 0 {
		if err := d.applyPausedLocked(ctx, lan, pausedMACs); err != nil {
			st.PausedError = err.Error()
		} else {
			st.PausedActive = true
			st.PausedCount = len(pausedMACs)
		}
	} else if d.status.PausedActive {
		d.removePausedLocked(ctx)
	} else {
		d.removePausedIfPresentLocked(ctx)
	}

	if !cfg.DNSHijack {
		d.removeIPv4Locked(ctx)
		d.removeIPv6Locked(ctx)
	} else {
		if err := d.applyIPv4Locked(ctx, lan, dnsPort, bypassMACs); err != nil {
			st.IPv4Error = err.Error()
			if !isLockError("iptables", err) {
				d.removeIPv4Locked(ctx)
			}
		} else {
			st.IPv4HijackActive = true
		}

		if cfg.IPv6DNSGuard {
			if err := d.applyIPv6Locked(ctx, lan, bypassMACs, len(pausedMACs) > 0); err != nil {
				st.IPv6GuardStatus = "unavailable"
				st.IPv6Error = err.Error()
				if !isLockError("ip6tables", err) {
					d.removeIPv6Locked(ctx)
				}
			} else {
				st.IPv6GuardActive = true
				st.IPv6GuardStatus = "active"
			}
		} else {
			d.removeIPv6Locked(ctx)
			st.IPv6GuardStatus = "off"
		}
	}

	d.recordStatusLocked(st)
	return st
}

func (d *Dataplane) recordStatusLocked(st DataplaneStatus) {
	d.status = st
	sig := fmt.Sprintf("g=%v:%s|v4=%v:%s|v6=%s:%s|p=%v:%d:%s",
		st.LiteGuardActive, st.LiteGuardError,
		st.IPv4HijackActive, st.IPv4Error,
		st.IPv6GuardStatus, st.IPv6Error,
		st.PausedActive, st.PausedCount, st.PausedError)
	hasErr := st.LiteGuardError != "" || st.IPv4Error != "" || st.IPv6Error != "" || st.PausedError != ""
	if sig != d.lastLogSig && (hasErr || d.lastHadErr) {
		logMsg("dataplane state change: guard=%v(%s) ipv4=%v(%s) ipv6=%s(%s) paused=%v/%d(%s)",
			st.LiteGuardActive, st.LiteGuardError,
			st.IPv4HijackActive, st.IPv4Error,
			st.IPv6GuardStatus, st.IPv6Error,
			st.PausedActive, st.PausedCount, st.PausedError)
	}
	d.lastLogSig = sig
	d.lastHadErr = hasErr
}

// Remove unconditionally flushes and deletes all zteplus-lite firewall rules.
func (d *Dataplane) Remove(ctx context.Context) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.closed = true
	d.removeGuardLocked(ctx)
	d.removePausedLocked(ctx)
	d.removeIPv4Locked(ctx)
	d.removeIPv6Locked(ctx)
	d.status = DataplaneStatus{
		IPv6GuardStatus: "off",
		LastReconcile:   time.Now().Format("15:04:05"),
	}
	d.lastLogSig = ""
	d.lastHadErr = false
}

var markReturnRule = []string{"-m", "mark", "!", "--mark", "0/0xffffffff", "-j", "RETURN"}

func (d *Dataplane) applyGuardLocked(ctx context.Context, lan string, httpPort, dnsPort int) error {
	hp := strconv.Itoa(httpPort)
	dp := strconv.Itoa(dnsPort)
	rules := [][]string{
		{"-i", "lo", "-j", "RETURN"},
		{"-i", lan, "-j", "RETURN"},
		{"-p", "tcp", "--dport", hp, "-j", "DROP"},
		{"-p", "udp", "--dport", dp, "-j", "DROP"},
		{"-p", "tcp", "--dport", dp, "-j", "DROP"},
	}
	return d.ensureChainLocked(ctx, "iptables", "filter", chainLiteGuard, rules, "INPUT")
}

func (d *Dataplane) removeGuardLocked(ctx context.Context) {
	d.removeChainLocked(ctx, "iptables", "filter", chainLiteGuard, "INPUT")
}

func cleanBypassMACs(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, raw := range in {
		mac, err := normalizeMAC(raw)
		if err != nil || mac == "00:00:00:00:00:00" || mac == "FF:FF:FF:FF:FF:FF" {
			continue
		}
		if _, dup := seen[mac]; dup {
			continue
		}
		seen[mac] = struct{}{}
		out = append(out, mac)
		if len(out) >= maxBypassMACs {
			break
		}
	}
	sortStrings(out)
	return out
}

func (d *Dataplane) applyIPv4Locked(ctx context.Context, lan string, dnsPort int, bypassMACs []string) error {
	portStr := strconv.Itoa(dnsPort)
	rules := make([][]string, 0, 3+len(bypassMACs))
	rules = append(rules, markReturnRule)
	for _, mac := range bypassMACs {
		rules = append(rules, []string{"-m", "mac", "--mac-source", mac, "-j", "RETURN"})
	}
	rules = append(rules,
		[]string{"-i", lan, "-p", "udp", "--dport", "53", "-j", "REDIRECT", "--to-ports", portStr},
		[]string{"-i", lan, "-p", "tcp", "--dport", "53", "-j", "REDIRECT", "--to-ports", portStr},
	)
	return d.ensureChainLocked(ctx, "iptables", "nat", chainDNSRedir, rules, "PREROUTING")
}

func (d *Dataplane) removeIPv4Locked(ctx context.Context) {
	d.removeChainLocked(ctx, "iptables", "nat", chainDNSRedir, "PREROUTING")
}

func (d *Dataplane) applyPausedLocked(ctx context.Context, lan string, pausedMACs []string) error {
	rules := make([][]string, 0, len(pausedMACs))
	for _, mac := range pausedMACs {
		rules = append(rules, []string{"-i", lan, "-m", "mac", "--mac-source", mac, "-j", "DROP"})
	}
	if err := d.ensureChainLocked(ctx, "iptables", "filter", chainPaused, rules, "FORWARD"); err != nil {
		return err
	}
	// Best-effort IPv6 pause enforcement; IPv6 unavailability must not break IPv4 pause.
	_ = d.ensureChainLocked(ctx, "ip6tables", "filter", chainPaused, rules, "FORWARD")
	return nil
}

func (d *Dataplane) removePausedLocked(ctx context.Context) {
	d.removeChainLocked(ctx, "iptables", "filter", chainPaused, "FORWARD")
	d.removeChainLocked(ctx, "ip6tables", "filter", chainPaused, "FORWARD")
}

func (d *Dataplane) removePausedIfPresentLocked(ctx context.Context) {
	for _, bin := range [...]string{"iptables", "ip6tables"} {
		out, err := d.runner.Run(ctx, bin, "-t", "filter", "-S", chainPaused)
		if err == nil && strings.Contains(out, chainPaused) {
			d.removeChainLocked(ctx, bin, "filter", chainPaused, "FORWARD")
			continue
		}
		if isLockError(bin, err) {
			continue
		}
		fout, ferr := d.runner.Run(ctx, bin, "-t", "filter", "-S", "FORWARD")
		if ferr == nil && strings.Contains(fout, "-j "+chainPaused) {
			d.removeChainLocked(ctx, bin, "filter", chainPaused, "FORWARD")
		}
	}
}

func (d *Dataplane) applyIPv6Locked(ctx context.Context, lan string, bypassMACs []string, hasPaused bool) error {
	rules := make([][]string, 0, 5+len(bypassMACs))
	rules = append(rules, markReturnRule)
	for _, mac := range bypassMACs {
		rules = append(rules, []string{"-m", "mac", "--mac-source", mac, "-j", "RETURN"})
	}
	rules = append(rules,
		[]string{"-i", lan, "-p", "udp", "--dport", "53", "-j", "REJECT", "--reject-with", "icmp6-port-unreachable"},
		[]string{"-i", lan, "-p", "udp", "--dport", "853", "-j", "REJECT", "--reject-with", "icmp6-port-unreachable"},
		[]string{"-i", lan, "-p", "tcp", "--dport", "53", "-j", "REJECT", "--reject-with", "icmp6-port-unreachable"},
		[]string{"-i", lan, "-p", "tcp", "--dport", "853", "-j", "REJECT", "--reject-with", "icmp6-port-unreachable"},
	)
	if err := d.ensureChainTopLocked(ctx, "ip6tables", "filter", chainDNS6Guard, rules, 1, "INPUT"); err != nil {
		return err
	}
	fwdMaxPos := 1
	if hasPaused {
		fwdMaxPos = 2
	}
	return d.ensureJumpAtTop(ctx, "ip6tables", "filter", "FORWARD", chainDNS6Guard, fwdMaxPos)
}

func (d *Dataplane) removeIPv6Locked(ctx context.Context) {
	d.removeChainLocked(ctx, "ip6tables", "filter", chainDNS6Guard, "INPUT", "FORWARD")
}

func (d *Dataplane) ensureChainLocked(ctx context.Context, bin, table, chain string, rules [][]string, parents ...string) error {
	return d.ensureChainTopLocked(ctx, bin, table, chain, rules, 1, parents...)
}

func (d *Dataplane) ensureChainTopLocked(ctx context.Context, bin, table, chain string, rules [][]string, maxPos int, parents ...string) error {
	out, err := d.runner.Run(ctx, bin, "-t", table, "-S", chain)
	if err != nil {
		if isLockError(bin, err) {
			return err
		}
	}
	healthy := err == nil && chainRulesMatch(out, chain, rules)
	if !healthy {
		_, _ = d.runner.Run(ctx, bin, "-t", table, "-N", chain)
		if _, err := d.runner.Run(ctx, bin, "-t", table, "-F", chain); err != nil {
			return err
		}
		for _, r := range rules {
			args := append([]string{"-t", table, "-A", chain}, r...)
			if _, err := d.runner.Run(ctx, bin, args...); err != nil {
				return err
			}
		}
	}
	for _, parent := range parents {
		if err := d.ensureJumpAtTop(ctx, bin, table, parent, chain, maxPos); err != nil {
			return err
		}
	}
	return nil
}

func chainRulesMatch(out, chain string, want [][]string) bool {
	prefix := "-A " + chain + " "
	var got []string
	for _, rawLine := range strings.Split(out, "\n") {
		line := strings.TrimSpace(rawLine)
		if !strings.HasPrefix(line, prefix) {
			continue
		}
		got = append(got, normalizeRuleSpec(strings.Fields(strings.TrimPrefix(line, prefix))))
	}
	if len(got) != len(want) {
		return false
	}
	for i := range want {
		if got[i] != normalizeRuleSpec(want[i]) {
			return false
		}
	}
	return true
}

func normalizeRuleSpec(fields []string) string {
	out := make([]string, 0, len(fields))
	var proto string
	for i := 0; i < len(fields); i++ {
		tok := fields[i]
		if tok == "-p" && i+1 < len(fields) {
			proto = fields[i+1]
			out = append(out, tok, proto)
			i++
			continue
		}
		// iptables -S emits implicit "-m tcp" / "-m udp" after "-p tcp" / "-p udp".
		if tok == "-m" && i+1 < len(fields) && (fields[i+1] == "tcp" || fields[i+1] == "udp") && fields[i+1] == proto {
			i++
			continue
		}
		// ip6tables v1.4.13 -S emits "--mark 0x0" instead of "--mark 0/0xffffffff".
		if tok == "--mark" && i+1 < len(fields) && isZeroFullMark(fields[i+1]) {
			out = append(out, tok, "0x0/0xffffffff")
			i++
			continue
		}
		// Normalize MAC hex case from iptables/ip6tables -S output.
		if tok == "--mac-source" && i+1 < len(fields) {
			out = append(out, tok, strings.ToUpper(fields[i+1]))
			i++
			continue
		}
		out = append(out, tok)
	}
	// Canonicalize -d <cidr> before -i <iface> (iptables v1.4.13 -S emits -d before -i).
	iPos, dPos := -1, -1
	for i := 0; i+1 < len(out); i++ {
		if out[i] == "-i" && iPos < 0 {
			iPos = i
		} else if out[i] == "-d" && dPos < 0 {
			dPos = i
		}
	}
	if iPos >= 0 && dPos > iPos {
		dPair := []string{out[dPos], out[dPos+1]}
		copy(out[iPos+2:dPos+2], out[iPos:dPos])
		out[iPos], out[iPos+1] = dPair[0], dPair[1]
	}
	return strings.Join(out, " ")
}

func isZeroFullMark(tok string) bool {
	valStr, maskStr, hasMask := strings.Cut(tok, "/")
	val, err := strconv.ParseUint(valStr, 0, 32)
	if err != nil || val != 0 {
		return false
	}
	if !hasMask {
		return true
	}
	mask, err := strconv.ParseUint(maskStr, 0, 32)
	return err == nil && mask == 0xffffffff
}

func (d *Dataplane) removeChainLocked(ctx context.Context, bin, table, chain string, parents ...string) {
	for _, p := range parents {
		d.deleteAllJumps(ctx, bin, table, p, chain)
	}
	_, _ = d.runner.Run(ctx, bin, "-t", table, "-F", chain)
	_, _ = d.runner.Run(ctx, bin, "-t", table, "-X", chain)
}

func (d *Dataplane) ensureJumpAtTop(ctx context.Context, bin, table, parent, target string, maxPos int) error {
	out, err := d.runner.Run(ctx, bin, "-t", table, "-S", parent)
	if err == nil {
		count := 0
		inRange := false
		ruleIdx := 0
		exactJump := "-A " + parent + " -j " + target
		for _, rawLine := range strings.Split(out, "\n") {
			line := strings.TrimSpace(rawLine)
			if !strings.HasPrefix(line, "-A "+parent+" ") {
				continue
			}
			ruleIdx++
			if line == exactJump {
				count++
				if ruleIdx <= maxPos {
					inRange = true
				}
			}
		}
		if count == 1 && inRange {
			return nil
		}
		if count > 0 {
			d.deleteAllJumps(ctx, bin, table, parent, target)
		}
		remaining := ruleIdx - count
		pos := "1"
		if maxPos > 1 {
			wantPos := maxPos
			if wantPos > remaining+1 {
				wantPos = remaining + 1
			}
			if wantPos < 1 {
				wantPos = 1
			}
			pos = strconv.Itoa(wantPos)
		}
		_, err = d.runner.Run(ctx, bin, "-t", table, "-I", parent, pos, "-j", target)
		return err
	}
	if isLockError(bin, err) {
		return err
	}
	if _, cerr := d.runner.Run(ctx, bin, "-t", table, "-C", parent, "-j", target); cerr == nil {
		return nil
	}
	_, err = d.runner.Run(ctx, bin, "-t", table, "-I", parent, "1", "-j", target)
	return err
}

func (d *Dataplane) deleteAllJumps(ctx context.Context, bin, table, parent, target string) {
	for i := 0; i < 8; i++ {
		if _, err := d.runner.Run(ctx, bin, "-t", table, "-D", parent, "-j", target); err != nil {
			break
		}
	}
}
