package stewards

import (
	"context"
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
)

func ipv4Checksum(hdr []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(hdr); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(hdr[i : i+2]))
	}
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}

func tcpChecksum(src, dst, seg []byte) uint16 {
	var sum uint32
	for i := 0; i < 4; i += 2 {
		sum += uint32(binary.BigEndian.Uint16(src[i : i+2]))
		sum += uint32(binary.BigEndian.Uint16(dst[i : i+2]))
	}
	sum += uint32(6) // IPPROTO_TCP
	sum += uint32(len(seg))
	for i := 0; i+1 < len(seg); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(seg[i : i+2]))
	}
	if len(seg)%2 == 1 {
		sum += uint32(seg[len(seg)-1]) << 8
	}
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}

func buildTestIPv4TCP(src, dst [4]byte) []byte {
	pkt := make([]byte, 40) // 20B IPv4 + 20B TCP
	pkt[0] = 0x45           // IPv4, IHL=5 (20B)
	binary.BigEndian.PutUint16(pkt[2:4], 40)
	pkt[8] = 64 // TTL
	pkt[9] = 6  // TCP
	copy(pkt[12:16], src[:])
	copy(pkt[16:20], dst[:])
	binary.BigEndian.PutUint16(pkt[10:12], ipv4Checksum(pkt[:20]))
	// TCP ports + data offset=5 (20B)
	binary.BigEndian.PutUint16(pkt[20:22], 51234)
	binary.BigEndian.PutUint16(pkt[22:24], 62078) // lockdownd port
	pkt[32] = 0x50
	binary.BigEndian.PutUint16(pkt[36:38], tcpChecksum(pkt[12:16], pkt[16:20], pkt[20:40]))
	return pkt
}

func TestReflectSideStorePacketSwapsAndPreservesChecksums(t *testing.T) {
	pkt := buildTestIPv4TCP([4]byte{192, 168, 5, 11}, [4]byte{10, 7, 0, 1})
	if ipv4Checksum(pkt[:20]) != 0 || tcpChecksum(pkt[12:16], pkt[16:20], pkt[20:40]) != 0 {
		t.Fatal("test fixture checksum invalid")
	}

	if !ReflectSideStorePacket(pkt) {
		t.Fatal("valid packet to 10.7.0.1 rejected")
	}
	if pkt[12] != 10 || pkt[13] != 7 || pkt[14] != 0 || pkt[15] != 1 {
		t.Fatalf("src=%v want 10.7.0.1", pkt[12:16])
	}
	if pkt[16] != 192 || pkt[17] != 168 || pkt[18] != 5 || pkt[19] != 11 {
		t.Fatalf("dst=%v want 192.168.5.11", pkt[16:20])
	}
	if ipv4Checksum(pkt[:20]) != 0 {
		t.Fatal("IPv4 header checksum broken after swap")
	}
	if tcpChecksum(pkt[12:16], pkt[16:20], pkt[20:40]) != 0 {
		t.Fatal("TCP checksum broken after swap")
	}
}

func TestReflectSideStorePacketRejectsInvalid(t *testing.T) {
	cases := []struct {
		name string
		pkt  []byte
	}{
		{"short", make([]byte, 19)},
		{"ipv6", func() []byte { b := make([]byte, 40); b[0] = 0x60; return b }()},
		{"bad_ihl_small", func() []byte {
			b := buildTestIPv4TCP([4]byte{192, 168, 5, 11}, [4]byte{10, 7, 0, 1})
			b[0] = 0x44
			return b
		}()},
		{"bad_ihl_trunc", func() []byte {
			b := buildTestIPv4TCP([4]byte{192, 168, 5, 11}, [4]byte{10, 7, 0, 1})
			b[0] = 0x4f
			return b
		}()},
		{"wrong_dst", buildTestIPv4TCP([4]byte{192, 168, 5, 11}, [4]byte{10, 7, 0, 2})},
		{"zero_src", buildTestIPv4TCP([4]byte{0, 0, 0, 0}, [4]byte{10, 7, 0, 1})},
		{"loopback_src", buildTestIPv4TCP([4]byte{127, 0, 0, 1}, [4]byte{10, 7, 0, 1})},
		{"multicast_src", buildTestIPv4TCP([4]byte{224, 0, 0, 1}, [4]byte{10, 7, 0, 1})},
		{"self_src_loop", buildTestIPv4TCP([4]byte{10, 7, 0, 1}, [4]byte{10, 7, 0, 1})},
	}
	for _, tc := range cases {
		if ReflectSideStorePacket(tc.pkt) {
			t.Fatalf("case %s unexpectedly accepted", tc.name)
		}
	}
}

// legacyIPTables1413Fake strictly emulates BE5100's iptables v1.4.13 + ip
// userspace: it rejects -w/--wait and other post-1.4.13/missing-kconfig flags,
// rejects numeric -D deletions with EMLINK, and outputs -S in canonical order.
type legacyIPTables1413Fake struct {
	mu           sync.Mutex
	forwardRules [][]string
	calls        []string
	failInsertAt int // 1-based insert call to fail; 0 disables injection
	insertCalls  int
	numericDel   bool
}

func newLegacyIPTables1413Fake() *legacyIPTables1413Fake {
	return &legacyIPTables1413Fake{
		// Mirror real BE5100 4B8 stock filter FORWARD chain ordering.
		forwardRules: [][]string{
			{"-j", "IsolateLocalForward"},
			{"-j", "IsolateForwardService"},
			{"-j", "acl_forward"},
			{"-m", "devwl", "-j", "drop_no_nat"},
			{"-j", "fwforward"},
		},
	}
}

func canonicalize1413Rule(spec []string) []string {
	// Emulate iptables v1.4.13 -S canonical flag order: -s, -d, -i, -o, rest, -j.
	var src, dst, inIf, outIf, target, rest []string
	for i := 0; i < len(spec); {
		if i+1 < len(spec) {
			switch spec[i] {
			case "-s":
				v := spec[i+1]
				if !strings.Contains(v, "/") {
					v += "/32"
				}
				src = []string{"-s", v}
				i += 2
				continue
			case "-d":
				v := spec[i+1]
				if !strings.Contains(v, "/") {
					v += "/32"
				}
				dst = []string{"-d", v}
				i += 2
				continue
			case "-i":
				inIf = []string{"-i", spec[i+1]}
				i += 2
				continue
			case "-o":
				outIf = []string{"-o", spec[i+1]}
				i += 2
				continue
			case "-j", "--jump":
				target = []string{"-j", spec[i+1]}
				i += 2
				continue
			}
		}
		rest = append(rest, spec[i])
		i++
	}
	var out []string
	out = append(out, src...)
	out = append(out, dst...)
	out = append(out, inIf...)
	out = append(out, outIf...)
	out = append(out, rest...)
	out = append(out, target...)
	return out
}

func (f *legacyIPTables1413Fake) Run(ctx context.Context, name string, args ...string) ([]byte, []byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, name+" "+strings.Join(args, " "))

	switch name {
	case "ip":
		return nil, nil, nil
	case "iptables":
		return f.runIPTablesLocked(args)
	default:
		return nil, []byte("unsupported command"), fmt.Errorf("unsupported command %s", name)
	}
}

func (f *legacyIPTables1413Fake) runIPTablesLocked(args []string) ([]byte, []byte, error) {
	if len(args) == 0 {
		return nil, []byte("iptables v1.4.13: no command specified"), fmt.Errorf("exit status 2")
	}
	for i, a := range args {
		switch {
		case a == "-w" || a == "--wait" || a == "-W" || a == "--wait-interval" || a == "--random-fully" ||
			strings.HasPrefix(a, "--wait=") || strings.HasPrefix(a, "--wait-interval="):
			msg := fmt.Sprintf("iptables v1.4.13: unknown option %q\nTry `iptables -h' or 'iptables --help' for more information.", a)
			return nil, []byte(msg), fmt.Errorf("exit status 2")
		case a == "--comment" || a == "TPROXY" || a == "CONNMARK":
			return nil, []byte("iptables v1.4.13: unsupported extension " + a), fmt.Errorf("exit status 2")
		case a == "-m" && i+1 < len(args):
			switch args[i+1] {
			case "comment", "conntrack", "owner", "socket":
				return nil, []byte("iptables v1.4.13: Couldn't load match `" + args[i+1] + "'"), fmt.Errorf("exit status 2")
			}
		}
	}

	i := 0
	table := "filter"
	if args[0] == "-t" {
		if len(args) < 2 {
			return nil, []byte("missing table"), fmt.Errorf("exit status 2")
		}
		table = args[1]
		i = 2
	}
	if table != "filter" {
		return nil, []byte("iptables v1.4.13: unsupported table " + table), fmt.Errorf("exit status 3")
	}
	if i >= len(args) {
		return nil, []byte("missing op"), fmt.Errorf("exit status 2")
	}
	op := args[i]
	rest := args[i+1:]
	switch op {
	case "-S":
		if len(rest) != 1 || rest[0] != "FORWARD" {
			return nil, []byte("no chain"), fmt.Errorf("exit status 1")
		}
		var b strings.Builder
		b.WriteString("-P FORWARD ACCEPT\n")
		for _, r := range f.forwardRules {
			b.WriteString("-A FORWARD " + strings.Join(r, " ") + "\n")
		}
		return []byte(b.String()), nil, nil
	case "-I":
		if len(rest) < 2 || rest[0] != "FORWARD" {
			return nil, []byte("bad -I"), fmt.Errorf("exit status 2")
		}
		f.insertCalls++
		if f.failInsertAt > 0 && f.insertCalls == f.failInsertAt {
			return nil, []byte("iptables: Resource temporarily unavailable."), fmt.Errorf("exit status 4")
		}
		pos := 1
		specStart := 1
		if n, err := strconv.Atoi(rest[1]); err == nil {
			pos = n
			specStart = 2
		}
		if pos < 1 || pos > len(f.forwardRules)+1 {
			return nil, []byte("iptables: Index of insertion too big."), fmt.Errorf("exit status 1")
		}
		spec := canonicalize1413Rule(rest[specStart:])
		idx := pos - 1
		f.forwardRules = append(f.forwardRules[:idx], append([][]string{spec}, f.forwardRules[idx:]...)...)
		return nil, nil, nil
	case "-D":
		if len(rest) < 2 || rest[0] != "FORWARD" {
			return nil, []byte("bad -D"), fmt.Errorf("exit status 2")
		}
		if len(rest) == 2 {
			if _, err := strconv.Atoi(rest[1]); err == nil {
				f.numericDel = true
				return nil, []byte("iptables: Too many links (EMLINK)."), fmt.Errorf("exit status 1")
			}
		}
		want := strings.Join(canonicalize1413Rule(rest[1:]), " ")
		for idx, r := range f.forwardRules {
			if strings.Join(canonicalize1413Rule(r), " ") == want {
				f.forwardRules = append(f.forwardRules[:idx], f.forwardRules[idx+1:]...)
				return nil, nil, nil
			}
		}
		return nil, []byte("iptables: Bad rule (does a matching rule exist in that chain?)."), fmt.Errorf("exit status 1")
	default:
		return nil, []byte("unsupported op " + op), fmt.Errorf("exit status 2")
	}
}

func (f *legacyIPTables1413Fake) rulesSnapshot() [][]string {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([][]string, len(f.forwardRules))
	for i, r := range f.forwardRules {
		out[i] = append([]string(nil), r...)
	}
	return out
}

func (f *legacyIPTables1413Fake) callList() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.calls...)
}

func TestSideStoreForwardRulesLegacyIPTables1413(t *testing.T) {
	fk := newLegacyIPTables1413Fake()
	s := NewSideStoreReflector(fk, "br0")
	ctx := context.Background()

	// 1. Fresh install on iptables v1.4.13 (no -w) must succeed and place both
	// rules ahead of stock IsolateLocalForward / drop_no_nat / fwforward.
	if err := s.ensureForwardRules(ctx); err != nil {
		t.Fatalf("ensureForwardRules on iptables 1.4.13 failed: %v", err)
	}
	rules := fk.rulesSnapshot()
	var idx0, idx1, idxBarrier int = -1, -1, -1
	for i, r := range rules {
		if idxBarrier == -1 && isSideStoreForwardBarrier(jumpTo(append([]string{"-A", "FORWARD"}, r...))) {
			idxBarrier = i
		}
		switch sideStoreRuleKind(r, "br0") {
		case 0:
			idx0 = i
		case 1:
			idx1 = i
		}
	}
	if idx0 < 0 || idx1 < 0 || idxBarrier < 0 || idx0 >= idxBarrier || idx1 >= idxBarrier {
		t.Fatalf("SideStore rules must precede stock barriers (idx0=%d idx1=%d barrier=%d): %v", idx0, idx1, idxBarrier, rules)
	}

	// 2. Second ensureForwardRules must be a single -S read (idempotent, no duplicates).
	beforeCalls := len(fk.callList())
	if err := s.ensureForwardRules(ctx); err != nil {
		t.Fatalf("idempotent ensureForwardRules failed: %v", err)
	}
	if got := len(fk.callList()) - beforeCalls; got != 1 {
		t.Fatalf("expected 1 read-only -S call on healthy reconcile, got %d: %v", got, fk.callList()[beforeCalls:])
	}

	// 3. Relocate misplaced rule after fwforward and prune duplicate before barrier.
	fk.mu.Lock()
	fk.forwardRules = [][]string{
		{"-i", "br0", "-o", SideStoreIface, "-d", SideStorePeerIP + "/32", "-j", "ACCEPT"},
		{"-d", SideStorePeerIP + "/32", "-i", "br0", "-o", SideStoreIface, "-j", "ACCEPT"},
		{"-j", "IsolateLocalForward"},
		{"-j", "fwforward"},
		{"-s", SideStorePeerIP + "/32", "-i", SideStoreIface, "-o", "br0", "-j", "ACCEPT"},
	}
	fk.mu.Unlock()
	if err := s.ensureForwardRules(ctx); err != nil {
		t.Fatalf("relocate/dedup ensureForwardRules failed: %v", err)
	}
	rules = fk.rulesSnapshot()
	counts := [2]int{}
	idxBarrier = -1
	for i, r := range rules {
		if idxBarrier == -1 && isSideStoreForwardBarrier(jumpTo(append([]string{"-A", "FORWARD"}, r...))) {
			idxBarrier = i
		}
		if kind := sideStoreRuleKind(r, "br0"); kind >= 0 {
			counts[kind]++
			if idxBarrier != -1 && i >= idxBarrier {
				t.Fatalf("rule kind %d still after barrier (idx=%d barrier=%d): %v", kind, i, idxBarrier, rules)
			}
		}
	}
	if counts[0] != 1 || counts[1] != 1 {
		t.Fatalf("expected exactly 1 copy of each rule after reconcile, got %v: %v", counts, rules)
	}

	// 4. Removal deletes both rules by exact -S spec while keeping stock rules intact.
	s.removeForwardRules(ctx)
	rules = fk.rulesSnapshot()
	for _, r := range rules {
		if sideStoreRuleKind(r, "br0") >= 0 {
			t.Fatalf("SideStore rule left behind after removeForwardRules: %v", rules)
		}
	}
	if len(rules) != 2 {
		t.Fatalf("stock FORWARD rules disturbed, got %v", rules)
	}
	if fk.numericDel {
		t.Fatal("numeric iptables -D used (BE5100 EMLINK regression)")
	}
	for _, call := range fk.callList() {
		for _, tok := range strings.Fields(call) {
			if tok == "-w" || tok == "--wait" || tok == "-W" || tok == "--wait-interval" {
				t.Fatalf("forbidden iptables 1.4.13 flag %q emitted: %s", tok, call)
			}
		}
	}
}

func TestSideStoreContextHandling(t *testing.T) {
	fk := newLegacyIPTables1413Fake()
	s := NewSideStoreReflector(fk, "br0")
	if err := s.ensureForwardRules(context.Background()); err != nil {
		t.Fatal(err)
	}
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	if err := s.ensureForwardRules(cancelled); err == nil {
		t.Fatal("ensureForwardRules must fail on cancelled context")
	}
	// removeForwardRules must still clean up even if caller context is already cancelled.
	s.removeForwardRules(cancelled)
	for _, r := range fk.rulesSnapshot() {
		if sideStoreRuleKind(r, "br0") >= 0 {
			t.Fatalf("removeForwardRules failed to clean up under cancelled context: %v", r)
		}
	}
}

func writeProcFile(t *testing.T, root, rel, val string) string {
	t.Helper()
	p := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(val+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func readProcFile(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(b))
}

func TestSideStoreForwardSysctlLifecycle(t *testing.T) {
	// Case 1: stock br0/forwarding=1, ip_forward=0 -> do not take ownership of br0/forwarding.
	root1 := t.TempDir()
	ipFwd1 := writeProcFile(t, root1, "net/ipv4/ip_forward", "0")
	brFwd1 := writeProcFile(t, root1, "net/ipv4/conf/br0/forwarding", "1")
	tunFwd1 := writeProcFile(t, root1, "net/ipv4/conf/sidestore/forwarding", "0")
	tunRP1 := writeProcFile(t, root1, "net/ipv4/conf/sidestore/rp_filter", "1")

	s1 := NewSideStoreReflector(nil, "br0")
	s1.procSys = root1
	s1.configureForwardSysctl()
	if readProcFile(t, tunFwd1) != "1" || readProcFile(t, tunRP1) != "0" {
		t.Fatalf("sidestore sysctl not configured: fwd=%s rp=%s", readProcFile(t, tunFwd1), readProcFile(t, tunRP1))
	}
	if readProcFile(t, ipFwd1) != "0" || readProcFile(t, brFwd1) != "1" || s1.brFwdOwned {
		t.Fatalf("unexpected ip_forward/br0 ownership: ip=%s br=%s owned=%v", readProcFile(t, ipFwd1), readProcFile(t, brFwd1), s1.brFwdOwned)
	}
	s1.restoreForwardSysctl()
	if readProcFile(t, brFwd1) != "1" {
		t.Fatalf("stock br0/forwarding=1 was clobbered on stop: %s", readProcFile(t, brFwd1))
	}

	// Case 2: br0/forwarding=0, ip_forward=0 -> enable br0/forwarding without touching ip_forward,
	// and restore br0/forwarding=0 on Stop.
	root2 := t.TempDir()
	ipFwd2 := writeProcFile(t, root2, "net/ipv4/ip_forward", "0")
	brFwd2 := writeProcFile(t, root2, "net/ipv4/conf/br0/forwarding", "0")
	writeProcFile(t, root2, "net/ipv4/conf/sidestore/forwarding", "0")
	writeProcFile(t, root2, "net/ipv4/conf/sidestore/rp_filter", "1")

	s2 := NewSideStoreReflector(nil, "br0")
	s2.procSys = root2
	s2.configureForwardSysctl()
	if readProcFile(t, brFwd2) != "1" || !s2.brFwdOwned || readProcFile(t, ipFwd2) != "0" {
		t.Fatalf("expected owned br0/forwarding=1 with ip_forward=0, got br=%s owned=%v ip=%s", readProcFile(t, brFwd2), s2.brFwdOwned, readProcFile(t, ipFwd2))
	}
	s2.restoreForwardSysctl()
	if readProcFile(t, brFwd2) != "0" || s2.brFwdOwned {
		t.Fatalf("owned br0/forwarding not restored to 0: br=%s owned=%v", readProcFile(t, brFwd2), s2.brFwdOwned)
	}

	// Case 3: if global ip_forward became 1 (e.g. tun_only active), Stop must NOT
	// clobber br0/forwarding back to 0.
	s2.configureForwardSysctl()
	writeProcFile(t, root2, "net/ipv4/ip_forward", "1")
	s2.restoreForwardSysctl()
	if readProcFile(t, brFwd2) != "1" {
		t.Fatalf("br0/forwarding clobbered while ip_forward=1: %s", readProcFile(t, brFwd2))
	}

	// Case 4: simulate tun_only -> bypass resetting per-interface forwarding to 0,
	// then Reconcile heals both sidestore/forwarding and br0/forwarding.
	writeProcFile(t, root2, "net/ipv4/ip_forward", "0")
	writeProcFile(t, root2, "net/ipv4/conf/br0/forwarding", "0")
	tunFwd2 := writeProcFile(t, root2, "net/ipv4/conf/sidestore/forwarding", "0")
	s2.configureForwardSysctl()
	if readProcFile(t, brFwd2) != "1" || readProcFile(t, tunFwd2) != "1" {
		t.Fatalf("reconcile failed to heal per-interface forwarding: br=%s tun=%s", readProcFile(t, brFwd2), readProcFile(t, tunFwd2))
	}
}
