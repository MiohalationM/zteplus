package dataplane

import (
	"context"
	"fmt"
	"os/exec"
	"strconv"
	"strings"
	"sync"
)

// fakeKernel emulates the small iptables/ip subset used by the manager.  It
// deliberately returns EMLINK for numeric deletion, like the 4B8 kernel does
// for "-i br0 -m mac" rules, so a regression cannot pass the test suite.
type fakeKernel struct {
	mu             sync.Mutex
	tables         map[string]map[string][][]string
	ip6Tables      map[string]map[string][][]string
	ip6Enabled     bool
	ip6FailApply   bool
	ipRules        []string
	routes         map[string][]string
	sys            map[string]string
	calls          []string
	deletes        []string
	failAdd        bool
	failHook       func(name string, args []string) error
	iptablesVer    string
	ip6tablesVer   string
	iptablesVerErr error
	alertMu        sync.Mutex
	alerts         []string
}

func newFakeKernel() *fakeKernel {
	f := &fakeKernel{
		tables: map[string]map[string][][]string{
			"filter": {
				"INPUT":   nil,
				"FORWARD": nil,
				"OUTPUT":  nil,
			},
			"nat": {
				"PREROUTING":  nil,
				"POSTROUTING": nil,
				"OUTPUT":      nil,
			},
			"mangle": {
				"PREROUTING":  nil,
				"POSTROUTING": nil,
				"INPUT":       nil,
				"OUTPUT":      nil,
				"FORWARD":     nil,
			},
		},
		ip6Tables: map[string]map[string][][]string{
			"filter": {
				"INPUT":   nil,
				"FORWARD": nil,
				"OUTPUT":  nil,
			},
		},
		routes: map[string][]string{},
		sys:    map[string]string{"net.ipv4.ip_forward": "0"},
	}
	return f
}

func (f *fakeKernel) record(name string, args []string) {
	f.calls = append(f.calls, name+" "+strings.Join(args, " "))
}

func (f *fakeKernel) Run(_ context.Context, name string, args ...string) ([]byte, []byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.record(name, args)
	if f.failHook != nil {
		if err := f.failHook(name, args); err != nil {
			return nil, []byte(err.Error()), err
		}
	}
	switch name {
	case "iptables":
		return f.iptablesTable(f.tables, "iptables", args)
	case "ip6tables":
		if !f.ip6Enabled {
			return nil, []byte("ip6tables unavailable"), exec.ErrNotFound
		}
		if len(args) > 0 && args[0] == "--version" {
			if f.ip6tablesVer != "" {
				return []byte(f.ip6tablesVer), nil, nil
			}
			return []byte("ip6tables v1.4.13"), nil, nil
		}
		if f.ip6FailApply {
			return nil, []byte("ip6table_filter module missing"), fmt.Errorf("ip6table_filter missing")
		}
		return f.iptablesTable(f.ip6Tables, "ip6tables", args)
	case "ip":
		return f.ip(args)
	default:
		return nil, []byte("unsupported"), fmt.Errorf("unsupported command %s", name)
	}
}

func (f *fakeKernel) iptablesTable(tables map[string]map[string][][]string, tool string, args []string) ([]byte, []byte, error) {
	if len(args) == 0 {
		return nil, []byte("bad"), fmt.Errorf("bad")
	}
	// BE5100 ships iptables/ip6tables v1.4.13 which rejects -w/--wait/-W/--wait-interval/--random-fully.
	for _, a := range args {
		switch {
		case a == "-w" || a == "--wait" || a == "-W" || a == "--wait-interval" || a == "--random-fully" ||
			strings.HasPrefix(a, "--wait=") || strings.HasPrefix(a, "--wait-interval="):
			msg := fmt.Sprintf("%s v1.4.13: unknown option %q", tool, a)
			return nil, []byte(msg), fmt.Errorf("exit status 2")
		}
	}
	if args[0] == "--version" {
		if f.iptablesVerErr != nil {
			return nil, []byte(f.iptablesVerErr.Error()), f.iptablesVerErr
		}
		if f.iptablesVer != "" {
			return []byte(f.iptablesVer), nil, nil
		}
		return []byte(tool + " v1.4.13 (legacy)"), nil, nil
	}
	table := "filter"
	i := 0
	if args[0] == "-t" {
		if len(args) < 2 {
			return nil, []byte("bad table"), fmt.Errorf("bad table")
		}
		table = args[1]
		i = 2
	}
	if i >= len(args) {
		return nil, []byte("bad"), fmt.Errorf("bad")
	}
	t, ok := tables[table]
	if !ok {
		return nil, []byte("no table"), fmt.Errorf("no table")
	}
	op := args[i]
	rest := args[i+1:]
	switch op {
	case "-S":
		if len(rest) == 0 {
			var b strings.Builder
			for chain, rules := range t {
				b.WriteString("-N " + chain + "\n")
				for _, r := range rules {
					b.WriteString("-A " + chain + " " + strings.Join(r, " ") + "\n")
				}
			}
			return []byte(b.String()), nil, nil
		}
		chain := rest[0]
		rules, ok := t[chain]
		if !ok {
			return nil, []byte("iptables: No chain/target/match by that name."), fmt.Errorf("no chain")
		}
		var b strings.Builder
		if !isBuiltin(table, chain) {
			b.WriteString("-N " + chain + "\n")
		}
		for _, r := range rules {
			b.WriteString("-A " + chain + " " + strings.Join(r, " ") + "\n")
		}
		return []byte(b.String()), nil, nil
	case "-N":
		chain := rest[0]
		if _, exists := t[chain]; exists {
			return nil, []byte("iptables: Chain already exists."), fmt.Errorf("exists")
		}
		t[chain] = nil
		return nil, nil, nil
	case "-A":
		chain := rest[0]
		spec := append([]string(nil), rest[1:]...)
		if f.failAdd {
			return nil, []byte("injected failure"), fmt.Errorf("injected")
		}
		rules, exists := t[chain]
		if !exists {
			return nil, []byte("no chain"), fmt.Errorf("no chain")
		}
		t[chain] = append(rules, spec)
		return nil, nil, nil
	case "-I":
		chain := rest[0]
		spec := append([]string(nil), rest[1:]...)
		if f.failAdd {
			return nil, []byte("injected failure"), fmt.Errorf("injected")
		}
		rules, exists := t[chain]
		if !exists {
			return nil, []byte("no chain"), fmt.Errorf("no chain")
		}
		t[chain] = append([][]string{spec}, rules...)
		return nil, nil, nil
	case "-D":
		if len(rest) < 2 {
			return nil, []byte("bad"), fmt.Errorf("bad")
		}
		chain := rest[0]
		spec := append([]string(nil), rest[1:]...)
		if len(spec) == 1 {
			if _, err := strconv.Atoi(spec[0]); err == nil {
				f.deletes = append(f.deletes, "NUMERIC "+chain+" "+spec[0])
				return nil, []byte("iptables: Too many links (EMLINK)."), fmt.Errorf("EMLINK")
			}
		}
		f.deletes = append(f.deletes, chain+" "+strings.Join(spec, " "))
		rules, ok := t[chain]
		if !ok {
			return nil, []byte("no chain"), fmt.Errorf("no chain")
		}
		for idx, r := range rules {
			if strings.Join(r, " ") == strings.Join(spec, " ") {
				t[chain] = append(rules[:idx], rules[idx+1:]...)
				return nil, nil, nil
			}
		}
		return nil, []byte("iptables: Bad rule (does a matching rule exist in that chain?)."), fmt.Errorf("no rule")
	case "-X":
		chain := rest[0]
		if _, ok := t[chain]; !ok {
			return nil, []byte("no chain"), fmt.Errorf("no chain")
		}
		for _, rules := range t {
			for _, r := range rules {
				if jumpTarget(append([]string{"-A", chain}, r...)) == chain {
					return nil, []byte("chain in use"), fmt.Errorf("in use")
				}
			}
		}
		delete(t, chain)
		return nil, nil, nil
	default:
		return nil, []byte("unsupported"), fmt.Errorf("unsupported iptables op %s", op)
	}
}

func isBuiltin(table, chain string) bool {
	switch table {
	case "filter":
		return chain == "INPUT" || chain == "FORWARD" || chain == "OUTPUT"
	case "nat":
		return chain == "PREROUTING" || chain == "POSTROUTING" || chain == "OUTPUT"
	case "mangle":
		return chain == "PREROUTING" || chain == "POSTROUTING" || chain == "INPUT" ||
			chain == "OUTPUT" || chain == "FORWARD"
	}
	return false
}

func (f *fakeKernel) ip(args []string) ([]byte, []byte, error) {
	if len(args) < 1 {
		return nil, []byte("bad"), fmt.Errorf("bad")
	}
	if args[0] == "rule" {
		switch args[1] {
		case "show":
			return []byte(strings.Join(f.ipRules, "\n") + boolNL(len(f.ipRules))), nil, nil
		case "add":
			line := "100:\tfrom all fwmark " + args[5] + " lookup " + args[7]
			f.ipRules = append(f.ipRules, line)
			return nil, nil, nil
		case "del":
			pref := args[3] + ":"
			for idx, l := range f.ipRules {
				if !strings.HasPrefix(l, pref) {
					continue
				}
				if len(args) >= 8 && (!strings.Contains(l, args[5]) || !strings.Contains(l, "lookup "+args[7])) {
					continue
				}
				f.ipRules = append(f.ipRules[:idx], f.ipRules[idx+1:]...)
				return nil, nil, nil
			}
			return nil, []byte("no rule"), fmt.Errorf("no rule")
		}
	}
	if args[0] == "route" {
		switch args[1] {
		case "show":
			table := "main"
			if len(args) >= 4 && args[2] == "table" {
				table = args[3]
			}
			rs := f.routes[table]
			return []byte(strings.Join(rs, "\n") + boolNL(len(rs))), nil, nil
		case "replace":
			table := args[len(args)-1]
			line := "default dev " + args[4] + " scope link"
			f.routes[table] = []string{line}
			return nil, nil, nil
		case "del":
			table := args[len(args)-1]
			var kept []string
			for _, r := range f.routes[table] {
				if !strings.HasPrefix(r, "default dev "+args[4]) {
					kept = append(kept, r)
				}
			}
			f.routes[table] = kept
			return nil, nil, nil
		}
	}
	return nil, []byte("unsupported ip"), fmt.Errorf("unsupported ip")
}

func boolNL(n int) string {
	if n > 0 {
		return "\n"
	}
	return ""
}

func (f *fakeKernel) chainRules(table, chain string) [][]string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.tables[table][chain]
}

func (f *fakeKernel) hasChain(table, chain string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	_, ok := f.tables[table][chain]
	return ok
}

func (f *fakeKernel) callList() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.calls...)
}

func (f *fakeKernel) deleteList() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.deletes...)
}

func (f *fakeKernel) setRule(pref int, line string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	prefix := strconv.Itoa(pref) + ":"
	var kept []string
	for _, l := range f.ipRules {
		if !strings.HasPrefix(l, prefix) {
			kept = append(kept, l)
		}
	}
	f.ipRules = append(kept, line)
}

func (f *fakeKernel) setRoute(table int, line string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.routes[strconv.Itoa(table)] = []string{line}
}

func (f *fakeKernel) ipForward() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.sys["net.ipv4.ip_forward"]
}

func (f *fakeKernel) setIPForward(v string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sys["net.ipv4.ip_forward"] = v
}

// fakeSysctl implements Sysctl on top of fakeKernel.sys.
type fakeSysctl struct{ k *fakeKernel }

func (s fakeSysctl) Get(key string) (string, error) {
	s.k.mu.Lock()
	defer s.k.mu.Unlock()
	return s.k.sys[key], nil
}

func (s fakeSysctl) Set(key, value string) error {
	s.k.mu.Lock()
	defer s.k.mu.Unlock()
	s.k.sys[key] = value
	return nil
}
