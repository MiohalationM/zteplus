package dataplane

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
)

type stubBackend struct {
	name      string
	verifyErr error
	hasV6     bool
	calls     []string
}

func (s *stubBackend) Name() string                        { return s.name }
func (s *stubBackend) VerifyVersion(context.Context) error { return s.verifyErr }
func (s *stubBackend) HasIPv6(context.Context) bool        { return s.hasV6 }
func (s *stubBackend) ExecTable(_ context.Context, table string, args ...string) (string, error) {
	s.calls = append(s.calls, "table:"+table+":"+strings.Join(args, " "))
	return "", nil
}
func (s *stubBackend) ExecFamily(_ context.Context, family string, args ...string) (string, error) {
	s.calls = append(s.calls, "family:"+family+":"+strings.Join(args, " "))
	return "", nil
}
func (s *stubBackend) ExecIP(_ context.Context, args ...string) (string, error) {
	s.calls = append(s.calls, "ip:"+strings.Join(args, " "))
	return "", nil
}

func TestManagerUsesInjectedBackend(t *testing.T) {
	fk := newFakeKernel()
	sb := &stubBackend{name: "nftables-stub", hasV6: false}
	m := New(nil, fakeSysctl{k: fk}, Options{
		Backend: sb,
	})
	if m.BackendName() != "nftables-stub" {
		t.Fatalf("BackendName = %q, want nftables-stub", m.BackendName())
	}
	if err := m.VerifyEngine(context.Background()); err != nil {
		t.Fatalf("VerifyEngine: %v", err)
	}
	if err := m.SyncAccess(context.Background(), nil); err != nil {
		t.Fatalf("SyncAccess: %v", err)
	}
	if len(sb.calls) == 0 {
		t.Fatal("expected Manager to invoke injected Backend")
	}

	sb.verifyErr = errors.New("backend unavailable")
	if err := m.VerifyEngine(context.Background()); err == nil {
		t.Fatal("expected VerifyEngine error from backend")
	}
	if !m.EngineFailed() {
		t.Fatal("expected fail-closed EngineFailed state")
	}
}

func TestDefaultIPTablesBackend(t *testing.T) {
	fk := newFakeKernel()
	m := New(fk, fakeSysctl{k: fk}, Options{})
	if m.BackendName() != "iptables" {
		t.Fatalf("BackendName = %q, want iptables", m.BackendName())
	}
	for _, okVer := range []string{
		"iptables v1.4.13",
		"iptables v1.4.21",
		"iptables v1.6.2",
		"iptables v1.8.7 (legacy)",
	} {
		fk.iptablesVer = okVer
		if err := m.VerifyEngine(context.Background()); err != nil {
			t.Fatalf("VerifyEngine(%q): %v", okVer, err)
		}
	}
	for _, badVer := range []string{
		"iptables v1.8.9 (nf_tables)",
		"iptables v1.8.9 (nft)",
		"iptables v1.8.9",
		"iptables v1.6.2.1",
		"unknown v1.8.9 (legacy)",
		"ip6tables v1.6.2",
		"iptables v1.6.2\nunexpected",
		"iptables v1.3.8",
		"iptables v2.0.0",
		"unknown",
	} {
		fk.iptablesVer = badVer
		if err := m.VerifyEngine(context.Background()); err == nil {
			t.Errorf("expected %q to be rejected", badVer)
		}
	}
}

func TestMixedPacketFilterBackendsBlockMutations(t *testing.T) {
	manager, kernel := newTestManager(t)
	kernel.failHook = func(name string, args []string) error {
		if name == "ip6tables" {
			return errors.New("permission denied")
		}
		return nil
	}
	if err := manager.VerifyEngine(t.Context()); err == nil || !manager.EngineFailed() {
		t.Fatal("ip6tables probe failure treated as missing executable")
	}
	kernel.failHook = nil
	kernel.calls = nil
	kernel.iptablesVer = "iptables v1.8.7 (legacy)"
	kernel.ip6Enabled = true
	kernel.ip6tablesVer = "ip6tables v1.8.7 (nf_tables)"
	if err := manager.VerifyEngine(t.Context()); err == nil || !manager.EngineFailed() {
		t.Fatal("mixed legacy / nf_tables engines passed verification")
	}
	if err := manager.EnsureSecGuard(t.Context()); err == nil {
		t.Fatal("mixed engines allowed security guard writes")
	}
	if got := strings.Join(kernel.calls, ","); got != "iptables --version,ip6tables --version" {
		t.Fatalf("unexpected commands after failed verification: %s", got)
	}
	kernel.ip6tablesVer = "ip6tables v1.6.2"
	kernel.iptablesVer = "iptables v1.6.2"
	if err := manager.VerifyEngine(t.Context()); err != nil || manager.EngineFailed() {
		t.Fatalf("valid legacy pair did not recover: %v", err)
	}
}

func TestSecGuardPortsOption(t *testing.T) {
	fk := newFakeKernel()
	mDefault := New(fk, fakeSysctl{k: fk}, Options{ConsolePort: 9099, DNSRealPort: 1054})
	tcp, udp := mDefault.secGuardPorts()
	if tcp != "1053,1054,8085,8086,9099" {
		t.Fatalf("default secGuardPorts tcp = %q, want 8085 and 8086", tcp)
	}
	if udp != "1053,1054" {
		t.Fatalf("default secGuardPorts udp = %q, want 1054", udp)
	}
	if ports := mDefault.Check(t.Context()).ProtectedPorts; !slices.Equal(ports, []int{8085, 8086}) {
		t.Fatalf("ZTE stock port status = %v", ports)
	}

	mCustom := New(fk, fakeSysctl{k: fk}, Options{
		ConsolePort:              9199,
		DNSRealPort:              1154,
		DisableDefaultStockPorts: true,
	})
	tcp, udp = mCustom.secGuardPorts()
	if tcp != "1053,1154,9199" || udp != "1053,1154" {
		t.Fatalf("custom secGuardPorts tcp=%q udp=%q", tcp, udp)
	}
	if ports := mCustom.Check(t.Context()).ProtectedPorts; !slices.Equal(ports, []int{1053, 1154, 9199}) {
		t.Fatalf("custom port status = %v", ports)
	}
}
