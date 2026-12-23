package dataplane

import (
	"context"
	"errors"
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
	if err := m.VerifyEngine(context.Background()); err != nil {
		t.Fatalf("VerifyEngine: %v", err)
	}
	fk.iptablesVer = "iptables v1.8.9 (nf_tables)"
	if err := m.VerifyEngine(context.Background()); err == nil {
		t.Fatal("expected non-1.4 iptables to be rejected")
	}
}
