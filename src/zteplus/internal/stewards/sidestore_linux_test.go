//go:build linux

package stewards

import (
	"context"
	"errors"
	"io"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

type memTUN struct {
	mu      sync.Mutex
	closed  bool
	inCh    chan []byte
	outCh   chan []byte
	readErr error
}

func newMemTUN() *memTUN {
	return &memTUN{
		inCh:  make(chan []byte, 4),
		outCh: make(chan []byte, 4),
	}
}

func (m *memTUN) Read(p []byte) (int, error) {
	pkt, ok := <-m.inCh
	if !ok {
		m.mu.Lock()
		err := m.readErr
		m.mu.Unlock()
		if err != nil {
			return 0, err
		}
		return 0, os.ErrClosed
	}
	n := copy(p, pkt)
	return n, nil
}

func (m *memTUN) Write(p []byte) (int, error) {
	m.mu.Lock()
	closed := m.closed
	m.mu.Unlock()
	if closed {
		return 0, os.ErrClosed
	}
	cp := append([]byte(nil), p...)
	m.outCh <- cp
	return len(p), nil
}

func (m *memTUN) Close() error {
	m.mu.Lock()
	if !m.closed {
		m.closed = true
		close(m.inCh)
	}
	m.mu.Unlock()
	return nil
}

func TestSideStoreLinuxStartReflectReconcileStop(t *testing.T) {
	fk := newLegacyIPTables1413Fake()
	procRoot := t.TempDir()
	writeProcFile(t, procRoot, "net/ipv4/ip_forward", "0")
	writeProcFile(t, procRoot, "net/ipv4/conf/br0/forwarding", "0")
	tunFwd := writeProcFile(t, procRoot, "net/ipv4/conf/sidestore/forwarding", "0")
	tunRP := writeProcFile(t, procRoot, "net/ipv4/conf/sidestore/rp_filter", "1")

	tun := newMemTUN()
	s := NewSideStoreReflector(fk, "br0")
	s.procSys = procRoot
	s.openTUN = func(name string) (io.ReadWriteCloser, error) {
		if name != SideStoreIface {
			t.Fatalf("unexpected TUN name %q", name)
		}
		return tun, nil
	}

	ctx := context.Background()
	if err := s.Start(ctx); err != nil {
		t.Fatalf("Start failed on legacy iptables 1.4.13: %v", err)
	}
	st := s.Status()
	if !st.Enabled || !st.Running || !st.Supported || st.Error != "" {
		t.Fatalf("unexpected status after Start: %+v", st)
	}
	if readProcFile(t, tunFwd) != "1" || readProcFile(t, tunRP) != "0" {
		t.Fatalf("TUN sysctls not set: fwd=%s rp=%s", readProcFile(t, tunFwd), readProcFile(t, tunRP))
	}

	// Send a packet from LAN client to 10.7.0.1 and verify live reflection.
	pkt := buildTestIPv4TCP([4]byte{192, 168, 5, 22}, [4]byte{10, 7, 0, 1})
	tun.inCh <- pkt
	select {
	case out := <-tun.outCh:
		if out[12] != 10 || out[13] != 7 || out[14] != 0 || out[15] != 1 {
			t.Fatalf("reflected src=%v want 10.7.0.1", out[12:16])
		}
		if out[16] != 192 || out[17] != 168 || out[18] != 5 || out[19] != 22 {
			t.Fatalf("reflected dst=%v want 192.168.5.22", out[16:20])
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for reflected packet")
	}

	// Wait briefly for counters to update after Write returns.
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) && s.Status().PacketsReflected == 0 {
		time.Sleep(5 * time.Millisecond)
	}
	st = s.Status()
	if st.PacketsReflected != 1 || st.BytesReflected != 40 || st.LastActive == "" {
		t.Fatalf("unexpected reflection stats: %+v", st)
	}

	// Simulate stock firewall flush + tun_only->bypass sysctl reset, then Reconcile.
	fk.mu.Lock()
	fk.forwardRules = [][]string{{"-j", "IsolateLocalForward"}, {"-j", "fwforward"}}
	fk.mu.Unlock()
	writeProcFile(t, procRoot, "net/ipv4/conf/br0/forwarding", "0")
	writeProcFile(t, procRoot, "net/ipv4/conf/sidestore/forwarding", "0")
	if err := s.Reconcile(ctx); err != nil {
		t.Fatalf("Reconcile failed: %v", err)
	}
	if readProcFile(t, tunFwd) != "1" {
		t.Fatal("Reconcile did not restore sidestore/forwarding=1")
	}

	// Stop must cleanly terminate loop, delete both FORWARD rules, and restore br0/forwarding=0.
	if err := s.Stop(ctx); err != nil {
		t.Fatalf("Stop failed: %v", err)
	}
	st = s.Status()
	if st.Enabled || st.Running || st.Error != "" {
		t.Fatalf("unexpected status after Stop: %+v", st)
	}
	for _, r := range fk.rulesSnapshot() {
		if sideStoreRuleKind(r, "br0") >= 0 {
			t.Fatalf("FORWARD rule leaked after Stop: %v", r)
		}
	}
}

func TestSideStoreLinuxStartRollbackOnSecondRuleFailure(t *testing.T) {
	fk := newLegacyIPTables1413Fake()
	fk.failInsertAt = 2 // 1st rule succeeds, 2nd fails
	procRoot := t.TempDir()
	writeProcFile(t, procRoot, "net/ipv4/ip_forward", "0")
	brFwd := writeProcFile(t, procRoot, "net/ipv4/conf/br0/forwarding", "0")
	writeProcFile(t, procRoot, "net/ipv4/conf/sidestore/forwarding", "0")
	writeProcFile(t, procRoot, "net/ipv4/conf/sidestore/rp_filter", "1")

	tun := newMemTUN()
	s := NewSideStoreReflector(fk, "br0")
	s.procSys = procRoot
	s.openTUN = func(string) (io.ReadWriteCloser, error) { return tun, nil }

	err := s.Start(context.Background())
	if err == nil || !strings.Contains(err.Error(), "sidestore: 添加 FORWARD 规则失败") {
		t.Fatalf("expected FORWARD rule add error, got %v", err)
	}
	st := s.Status()
	if st.Enabled || st.Running || st.Error == "" {
		t.Fatalf("failed Start left bad status: %+v", st)
	}
	// Rollback must remove the 1st inserted rule, close TUN, and restore br0/forwarding=0.
	for _, r := range fk.rulesSnapshot() {
		if sideStoreRuleKind(r, "br0") >= 0 {
			t.Fatalf("partial FORWARD rule leaked on Start rollback: %v", r)
		}
	}
	if readProcFile(t, brFwd) != "0" {
		t.Fatalf("br0/forwarding not rolled back to 0: %s", readProcFile(t, brFwd))
	}
	tun.mu.Lock()
	closed := tun.closed
	tun.mu.Unlock()
	if !closed {
		t.Fatal("TUN fd was not closed on Start rollback")
	}
}

func TestSideStoreLinuxStopNoDeadlockOnNonErrClosedReadError(t *testing.T) {
	fk := newLegacyIPTables1413Fake()
	tun := newMemTUN()
	tun.readErr = errors.New("simulated ENODEV on close")

	s := NewSideStoreReflector(fk, "br0")
	s.procSys = t.TempDir()
	s.openTUN = func(string) (io.ReadWriteCloser, error) { return tun, nil }

	if err := s.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	start := time.Now()
	if err := s.Stop(context.Background()); err != nil {
		t.Fatalf("Stop: %v", err)
	}
	if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
		t.Fatalf("Stop stalled for %v (deadlock regression)", elapsed)
	}
}
