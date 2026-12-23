package dnsguard

import (
	"encoding/binary"
	"net"
	"testing"
	"time"

	"zteplus/internal/model"
)

func buildTestDNSQuery(id uint16, name string) []byte {
	var q []byte
	q = binary.BigEndian.AppendUint16(q, id)
	q = append(q, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00)
	for _, label := range splitLabels(name) {
		q = append(q, byte(len(label)))
		q = append(q, label...)
	}
	q = append(q, 0x00, 0x00, 0x01, 0x00, 0x01)
	return q
}

func splitLabels(name string) []string {
	var out []string
	start := 0
	for i := 0; i < len(name); i++ {
		if name[i] == '.' {
			if i > start {
				out = append(out, name[start:i])
			}
			start = i + 1
		}
	}
	if start < len(name) {
		out = append(out, name[start:])
	}
	return out
}

func startFakePluginDNS(t *testing.T, answerIP [4]byte) (string, func()) {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 2048)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			q, err := parseQueryView(buf[:n])
			if err != nil {
				continue
			}
			resp := make([]byte, 0, 12+len(q.Question)+16)
			resp = binary.BigEndian.AppendUint16(resp, q.ID)
			resp = append(resp, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00)
			resp = append(resp, q.Question...)
			resp = append(resp, 0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x04)
			resp = append(resp, answerIP[:]...)
			_, _ = pc.WriteTo(resp, addr)
		}
	}()
	return pc.LocalAddr().String(), func() {
		_ = pc.Close()
		<-done
	}
}

func TestPluginDNSLANAndDeviceScopeAndFallback(t *testing.T) {
	s := New(Config{Now: time.Now})
	s.ObserveDevices([]model.Device{
		{IP: "192.168.5.11", MAC: "AA:BB:CC:DD:EE:01", Role: model.RoleAdblockOnly, Online: true},
		{IP: "192.168.5.12", MAC: "AA:BB:CC:DD:EE:02", Role: model.RoleAdblockOnly, Online: true},
		{IP: "192.168.5.13", MAC: "AA:BB:CC:DD:EE:03", Role: model.RoleDirectClean, Online: true},
	}, time.Now())

	addr, stop := startFakePluginDNS(t, [4]byte{198, 18, 0, 42})
	defer stop()

	// Device-scoped route matches by MAC, ignores other clients and exempt clients.
	if err := s.AttachPluginDNS("proxy", addr, PluginDNSScope{Mode: "devices", Devices: []string{"aa:bb:cc:dd:ee:01"}}); err != nil {
		t.Fatal(err)
	}
	msg := buildTestDNSQuery(0x1234, "example.com")
	q, _ := parseQueryView(msg)

	if resp := s.pluginAnswer("192.168.5.11", msg, q); resp == nil {
		t.Fatal("expected answer for selected device")
	}
	if resp := s.pluginAnswer("192.168.5.12", msg, q); resp != nil {
		t.Fatal("unselected device should not hit device-scoped plugin")
	}

	// Switch to LAN scope: non-exempt devices hit plugin; direct_clean (exempt) skipped.
	if err := s.AttachPluginDNS("proxy", addr, PluginDNSScope{Mode: "lan"}); err != nil {
		t.Fatal(err)
	}
	if resp := s.pluginAnswer("192.168.5.12", msg, q); resp == nil {
		t.Fatal("expected answer for LAN client")
	}
	if resp := s.pluginAnswer("192.168.5.13", msg, q); resp != nil {
		t.Fatal("exempt direct_clean device should bypass plugin DNS")
	}
	active, answered, fallback := s.PluginDNSStats("proxy")
	if !active || answered != 1 || fallback != 0 {
		t.Fatalf("stats active=%v answered=%d fallback=%d", active, answered, fallback)
	}

	// Stop plugin DNS listener -> transparently returns nil (fallback) and increments fallback count.
	stop()
	if resp := s.pluginAnswer("192.168.5.12", msg, q); resp != nil {
		t.Fatal("expected fallback nil when plugin DNS is down")
	}
	_, _, fallback = s.PluginDNSStats("proxy")
	if fallback != 1 {
		t.Fatalf("expected fallback=1, got %d", fallback)
	}

	s.DetachPluginDNS("proxy")
	if active, _, _ := s.PluginDNSStats("proxy"); active {
		t.Fatal("expected plugin DNS detached")
	}
}

func TestPluginDNSBreakerAndTruncatedFallback(t *testing.T) {
	now := time.Now()
	s := New(Config{Now: func() time.Time { return now }})
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	if err = s.AttachPluginDNS("test", pc.LocalAddr().String(), PluginDNSScope{Mode: "lan"}); err != nil || !s.HasPluginDNS() {
		t.Fatal(err)
	}
	msg := buildTestDNSQuery(100, "device.test")
	q, _ := parseQueryView(msg)
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 1024)
		for i := 0; i < 4; i++ {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			buf[2] = 0x82
			if i == 3 {
				buf[2] = 0x80
			}
			_, _ = pc.WriteTo(buf[:n], addr)
		}
	}()
	for i := 0; i < 4; i++ {
		if s.pluginAnswer("192.0.2.10", msg, q) != nil {
			t.Fatalf("expected fallback at %d", i)
		}
	}
	r := s.plugins.routes["test"]
	if r.failures.Load() != 3 || r.retryAfter.Load() == 0 {
		t.Fatal("breaker not open")
	}
	now = now.Add(16 * time.Second)
	if s.pluginAnswer("192.0.2.10", msg, q) == nil || r.retryAfter.Load() != 0 {
		t.Fatal("probe did not restore route")
	}
	<-done
}
