package dnsguard

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// PluginDNSScope selects which LAN clients are forwarded to a plugin's local DNS listener.
type PluginDNSScope struct {
	Mode    string   // "lan" | "devices"
	Devices []string // MACs (upper/lower) or IPv4 addresses when Mode == "devices"
}

type pluginDNSRoute struct {
	id         string
	addr       string
	mode       string
	macs       map[string]bool
	ips        map[string]bool
	answered   atomic.Uint64
	fallback   atomic.Uint64
	failures   atomic.Int32
	retryAfter atomic.Int64
}

type pluginRoutes struct {
	sync.RWMutex
	order  []string
	routes map[string]*pluginDNSRoute
}

// AttachPluginDNS registers a plugin's standard UDP/TCP DNS listener (e.g. "127.0.0.1:1056")
// for LAN or per-device queries. Queries automatically fall back to ZTEPlus upstream DNS
// if the plugin times out, is down, or returns a malformed response.
func (s *Server) AttachPluginDNS(pluginID, addr string, scope PluginDNSScope) error {
	pluginID = strings.TrimSpace(pluginID)
	addr = strings.TrimSpace(addr)
	if pluginID == "" || addr == "" {
		return errors.New("dnsguard: plugin id and dns address required")
	}
	if _, _, err := net.SplitHostPort(addr); err != nil {
		return errors.New("dnsguard: invalid plugin dns address")
	}
	mode := strings.ToLower(strings.TrimSpace(scope.Mode))
	if mode == "" {
		mode = "lan"
	}
	if mode != "lan" && mode != "devices" {
		return errors.New("dnsguard: invalid plugin dns scope mode")
	}
	r := &pluginDNSRoute{
		id:   pluginID,
		addr: addr,
		mode: mode,
		macs: map[string]bool{},
		ips:  map[string]bool{},
	}
	for _, dev := range scope.Devices {
		dev = strings.TrimSpace(dev)
		if dev == "" {
			continue
		}
		if ip, err := netip.ParseAddr(dev); err == nil {
			r.ips[ip.Unmap().String()] = true
		} else {
			r.macs[strings.ToUpper(dev)] = true
		}
	}
	p := &s.plugins
	p.Lock()
	defer p.Unlock()
	if p.routes == nil {
		p.routes = map[string]*pluginDNSRoute{}
	}
	if _, exists := p.routes[pluginID]; !exists {
		p.order = append(p.order, pluginID)
	}
	p.routes[pluginID] = r
	return nil
}

// DetachPluginDNS removes a plugin's DNS upstream hook.
func (s *Server) DetachPluginDNS(pluginID string) {
	p := &s.plugins
	p.Lock()
	defer p.Unlock()
	if _, ok := p.routes[pluginID]; !ok {
		return
	}
	delete(p.routes, pluginID)
	kept := p.order[:0]
	for _, id := range p.order {
		if id != pluginID {
			kept = append(kept, id)
		}
	}
	p.order = kept
}

func (s *Server) HasPluginDNS() bool {
	s.plugins.RLock()
	defer s.plugins.RUnlock()
	return len(s.plugins.routes) > 0
}

// PluginDNSStats returns live counters for a plugin's DNS hook.
func (s *Server) PluginDNSStats(pluginID string) (active bool, answered, fallback uint64) {
	p := &s.plugins
	p.RLock()
	defer p.RUnlock()
	r := p.routes[pluginID]
	if r == nil {
		return false, 0, 0
	}
	return true, r.answered.Load(), r.fallback.Load()
}

func (s *Server) matchPluginRoute(client string) *pluginDNSRoute {
	p := &s.plugins
	p.RLock()
	if len(p.order) == 0 {
		p.RUnlock()
		return nil
	}
	routes := make([]*pluginDNSRoute, 0, len(p.order))
	for _, id := range p.order {
		if r := p.routes[id]; r != nil {
			routes = append(routes, r)
		}
	}
	p.RUnlock()

	addr, err := netip.ParseAddr(client)
	if err != nil {
		return nil
	}
	addr = addr.Unmap()
	if addr.IsLoopback() {
		return nil
	}
	ipStr := addr.String()

	s.mu.RLock()
	seen := s.clients[ipStr]
	s.mu.RUnlock()
	if seen != nil && seen.exempt {
		return nil
	}
	mac := ""
	if seen != nil {
		mac = strings.ToUpper(seen.mac)
	}

	// Prefer explicit per-device match before whole-LAN route.
	var lanRoute *pluginDNSRoute
	for _, r := range routes {
		if r.mode == "devices" {
			if r.ips[ipStr] || (mac != "" && r.macs[mac]) {
				return r
			}
		} else if r.mode == "lan" && lanRoute == nil {
			lanRoute = r
		}
	}
	return lanRoute
}

func (s *Server) pluginAnswer(client string, msg []byte, q Query) []byte {
	if q.Opcode != 0 {
		return nil
	}
	r := s.matchPluginRoute(client)
	if r == nil {
		return nil
	}
	if until := r.retryAfter.Load(); until != 0 {
		now := s.now().UnixNano()
		// After the cooldown only one request probes the listener.
		if now < until || !r.retryAfter.CompareAndSwap(until, now+int64(15*time.Second)) {
			r.fallback.Add(1)
			return nil
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer cancel()
	resp, err := exchangePluginDNS(ctx, r.addr, msg)
	if err != nil || !validPluginAnswer(resp, q) {
		if r.failures.Add(1) >= 3 {
			r.retryAfter.Store(s.now().Add(15 * time.Second).UnixNano())
		}
		r.fallback.Add(1)
		return nil
	}
	r.failures.Store(0)
	r.retryAfter.Store(0)
	r.answered.Add(1)
	return resp
}

func exchangePluginDNS(ctx context.Context, addr string, msg []byte) ([]byte, error) {
	d := net.Dialer{}
	conn, err := d.DialContext(ctx, "udp", addr)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	if _, err := conn.Write(msg); err != nil {
		return nil, err
	}
	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	if err != nil {
		return nil, err
	}
	resp := buf[:n]
	// If truncated (TC bit set), retry over TCP.
	if len(resp) >= 12 && resp[2]&0x02 != 0 {
		return exchangePluginDNSTCP(ctx, addr, msg)
	}
	return resp, nil
}

func exchangePluginDNSTCP(ctx context.Context, addr string, msg []byte) ([]byte, error) {
	d := net.Dialer{}
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	var hdr [2]byte
	binary.BigEndian.PutUint16(hdr[:], uint16(len(msg)))
	if _, err := conn.Write(hdr[:]); err != nil {
		return nil, err
	}
	if _, err := conn.Write(msg); err != nil {
		return nil, err
	}
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return nil, err
	}
	size := int(binary.BigEndian.Uint16(hdr[:]))
	if size < 12 {
		return nil, errors.New("short tcp dns response")
	}
	resp := make([]byte, size)
	if _, err := io.ReadFull(conn, resp); err != nil {
		return nil, err
	}
	return resp, nil
}

func validPluginAnswer(resp []byte, q Query) bool {
	if len(resp) < 12+len(q.Question) || len(resp) > 65535 ||
		binary.BigEndian.Uint16(resp) != q.ID ||
		resp[2]&0x82 != 0x80 ||
		binary.BigEndian.Uint16(resp[4:]) != 1 ||
		!bytes.Equal(resp[12:12+len(q.Question)], q.Question) {
		return false
	}
	code := ResponseRCode(resp)
	return code == rcodeNoError || code == rcodeNXDomain
}
