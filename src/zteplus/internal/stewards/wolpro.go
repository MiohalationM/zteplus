package stewards

import (
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"

	"zteplus/internal/config"
	"zteplus/internal/util"
)

// PacketSender sends raw UDP payloads (tests inject a recorder).
type PacketSender interface {
	Send(packet []byte, addr string) error
}

// UDPPacketSender is the production implementation.
type UDPPacketSender struct{}

// Send writes one UDP datagram to addr.
func (UDPPacketSender) Send(packet []byte, addr string) error {
	c, err := net.Dial("udp", addr)
	if err != nil {
		return err
	}
	defer c.Close()
	_, err = c.Write(packet)
	return err
}

// BroadcastFromCIDR computes the IPv4 directed broadcast address for cidr
// (e.g. "192.168.5.1/24" or "192.168.5.0/24" -> "192.168.5.255").
func BroadcastFromCIDR(cidr string) (string, error) {
	ip, ipNet, err := net.ParseCIDR(strings.TrimSpace(cidr))
	if err != nil {
		return "", fmt.Errorf("wol: invalid cidr %q: %w", cidr, err)
	}
	ip4 := ip.To4()
	if ip4 == nil || len(ipNet.Mask) != net.IPv4len {
		return "", fmt.Errorf("wol: %q is not an IPv4 CIDR", cidr)
	}
	bcast := make(net.IP, net.IPv4len)
	for i := 0; i < net.IPv4len; i++ {
		bcast[i] = ip4[i] | ^ipNet.Mask[i]
	}
	return bcast.String(), nil
}

// WOLPro sends Wake-on-LAN magic packets and manages saved targets.
type WOLPro struct {
	mu               sync.RWMutex
	sender           PacketSender
	defaultBroadcast string
}

// NewWOLPro creates the service.
func NewWOLPro(sender PacketSender) *WOLPro {
	if sender == nil {
		sender = UDPPacketSender{}
	}
	return &WOLPro{sender: sender}
}

// SetDefaultBroadcast configures the fallback IPv4 broadcast address used when
// a Wake target leaves Broadcast empty. It accepts an IPv4 CIDR (converting it
// to its directed broadcast via BroadcastFromCIDR), an IPv4 address, or "" to
// revert to 255.255.255.255.
func (w *WOLPro) SetDefaultBroadcast(cidrOrIP string) error {
	s := strings.TrimSpace(cidrOrIP)
	var bcast string
	if s != "" {
		if strings.Contains(s, "/") {
			var err error
			bcast, err = BroadcastFromCIDR(s)
			if err != nil {
				return err
			}
		} else {
			ip := net.ParseIP(s)
			if ip == nil || ip.To4() == nil {
				return fmt.Errorf("wol: invalid IPv4 broadcast address %q", cidrOrIP)
			}
			bcast = ip.To4().String()
		}
	}
	w.mu.Lock()
	w.defaultBroadcast = bcast
	w.mu.Unlock()
	return nil
}

// DefaultBroadcast returns the effective fallback broadcast address.
func (w *WOLPro) DefaultBroadcast() string {
	w.mu.RLock()
	b := w.defaultBroadcast
	w.mu.RUnlock()
	if b != "" {
		return b
	}
	return "255.255.255.255"
}

// BuildMagicPacket returns 6x FF followed by 16 copies of the MAC.
func BuildMagicPacket(mac string) ([]byte, error) {
	n, err := util.NormalizeMAC(mac)
	if err != nil {
		return nil, err
	}
	raw := strings.ReplaceAll(n, ":", "")
	var b [6]byte
	for i := 0; i < 6; i++ {
		v, err := strconv.ParseUint(raw[i*2:i*2+2], 16, 8)
		if err != nil {
			return nil, err
		}
		b[i] = byte(v)
	}
	pkt := make([]byte, 0, 6+16*6)
	for i := 0; i < 6; i++ {
		pkt = append(pkt, 0xff)
	}
	for i := 0; i < 16; i++ {
		pkt = append(pkt, b[:]...)
	}
	return pkt, nil
}

// Wake sends a magic packet to broadcast (or a specific host) and port.
func (w *WOLPro) Wake(mac, broadcast string, port int) error {
	pkt, err := BuildMagicPacket(mac)
	if err != nil {
		return err
	}
	broadcast = strings.TrimSpace(broadcast)
	if broadcast == "" {
		broadcast = w.DefaultBroadcast()
	}
	if port <= 0 {
		port = 9
	}
	if port > 65535 {
		return fmt.Errorf("wol: invalid port %d", port)
	}
	addr := net.JoinHostPort(broadcast, strconv.Itoa(port))
	if err := w.sender.Send(pkt, addr); err != nil {
		return err
	}
	return nil
}

// WakeDevice sends to a saved target, honouring its broadcast/port overrides.
func (w *WOLPro) WakeDevice(d config.WOLDevice) error {
	if d.ID == "" {
		return errors.New("wol: device id required")
	}
	return w.Wake(d.MAC, d.Broadcast, d.Port)
}

// ValidateWOLDevice checks and normalises a saved target.
func ValidateWOLDevice(d config.WOLDevice) (config.WOLDevice, error) {
	mac, err := util.NormalizeMAC(d.MAC)
	if err != nil {
		return d, err
	}
	d.MAC = mac
	if strings.TrimSpace(d.Name) == "" {
		d.Name = mac
	}
	if len(d.Name) > 64 {
		return d, errors.New("wol: name too long")
	}
	d.Broadcast = strings.TrimSpace(d.Broadcast)
	if d.Broadcast != "" {
		if ip := net.ParseIP(d.Broadcast); ip == nil || ip.To4() == nil {
			return d, errors.New("wol: invalid broadcast address")
		}
	}
	if d.Port == 0 {
		d.Port = 9
	}
	if d.Port < 1 || d.Port > 65535 {
		return d, errors.New("wol: invalid port")
	}
	return d, nil
}
