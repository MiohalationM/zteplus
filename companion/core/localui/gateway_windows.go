//go:build windows

package localui

import (
	"encoding/binary"
	"net"
	"syscall"
	"unsafe"
)

var (
	modIPHlpAPI      = syscall.NewLazyDLL("iphlpapi.dll")
	procGetBestRoute = modIPHlpAPI.NewProc("GetBestRoute")
)

// mibIPForwardRow matches Win32 MIB_IPFORWARDROW (14 DWORDs, 56 bytes on both
// 32-bit and 64-bit Windows).
type mibIPForwardRow struct {
	ForwardDest      uint32
	ForwardMask      uint32
	ForwardPolicy    uint32
	ForwardNextHop   uint32
	ForwardIfIndex   uint32
	ForwardType      uint32
	ForwardProto     uint32
	ForwardAge       uint32
	ForwardNextHopAS uint32
	ForwardMetric1   uint32
	ForwardMetric2   uint32
	ForwardMetric3   uint32
	ForwardMetric4   uint32
	ForwardMetric5   uint32
}

func detectPlatformDefaultGateway() (string, string) {
	if err := procGetBestRoute.Find(); err != nil {
		return "", ""
	}
	// Query best route to a public IPv4 address (223.5.5.5) purely against the
	// local Windows routing table (zero network packets sent).
	var destBytes [4]byte
	copy(destBytes[:], []byte{223, 5, 5, 5})
	dest := binary.LittleEndian.Uint32(destBytes[:])

	var row mibIPForwardRow
	ret, _, _ := procGetBestRoute.Call(
		uintptr(dest),
		0,
		uintptr(unsafe.Pointer(&row)),
	)
	if ret != 0 || row.ForwardNextHop == 0 {
		return "", ""
	}
	var hop [4]byte
	binary.LittleEndian.PutUint32(hop[:], row.ForwardNextHop)
	ip := net.IPv4(hop[0], hop[1], hop[2], hop[3])
	if !isPrivateRouterIPv4(ip) {
		return "", ""
	}
	return ip.String(), "default_route"
}
