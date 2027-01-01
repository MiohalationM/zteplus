package main

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	uuCacheTTL      = 30 * time.Second
	clientsCacheTTL = 15 * time.Second
)

type ClientEntry struct {
	IP       string `json:"ip"`
	MAC      string `json:"mac"`
	Hostname string `json:"hostname"`
	Bypassed bool   `json:"bypassed"`
	Paused   bool   `json:"paused"`
}

type SystemStatus struct {
	Model          string `json:"model"`
	Firmware       string `json:"firmware"`
	Arch           string `json:"arch"`
	CPUsAllowed    string `json:"cpus_allowed"`
	CPUOnline      int    `json:"cpu_online"`
	UptimeSec      uint64 `json:"uptime_sec"`
	MemTotalKB     uint64 `json:"mem_total_kb"`
	MemUsedKB      uint64 `json:"mem_used_kb"`
	MemAvailKB     uint64 `json:"mem_avail_kb"`
	GoHeapAllocKB  uint64 `json:"go_heap_alloc_kb"`
	GoSysKB        uint64 `json:"go_sys_kb"`
	FlashPath      string `json:"flash_path"`
	FlashFreeX100  uint64 `json:"flash_free_mib"`
	FlashTotalX100 uint64 `json:"flash_total_mib"`
	TempC          int    `json:"temp_c"`
	TempValid      bool   `json:"temp_valid"`
}

type UUPluginStatus struct {
	Supported bool   `json:"supported"`
	Enabled   bool   `json:"enabled"`
	Running   bool   `json:"running"`
	PID       int    `json:"pid,omitempty"`
	RSSKB     uint64 `json:"rss_kb"`
	Note      string `json:"note,omitempty"`
}

type SysInspector struct {
	runner             CmdRunner
	dataDir            string
	procRoot           string
	sysRoot            string
	leasePaths         []string
	identityOnce       sync.Once
	model              string
	firmware           string
	uuMu               sync.Mutex
	uuCached           UUPluginStatus
	uuCachedUntil      time.Time
	uuCacheValid       bool
	uuCacheGen         uint64
	clientsMu          sync.Mutex
	clientsCached      []ClientEntry
	clientsCachedIface string
	clientsCachedUntil time.Time
	clientsCacheValid  bool
}

func NewSysInspector(runner CmdRunner, dataDir string) *SysInspector {
	if runner == nil {
		runner = OSRunner{}
	}
	return &SysInspector{
		runner:     runner,
		dataDir:    dataDir,
		procRoot:   "/proc",
		sysRoot:    "/sys",
		leasePaths: []string{"/tmp/dhcp.leases", "/var/lib/misc/udhcpd.leases", "/var/udhcpd/udhcpd.leases"},
	}
}

func (s *SysInspector) Collect(ctx context.Context) SystemStatus {
	model, firmware := s.probeIdentityOnce(ctx)
	rssKB, vsizeKB, cpusAllowed := readProcStatus(filepath.Join(s.procRoot, "self", "status"))
	cpuOnline := 0
	if s.sysRoot != "" {
		if b, err := os.ReadFile(filepath.Join(s.sysRoot, "devices", "system", "cpu", "online")); err == nil {
			cpuOnline = parseCPUList(string(b))
		}
	}
	if cpuOnline == 0 && cpusAllowed != "" {
		cpuOnline = parseCPUList(cpusAllowed)
	}
	if cpuOnline == 0 {
		cpuOnline = runtime.NumCPU()
	}
	st := SystemStatus{
		Model:         model,
		Firmware:      firmware,
		Arch:          runtime.GOARCH,
		CPUsAllowed:   cpusAllowed,
		CPUOnline:     cpuOnline,
		GoHeapAllocKB: rssKB,
		GoSysKB:       vsizeKB,
		FlashPath:     s.dataDir,
	}

	if b, err := os.ReadFile(filepath.Join(s.procRoot, "uptime")); err == nil {
		st.UptimeSec = parseUptime(string(b))
	}
	if b, err := os.ReadFile(filepath.Join(s.procRoot, "meminfo")); err == nil {
		st.MemTotalKB, st.MemAvailKB, st.MemUsedKB = parseMemInfo(string(b))
	}
	if b, err := os.ReadFile(filepath.Join(s.procRoot, "tempsensor")); err == nil {
		if t, ok := parseTempSensor(string(b)); ok {
			st.TempC = t
			st.TempValid = true
		}
	}
	flashTarget := s.dataDir
	if _, err := os.Stat(flashTarget); err != nil {
		flashTarget = filepath.Dir(flashTarget)
	}
	var fs syscall.Statfs_t
	if err := syscall.Statfs(flashTarget, &fs); err == nil && fs.Bsize > 0 {
		freeBytes := uint64(fs.Bavail) * uint64(fs.Bsize)
		totalBytes := uint64(fs.Blocks) * uint64(fs.Bsize)
		st.FlashFreeX100 = (freeBytes * 100) / (1024 * 1024)
		st.FlashTotalX100 = (totalBytes * 100) / (1024 * 1024)
	}
	return st
}

func (s *SysInspector) probeIdentityOnce(ctx context.Context) (string, string) {
	s.identityOnce.Do(func() {
		var dtModel, boardType, devModel string
		firmware := "unknown"
		if b, err := os.ReadFile(filepath.Join(s.procRoot, "device-tree", "model")); err == nil {
			dtModel = strings.TrimSpace(strings.TrimRight(string(b), "\x00"))
		}
		if b, err := os.ReadFile(filepath.Join(s.procRoot, "capability", "boardtype")); err == nil {
			boardType = parseBoardType(string(b))
		}
		if out, err := s.runner.Run(ctx, "sendcmd", "1", "DB", "p", "DevInfo"); err == nil {
			if m := parseSendcmdField(out, "ModelName"); m != "" {
				devModel = m
			}
			if fw := parseSendcmdField(out, "SoftwareVer"); fw != "" {
				firmware = fw
			} else if fw := parseSendcmdField(out, "SoftwareVersion"); fw != "" {
				firmware = fw
			}
		}
		if firmware == "unknown" {
			if b, err := os.ReadFile("/etc/version"); err == nil {
				if fw := strings.TrimSpace(string(b)); fw != "" {
					firmware = fw
				}
			}
		}
		s.model = formatLiteModel(devModel, dtModel, boardType)
		s.firmware = firmware
	})
	return s.model, s.firmware
}

func parseBoardType(raw string) string {
	for _, line := range strings.Split(raw, "\n") {
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		if strings.EqualFold(strings.TrimSpace(k), "type") {
			return strings.TrimSpace(strings.TrimRight(v, "\x00"))
		}
	}
	return ""
}

func formatLiteModel(devModel, dtModel, boardType string) string {
	upDev := strings.ToUpper(strings.TrimSpace(devModel))
	upBoard := strings.ToUpper(strings.TrimSpace(boardType))
	switch {
	case upBoard == "SR6110" || strings.Contains(upDev, "SR6110"):
		return "AX3000 Pro+ / ZXSLC SR6110"
	case upBoard == "SR6211" || strings.Contains(upDev, "SR6211"):
		return "AX5400 Pro+ / ZXSLC SR6211"
	case upBoard == "SR6105" || strings.Contains(upDev, "SR6105"):
		return "晴天 AX3000 / ZXSLC SR6105"
	case upBoard == "E2633" || strings.Contains(upDev, "E2633"):
		return "AX3000 / ZXHN E2633"
	case upBoard == "E1630" || strings.Contains(upDev, "E2631"):
		return "AX3000 / ZXHN E2631"
	}
	if m := strings.TrimSpace(devModel); m != "" {
		return m
	}
	if m := strings.TrimSpace(boardType); m != "" {
		return m
	}
	if m := strings.TrimSpace(dtModel); m != "" {
		return m
	}
	return "ZTE Router"
}

func parseUptime(raw string) uint64 {
	fields := strings.Fields(raw)
	if len(fields) == 0 {
		return 0
	}
	tok := fields[0]
	if dot := strings.IndexByte(tok, '.'); dot >= 0 {
		tok = tok[:dot]
	}
	n, _ := strconv.ParseUint(tok, 10, 64)
	return n
}

func parseMemInfo(raw string) (totalKB, availKB, usedKB uint64) {
	var freeKB, bufKB, cacheKB uint64
	hasAvail := false
	for _, line := range strings.Split(raw, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		val, err := strconv.ParseUint(fields[1], 10, 64)
		if err != nil {
			continue
		}
		switch fields[0] {
		case "MemTotal:":
			totalKB = val
		case "MemAvailable:":
			availKB = val
			hasAvail = true
		case "MemFree:":
			freeKB = val
		case "Buffers:":
			bufKB = val
		case "Cached:":
			cacheKB = val
		}
	}
	if !hasAvail {
		availKB = freeKB + bufKB + cacheKB
	}
	if availKB > totalKB {
		availKB = totalKB
	}
	usedKB = totalKB - availKB
	return
}

// parseTempSensor supports all 3 observed ZTE /proc/tempsensor formats:
//   - "52\n"
//   - "temp: 51 C  volt: 865 mV\n"
//   - "power:on\nvoltage:882 (mV)\ntemper value: 43\n"
func parseTempSensor(raw string) (int, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return 0, false
	}
	if n, err := strconv.Atoi(s); err == nil && n > 0 && n < 150 {
		return n, true
	}
	low := strings.ToLower(s)
	for _, marker := range []string{"temper value:", "temp:", "temperature:"} {
		if idx := strings.Index(low, marker); idx >= 0 {
			rest := strings.TrimSpace(low[idx+len(marker):])
			if n, ok := parseLeadingInt(rest); ok && n > 0 && n < 150 {
				return n, true
			}
		}
	}
	return 0, false
}

func parseLeadingInt(s string) (int, bool) {
	end := 0
	if end < len(s) && s[end] == '-' {
		end++
	}
	start := end
	for end < len(s) && s[end] >= '0' && s[end] <= '9' {
		end++
	}
	if end == start {
		return 0, false
	}
	n, err := strconv.Atoi(s[:end])
	return n, err == nil
}

func parseSendcmdField(out, fieldName string) string {
	needle := `name="` + fieldName + `"`
	idx := strings.Index(out, needle)
	if idx < 0 {
		return ""
	}
	line := out[idx:]
	if nl := strings.IndexByte(line, '\n'); nl >= 0 {
		line = line[:nl]
	}
	valKey := `val="`
	vi := strings.Index(line, valKey)
	if vi < 0 {
		return ""
	}
	rest := line[vi+len(valKey):]
	end := strings.IndexByte(rest, '"')
	if end < 0 {
		return ""
	}
	return strings.TrimSpace(rest[:end])
}

func (s *SysInspector) invalidateUUCache() {
	s.uuMu.Lock()
	s.uuCacheValid = false
	s.uuCacheGen++
	s.uuMu.Unlock()
}

func (s *SysInspector) UUStatus(ctx context.Context) UUPluginStatus {
	now := time.Now()
	s.uuMu.Lock()
	gen := s.uuCacheGen
	if s.uuCacheValid && now.Before(s.uuCachedUntil) {
		st := s.uuCached
		s.uuMu.Unlock()
		return st
	}
	s.uuMu.Unlock()

	st := s.probeUUStatus(ctx)

	s.uuMu.Lock()
	if s.uuCacheGen == gen {
		s.uuCached = st
		s.uuCachedUntil = time.Now().Add(uuCacheTTL)
		s.uuCacheValid = true
	}
	s.uuMu.Unlock()
	return st
}

func (s *SysInspector) probeUUStatus(ctx context.Context) UUPluginStatus {
	st := UUPluginStatus{}
	if out, err := s.runner.Run(ctx, "sendcmd", "1", "DB", "p", "QDCfg"); err == nil {
		if val := parseSendcmdField(out, "QdUUplugindEnable"); val != "" {
			st.Supported = true
			st.Enabled = val == "1"
		}
	}
	pid, rssKB := findProcessRSS(s.procRoot, "uuplugin")
	if pid > 0 {
		st.Running = true
		st.PID = pid
		st.RSSKB = rssKB
	}
	if !st.Supported {
		st.Note = "未检测到原厂 QDCfg.QdUUplugindEnable 参数"
	} else if st.Running && st.RSSKB > 0 {
		st.Note = fmt.Sprintf("暂停后可释放约 %d.%d MiB 内存（保留 /UUPlugin 原厂文件）", st.RSSKB/1024, (st.RSSKB%1024)*10/1024)
	} else if !st.Enabled {
		st.Note = "已暂停（原厂 /UUPlugin 文件完整保留，可随时恢复）"
	}
	return st
}

func (s *SysInspector) SetUUEnabled(ctx context.Context, enabled bool) (UUPluginStatus, error) {
	val := "0"
	if enabled {
		val = "1"
	}
	out, err := s.runner.Run(ctx, "sendcmd", "1", "DB", "p", "QDCfg")
	if err != nil || parseSendcmdField(out, "QdUUplugindEnable") == "" {
		s.invalidateUUCache()
		return s.UUStatus(ctx), errors.New("current firmware does not expose QDCfg.QdUUplugindEnable")
	}
	if _, err := s.runner.Run(ctx, "sendcmd", "1", "DB", "set", "QDCfg", "0", "QdUUplugindEnable", val); err != nil {
		s.invalidateUUCache()
		return s.UUStatus(ctx), err
	}
	if _, err := s.runner.Run(ctx, "sendcmd", "1", "DB", "save"); err != nil {
		s.invalidateUUCache()
		return s.UUStatus(ctx), err
	}
	_, _ = s.runner.Run(ctx, "sync")

	if !enabled {
		_, _ = s.runner.Run(ctx, "killall", "uuplugin")
	} else {
		_, _ = s.runner.Run(ctx, "sh", "-c", "type uuplugind >/dev/null 2>&1 && (uuplugind >/dev/null 2>&1 &) || true")
	}
	s.invalidateUUCache()
	return s.UUStatus(ctx), nil
}

func readProcMem(statusPath string) (rssKB, vsizeKB uint64) {
	rssKB, vsizeKB, _ = readProcStatus(statusPath)
	return rssKB, vsizeKB
}

func readProcStatus(statusPath string) (rssKB, vsizeKB uint64, cpusAllowed string) {
	data, err := os.ReadFile(statusPath)
	if err != nil {
		return 0, 0, ""
	}
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, "VmRSS:") {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				rssKB, _ = strconv.ParseUint(fields[1], 10, 64)
			}
		} else if strings.HasPrefix(line, "VmSize:") {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				vsizeKB, _ = strconv.ParseUint(fields[1], 10, 64)
			}
		} else if strings.HasPrefix(line, "Cpus_allowed_list:") {
			cpusAllowed = strings.TrimSpace(strings.TrimPrefix(line, "Cpus_allowed_list:"))
		}
	}
	return rssKB, vsizeKB, cpusAllowed
}

func forEachCPUInList(raw string, fn func(cpu int)) {
	for _, part := range strings.Split(strings.TrimSpace(raw), ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		aStr, bStr, isRange := strings.Cut(part, "-")
		a, err := strconv.Atoi(strings.TrimSpace(aStr))
		if err != nil || a < 0 {
			continue
		}
		if !isRange {
			fn(a)
			continue
		}
		b, err := strconv.Atoi(strings.TrimSpace(bStr))
		if err != nil || b < a || b-a > 1024 {
			continue
		}
		for i := a; i <= b; i++ {
			fn(i)
		}
	}
}

func parseCPUList(raw string) int {
	seen := make(map[int]struct{}, 8)
	forEachCPUInList(raw, func(cpu int) {
		seen[cpu] = struct{}{}
	})
	return len(seen)
}

func applyGOMAXPROCS(online int) int {
	if os.Getenv("GOMAXPROCS") == "" && online >= 2 {
		n := online
		if n > 2 {
			n = 2
		}
		runtime.GOMAXPROCS(n)
	}
	return runtime.GOMAXPROCS(0)
}

// ListClients reads online LAN clients from /proc/net/arp and best-effort DHCP lease files (zero fork, 15s cache).
func (s *SysInspector) ListClients(lanIface string, bypassMACs []string, pausedMACs ...[]string) []ClientEntry {
	if lanIface == "" {
		lanIface = "br0"
	}
	now := time.Now()
	var base []ClientEntry
	s.clientsMu.Lock()
	if s.clientsCacheValid && s.clientsCachedIface == lanIface && now.Before(s.clientsCachedUntil) {
		base = s.clientsCached
		s.clientsMu.Unlock()
	} else {
		s.clientsMu.Unlock()
		arpRaw, _ := os.ReadFile(filepath.Join(s.procRoot, "net", "arp"))
		hostByMAC, hostByIP := readLeaseHostnames(s.leasePaths)
		base = parseProcARP(string(arpRaw), lanIface, hostByMAC, hostByIP)
		needFallback := false
		for _, c := range base {
			if c.Hostname == "" {
				needFallback = true
				break
			}
		}
		if needFallback && s.runner != nil {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			out, err := s.runner.Run(ctx, "sendcmd", "1", "DB", "p", "DHCPSHostInfo")
			cancel()
			if err == nil && out != "" {
				fbMAC, fbIP := parseDHCPSHostInfo(out)
				for i := range base {
					if base[i].Hostname != "" {
						continue
					}
					if hn := fbMAC[base[i].MAC]; hn != "" {
						base[i].Hostname = hn
					} else if hn := fbIP[base[i].IP]; hn != "" {
						base[i].Hostname = hn
					}
				}
			}
		}
		s.clientsMu.Lock()
		s.clientsCached = base
		s.clientsCachedIface = lanIface
		s.clientsCachedUntil = now.Add(clientsCacheTTL)
		s.clientsCacheValid = true
		s.clientsMu.Unlock()
	}
	if len(base) == 0 {
		return []ClientEntry{}
	}
	bypass := make(map[string]struct{}, len(bypassMACs))
	for _, raw := range bypassMACs {
		if m, err := normalizeMAC(raw); err == nil {
			bypass[m] = struct{}{}
		}
	}
	var paused map[string]struct{}
	if len(pausedMACs) > 0 && len(pausedMACs[0]) > 0 {
		paused = make(map[string]struct{}, len(pausedMACs[0]))
		for _, raw := range pausedMACs[0] {
			if m, err := normalizeMAC(raw); err == nil {
				paused[m] = struct{}{}
			}
		}
	}
	out := make([]ClientEntry, len(base))
	for i, c := range base {
		_, c.Bypassed = bypass[c.MAC]
		if paused != nil {
			_, c.Paused = paused[c.MAC]
		}
		out[i] = c
	}
	return out
}

// LookupMACByIP resolves an IPv4 LAN address to its normalized uppercase MAC via /proc/net/arp.
func (s *SysInspector) LookupMACByIP(lanIface, ipStr string) string {
	addr, err := netip.ParseAddr(strings.TrimSpace(ipStr))
	if err != nil {
		return ""
	}
	addr = addr.Unmap()
	if addr.IsLoopback() || addr.IsUnspecified() {
		return ""
	}
	wantIP := addr.String()
	if lanIface == "" {
		lanIface = "br0"
	}
	if arpRaw, err := os.ReadFile(filepath.Join(s.procRoot, "net", "arp")); err == nil {
		for _, c := range parseProcARP(string(arpRaw), lanIface, nil, nil) {
			if c.IP == wantIP {
				return c.MAC
			}
		}
		return ""
	}
	s.clientsMu.Lock()
	cached := s.clientsCached
	s.clientsMu.Unlock()
	for _, c := range cached {
		if c.IP == wantIP {
			return c.MAC
		}
	}
	return ""
}

func parseProcARP(raw, lanIface string, hostByMAC, hostByIP map[string]string) []ClientEntry {
	lines := strings.Split(raw, "\n")
	out := make([]ClientEntry, 0, len(lines))
	seen := make(map[string]struct{}, len(lines))
	for i, line := range lines {
		if i == 0 {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 6 {
			continue
		}
		ipStr, flags, macRaw, dev := fields[0], fields[2], fields[3], fields[5]
		if dev != lanIface || flags == "0x0" || flags == "0" {
			continue
		}
		addr, err := netip.ParseAddr(ipStr)
		if err != nil {
			continue
		}
		mac, err := normalizeMAC(macRaw)
		if err != nil || mac == "00:00:00:00:00:00" {
			continue
		}
		key := addr.Unmap().String() + "|" + mac
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		hn := hostByMAC[mac]
		if hn == "" {
			hn = hostByIP[addr.Unmap().String()]
		}
		out = append(out, ClientEntry{
			IP:       addr.Unmap().String(),
			MAC:      mac,
			Hostname: hn,
		})
	}
	slices.SortFunc(out, func(a, b ClientEntry) int {
		pa, ea := netip.ParseAddr(a.IP)
		pb, eb := netip.ParseAddr(b.IP)
		if ea == nil && eb == nil {
			if c := pa.Compare(pb); c != 0 {
				return c
			}
		}
		return strings.Compare(a.MAC, b.MAC)
	})
	return out
}

func parseDHCPSHostInfo(out string) (byMAC, byIP map[string]string) {
	byMAC = make(map[string]string)
	byIP = make(map[string]string)
	rest := out
	for {
		start := strings.Index(rest, "<Row")
		if start < 0 {
			break
		}
		rest = rest[start:]
		end := strings.Index(rest, "</Row>")
		var row string
		if end >= 0 {
			row = rest[:end+len("</Row>")]
			rest = rest[end+len("</Row>"):]
		} else {
			row = rest
			rest = ""
		}
		var rawHost, rawMAC, rawIP string
		for _, k := range [...]string{"HostName", "Hostname"} {
			if v := parseSendcmdField(row, k); v != "" {
				rawHost = v
				break
			}
		}
		hn := cleanHostname(rawHost)
		if hn == "" {
			continue
		}
		for _, k := range [...]string{"MACAddr", "MacAddr", "Chaddr"} {
			if v := parseSendcmdField(row, k); v != "" {
				rawMAC = v
				break
			}
		}
		for _, k := range [...]string{"IPAddr", "IpAddr", "Yiaddr"} {
			if v := parseSendcmdField(row, k); v != "" {
				rawIP = v
				break
			}
		}
		if mac, err := normalizeMAC(rawMAC); err == nil {
			if byMAC[mac] == "" {
				byMAC[mac] = hn
			}
		}
		if addr, err := netip.ParseAddr(rawIP); err == nil {
			ip := addr.Unmap().String()
			if byIP[ip] == "" {
				byIP[ip] = hn
			}
		}
	}
	return byMAC, byIP
}

func readLeaseHostnames(paths []string) (byMAC, byIP map[string]string) {
	const maxLeaseBytes = 256 << 10
	byMAC = make(map[string]string)
	byIP = make(map[string]string)
	for _, p := range paths {
		f, err := os.Open(p)
		if err != nil {
			continue
		}
		data, err := io.ReadAll(io.LimitReader(f, maxLeaseBytes+1))
		_ = f.Close()
		if err != nil || len(data) == 0 || len(data) > maxLeaseBytes {
			continue
		}
		// Skip binary lease formats safely.
		isBinary := false
		for _, b := range data {
			if b == 0 {
				isBinary = true
				break
			}
		}
		if isBinary {
			continue
		}
		for _, line := range strings.Split(string(data), "\n") {
			fields := strings.Fields(line)
			if len(fields) < 4 {
				continue
			}
			// dnsmasq dhcp.leases: <expiry> <mac> <ip> <hostname> [client-id]
			mac, err := normalizeMAC(fields[1])
			if err != nil {
				continue
			}
			hn := cleanHostname(fields[3])
			if hn == "" {
				continue
			}
			if byMAC[mac] == "" {
				byMAC[mac] = hn
			}
			if addr, err := netip.ParseAddr(fields[2]); err == nil {
				ip := addr.Unmap().String()
				if byIP[ip] == "" {
					byIP[ip] = hn
				}
			}
		}
	}
	return byMAC, byIP
}

func cleanHostname(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" || s == "*" || strings.EqualFold(s, "unknown") {
		return ""
	}
	if len(s) > 64 {
		s = s[:64]
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] >= 0x7f {
			return ""
		}
	}
	return s
}

func findProcessRSS(procRoot, targetComm string) (int, uint64) {
	f, err := os.Open(procRoot)
	if err != nil {
		return 0, 0
	}
	names, err := f.Readdirnames(-1)
	_ = f.Close()
	if err != nil {
		return 0, 0
	}
	for _, name := range names {
		pid, err := strconv.Atoi(name)
		if err != nil || pid <= 0 {
			continue
		}
		comm, err := os.ReadFile(filepath.Join(procRoot, name, "comm"))
		if err != nil {
			continue
		}
		if strings.TrimSpace(string(comm)) != targetComm {
			continue
		}
		rssKB, _ := readProcMem(filepath.Join(procRoot, name, "status"))
		return pid, rssKB
	}
	return 0, 0
}

func parseMACBytes(raw string) ([6]byte, string, error) {
	var out [6]byte
	s := strings.TrimSpace(raw)
	buf := make([]byte, 0, 12)
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == ':' || c == '-' || c == '.' {
			continue
		}
		if c >= 'a' && c <= 'f' {
			c -= 32
		}
		if !((c >= '0' && c <= '9') || (c >= 'A' && c <= 'F')) {
			return out, "", errors.New("invalid hex char in MAC")
		}
		buf = append(buf, c)
	}
	if len(buf) != 12 {
		return out, "", errors.New("expected 6 octets (AA:BB:CC:DD:EE:FF)")
	}
	decoded, err := hex.DecodeString(string(buf))
	if err != nil || len(decoded) != 6 {
		return out, "", errors.New("invalid MAC")
	}
	copy(out[:], decoded)
	norm := fmt.Sprintf("%02X:%02X:%02X:%02X:%02X:%02X", out[0], out[1], out[2], out[3], out[4], out[5])
	return out, norm, nil
}

func normalizeMAC(raw string) (string, error) {
	_, norm, err := parseMACBytes(raw)
	return norm, err
}

func buildMagicPacket(macStr string) ([102]byte, string, error) {
	var pkt [102]byte
	macBytes, norm, err := parseMACBytes(macStr)
	if err != nil {
		return pkt, "", err
	}
	for i := 0; i < 6; i++ {
		pkt[i] = 0xFF
	}
	for i := 0; i < 16; i++ {
		copy(pkt[6+i*6:], macBytes[:])
	}
	return pkt, norm, nil
}

func SendWOL(macStr, lanIface string) (string, []string, error) {
	pkt, norm, err := buildMagicPacket(macStr)
	if err != nil {
		return "", nil, err
	}
	targets := []string{"255.255.255.255:9"}
	if bcast := ifaceBroadcastIPv4(lanIface); bcast != "" && bcast != "255.255.255.255" {
		targets = append(targets, bcast+":9")
	}
	conn, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4bcast, Port: 9})
	if err != nil {
		return norm, nil, err
	}
	defer conn.Close()
	sent := make([]string, 0, len(targets))
	if _, err := conn.Write(pkt[:]); err == nil {
		sent = append(sent, "255.255.255.255:9")
	}
	if len(targets) > 1 {
		if addr, rerr := net.ResolveUDPAddr("udp4", targets[1]); rerr == nil {
			if c2, derr := net.DialUDP("udp4", nil, addr); derr == nil {
				if _, werr := c2.Write(pkt[:]); werr == nil {
					sent = append(sent, targets[1])
				}
				_ = c2.Close()
			}
		}
	}
	if len(sent) == 0 {
		return norm, nil, errors.New("failed to send WOL broadcast packet")
	}
	return norm, sent, nil
}

func ifaceBroadcastIPv4(name string) string {
	if name == "" {
		return ""
	}
	ifi, err := net.InterfaceByName(name)
	if err != nil {
		return ""
	}
	addrs, err := ifi.Addrs()
	if err != nil {
		return ""
	}
	for _, a := range addrs {
		ipn, ok := a.(*net.IPNet)
		if !ok {
			continue
		}
		ip4 := ipn.IP.To4()
		if ip4 == nil || len(ipn.Mask) != 4 {
			continue
		}
		return net.IPv4(
			ip4[0]|^ipn.Mask[0],
			ip4[1]|^ipn.Mask[1],
			ip4[2]|^ipn.Mask[2],
			ip4[3]|^ipn.Mask[3],
		).String()
	}
	return ""
}
