package stewards

import (
	"context"
	"net"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"zteplus/internal/model"
)

const (
	meshCacheTTL       = 25 * time.Second
	meshDisabledCacheT = 60 * time.Second
)

// MeshProvider fetches stock EasyMesh / 1905 topology snapshots on demand.
type MeshProvider func(ctx context.Context) *model.MeshTopology

// MeshObserver caches EasyMesh sub-router topology at a low cadence so high-frequency
// /api/v1/status and /api/v1/ha/state polls never fork sendcmd per request.
type MeshObserver struct {
	mu        sync.Mutex
	provider  MeshProvider
	now       func() time.Time
	cached    *model.MeshTopology
	checkedAt time.Time
	ttl       time.Duration
}

// NewMeshObserver builds a read-only cached Mesh topology observer.
func NewMeshObserver(provider MeshProvider, now func() time.Time) *MeshObserver {
	if now == nil {
		now = time.Now
	}
	return &MeshObserver{
		provider: provider,
		now:      now,
		ttl:      meshCacheTTL,
	}
}

// Snapshot returns the latest cached EasyMesh topology, refreshing at most once
// per TTL window. Returns nil when Mesh is disabled or no sub-routers exist.
func (o *MeshObserver) Snapshot() *model.MeshTopology {
	if o == nil {
		return nil
	}
	o.mu.Lock()
	if o.provider == nil {
		o.mu.Unlock()
		return nil
	}
	now := o.now()
	ttl := o.ttl
	if ttl <= 0 {
		ttl = meshCacheTTL
	}
	if !o.checkedAt.IsZero() && now.Sub(o.checkedAt) < ttl {
		snap := cloneMeshTopology(o.cached)
		o.mu.Unlock()
		return snap
	}
	provider := o.provider
	o.mu.Unlock()

	fresh := provider(context.Background())

	o.mu.Lock()
	o.cached = fresh
	o.checkedAt = now
	if fresh == nil || len(fresh.Nodes) == 0 {
		o.ttl = meshDisabledCacheT
	} else {
		o.ttl = meshCacheTTL
	}
	snap := cloneMeshTopology(o.cached)
	o.mu.Unlock()
	return snap
}

func cloneMeshTopology(in *model.MeshTopology) *model.MeshTopology {
	if in == nil {
		return nil
	}
	cp := *in
	if len(in.Nodes) > 0 {
		cp.Nodes = append([]model.MeshNode(nil), in.Nodes...)
	}
	return &cp
}

// NewZTEStockMeshProvider reads stock ZTE EasyMesh CSP tables (`MultiAPCfg`,
// `P1905DeviceInfo`, `LaninfoDev`) with early-exit and zero fork when sendcmd
// is absent.
func NewZTEStockMeshProvider() MeshProvider {
	return func(ctx context.Context) *model.MeshTopology {
		if _, err := exec.LookPath("sendcmd"); err != nil {
			return nil
		}
		readTbl := func(name string, timeout time.Duration) string {
			cctx, cancel := context.WithTimeout(ctx, timeout)
			defer cancel()
			out, err := exec.CommandContext(cctx, "sendcmd", "1", "DB", "p", name).Output()
			if err != nil {
				return ""
			}
			return string(out)
		}
		cfgXML := readTbl("MultiAPCfg", 1500*time.Millisecond)
		if cfgXML == "" || !strings.Contains(cfgXML, "<Tbl") {
			return nil
		}
		cfg := parseFirstRowFields(cfgXML)
		if cfg["Enable"] != "1" {
			return nil
		}
		p1905XML := readTbl("P1905DeviceInfo", 1500*time.Millisecond)
		if p1905XML == "" || !strings.Contains(p1905XML, "<Row") {
			return nil
		}
		lanXML := readTbl("LaninfoDev", 2000*time.Millisecond)
		return ParseMeshTopology(cfgXML, p1905XML, lanXML, time.Now())
	}
}

func normalizeMeshMAC(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	s = strings.ReplaceAll(s, "-", ":")
	if len(s) != 17 || s == "00:00:00:00:00:00" {
		return ""
	}
	return s
}

func parseMeshRole(mode string) string {
	switch strings.TrimSpace(mode) {
	case "2":
		return "master"
	case "1":
		return "slave"
	default:
		return "auto"
	}
}

func normalizeMeshIPv4(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" || s == "0.0.0.0" {
		return ""
	}
	ip := net.ParseIP(s)
	if ip == nil || ip.To4() == nil || ip.IsUnspecified() || ip.IsLoopback() {
		return ""
	}
	return ip.To4().String()
}

func parseNegotiatedMbps(downRaw, upRaw string) int {
	best := 0
	for _, raw := range []string{downRaw, upRaw} {
		n, err := strconv.Atoi(strings.TrimSpace(raw))
		if err != nil || n <= 0 {
			continue
		}
		// ZTE LaninfoDev reports negotiated speeds in kbps (e.g. 2500000 = 2500 Mbps).
		mbps := n
		if n >= 10000 {
			mbps = (n + 500) / 1000
		}
		if mbps > best {
			best = mbps
		}
	}
	return best
}

func normalizeMeshBand(raw string) string {
	up := strings.ToUpper(strings.TrimSpace(raw))
	switch {
	case up == "" || up == "0":
		return ""
	case strings.Contains(up, "MLO"):
		return "MLO"
	case strings.Contains(up, "6G") || strings.Contains(up, "6."):
		return "6G"
	case strings.Contains(up, "5G") || strings.Contains(up, "5.") || up == "5":
		return "5G"
	case strings.Contains(up, "2.4") || strings.Contains(up, "2G") || up == "2":
		return "2.4G"
	default:
		return strings.TrimSpace(raw)
	}
}

func parseMeshUptimeSeconds(linkTimeRaw string, now time.Time) int64 {
	v, err := strconv.ParseInt(strings.TrimSpace(linkTimeRaw), 10, 64)
	if err != nil || v <= 0 || now.IsZero() {
		return 0
	}
	var linkSec int64
	switch {
	case v >= 1_000_000_000_000:
		linkSec = v / 1000
	case v >= 1_000_000_000:
		linkSec = v
	default:
		return 0
	}
	diff := now.Unix() - linkSec
	if diff <= 0 {
		return 0
	}
	return diff
}

// ParseMeshTopology parses stock ZTE MultiAPCfg, P1905DeviceInfo, and LaninfoDev
// XML dumps into a sanitized MeshTopology with per-node online status, backhaul
// link info, management IP, uptime, and attached client counts.
func ParseMeshTopology(cfgXML, p1905XML, lanXML string, now time.Time) *model.MeshTopology {
	cfg := parseFirstRowFields(cfgXML)
	if cfg["Enable"] != "1" {
		return nil
	}
	p1905Rows := parseAllRowsFields(p1905XML)
	if len(p1905Rows) == 0 {
		return nil
	}

	nodesByMAC := map[string]*model.MeshNode{}
	order := make([]string, 0, len(p1905Rows))

	for _, row := range p1905Rows {
		mac := normalizeMeshMAC(row["MacAddr"])
		modelName := strings.TrimSpace(row["ModelName"])
		if modelName == "" {
			modelName = strings.TrimSpace(row["ProductClass"])
		}
		friendly := strings.TrimSpace(row["Friendlyname"])
		if friendly == "" {
			friendly = modelName
		}
		// Skip empty/unpaired placeholder rows (e.g. Active=0 with no name/model).
		if mac == "" || (friendly == "" && modelName == "") {
			continue
		}
		if _, exists := nodesByMAC[mac]; exists {
			continue
		}
		node := &model.MeshNode{
			ID:     "mesh-" + strings.ReplaceAll(mac, ":", ""),
			Name:   friendly,
			Model:  modelName,
			MAC:    mac,
			Online: strings.TrimSpace(row["Active"]) == "1",
			Hops:   1,
		}
		nodesByMAC[mac] = node
		order = append(order, mac)
	}

	if len(nodesByMAC) == 0 {
		return nil
	}

	lanRows := parseAllRowsFields(lanXML)
	clientCountByParent := map[string]int{}
	mainClients := 0

	for _, row := range lanRows {
		mac := normalizeMeshMAC(row["MACAddress"])
		active := strings.TrimSpace(row["Active"]) == "1"
		devMeshType := strings.TrimSpace(row["DevMeshType"])

		if node, isNode := nodesByMAC[mac]; isNode {
			if ip := normalizeMeshIPv4(row["IPAddress"]); ip != "" {
				node.IP = ip
			}
			if iface := strings.TrimSpace(row["Interface"]); iface != "" {
				node.Interface = iface
			}
			if alias := strings.TrimSpace(row["IFAliasName"]); alias != "" {
				node.PortLabel = alias
			}
			if mbps := parseNegotiatedMbps(row["DownNegorate"], row["UpNegorate"]); mbps > 0 {
				node.LinkMbps = mbps
			}
			band := normalizeMeshBand(row["Band"])
			if band != "" {
				node.Band = band
			}
			if rssi, err := strconv.Atoi(strings.TrimSpace(row["Rssi"])); err == nil && rssi < 0 {
				node.RSSI = rssi
			}
			// ZTE LaninfoDev.OnlineTime records the router's monotonic boot-second at
			// connect time rather than elapsed duration; derive real uptime from
			// LinkTime (Unix epoch ms) relative to now.
			if active {
				if upSec := parseMeshUptimeSeconds(row["LinkTime"], now); upSec > 0 {
					node.UptimeSeconds = upSec
				}
			}
			itype := strings.TrimSpace(row["InterfaceType"])
			switch {
			case itype == "2" || itype == "3" || node.Band != "" || node.RSSI < 0:
				node.Backhaul = "wireless"
			case itype == "1" || strings.HasPrefix(strings.ToLower(node.Interface), "eth") || strings.HasPrefix(strings.ToUpper(node.PortLabel), "LAN"):
				node.Backhaul = "wired"
			case node.Backhaul == "":
				node.Backhaul = "unknown"
			}
			if pmac := normalizeMeshMAC(row["ParentDeviceMac"]); pmac != "" {
				node.ParentMAC = pmac
			}
			if pname := strings.TrimSpace(row["ParentDeviceName"]); pname != "" {
				node.ParentName = pname
			}
			// If LaninfoDev explicitly marks the node active while P1905 was stale,
			// trust P1905 Active when set, otherwise keep active truth consistent.
			continue
		}

		// Skip offline clients and Mesh sub-router entries when counting end clients.
		if !active || devMeshType == "2" {
			continue
		}
		pmac := normalizeMeshMAC(row["ParentDeviceMac"])
		if pmac != "" {
			if _, ok := nodesByMAC[pmac]; ok {
				clientCountByParent[pmac]++
				continue
			}
		}
		if strings.TrimSpace(row["ParentRunningRole"]) == "1" {
			mainClients++
		}
	}

	nodes := make([]model.MeshNode, 0, len(order))
	onlineCount := 0
	for _, mac := range order {
		n := *nodesByMAC[mac]
		if n.Online {
			onlineCount++
			n.ClientCount = clientCountByParent[mac]
		} else {
			n.ClientCount = 0
			n.UptimeSeconds = 0
		}
		if n.ParentMAC != "" {
			if parent, ok := nodesByMAC[n.ParentMAC]; ok {
				n.Hops = 2
				if parent.Name != "" {
					n.ParentName = parent.Name
				}
			} else {
				// Direct child of main router — avoid redundant parent label.
				n.Hops = 1
				n.ParentName = ""
			}
		}
		if n.Backhaul == "" {
			n.Backhaul = "unknown"
		}
		nodes = append(nodes, n)
	}

	sort.SliceStable(nodes, func(i, j int) bool {
		if nodes[i].Online != nodes[j].Online {
			return nodes[i].Online
		}
		if nodes[i].ClientCount != nodes[j].ClientCount {
			return nodes[i].ClientCount > nodes[j].ClientCount
		}
		if nodes[i].Name != nodes[j].Name {
			return nodes[i].Name < nodes[j].Name
		}
		return nodes[i].MAC < nodes[j].MAC
	})

	return &model.MeshTopology{
		Enabled:     true,
		Role:        parseMeshRole(cfg["Mode"]),
		OnlineCount: onlineCount,
		TotalCount:  len(nodes),
		MainClients: mainClients,
		Nodes:       nodes,
		UpdatedAt:   now,
	}
}
