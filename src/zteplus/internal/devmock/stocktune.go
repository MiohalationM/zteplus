package devmock

import (
	"context"
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"zteplus/internal/hwprofile"
	"zteplus/internal/stocktune"
)

const mockStockConfigDir = "/mock/zteplus/config"

type mockStockFS struct {
	mu    sync.Mutex
	files map[string]string
	dirs  map[string][]string
}

type mockFileInfo struct{ name string }

func (m mockFileInfo) Name() string       { return m.name }
func (m mockFileInfo) Size() int64        { return 0 }
func (m mockFileInfo) Mode() fs.FileMode  { return 0o600 }
func (m mockFileInfo) ModTime() time.Time { return time.Time{} }
func (m mockFileInfo) IsDir() bool        { return false }
func (m mockFileInfo) Sys() any           { return nil }

type mockDirEntry struct{ name string }

func (m mockDirEntry) Name() string               { return m.name }
func (m mockDirEntry) IsDir() bool                { return false }
func (m mockDirEntry) Type() fs.FileMode          { return 0 }
func (m mockDirEntry) Info() (fs.FileInfo, error) { return mockFileInfo{m.name}, nil }

func (f *mockStockFS) ReadFile(path string) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if v, ok := f.files[path]; ok {
		return []byte(v), nil
	}
	return nil, os.ErrNotExist
}

func (f *mockStockFS) WriteFile(path string, data []byte, _ os.FileMode) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.files[path] = string(data)
	return nil
}

func (f *mockStockFS) Stat(path string) (os.FileInfo, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, ok := f.files[path]; ok {
		return mockFileInfo{filepath.Base(path)}, nil
	}
	return nil, os.ErrNotExist
}

func (f *mockStockFS) ReadDir(path string) ([]os.DirEntry, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if list, ok := f.dirs[path]; ok {
		out := make([]os.DirEntry, len(list))
		for i, n := range list {
			out[i] = mockDirEntry{n}
		}
		return out, nil
	}
	return nil, os.ErrNotExist
}

type mockStockCmd struct {
	mu     sync.Mutex
	tables map[string][]map[string]string
	static map[string]string
}

func newMockStockCmd() *mockStockCmd {
	return &mockStockCmd{
		tables: map[string][]map[string]string{
			"WLANBase": {
				{"Band": "0", "RadioStatus": "1", "Channel": "7", "AutoChannelEnabled": "1", "BandWidth": "2", "PowerEnhance": "1", "TxPower": "1"},
				{"Band": "1", "RadioStatus": "1", "Channel": "44", "AutoChannelEnabled": "1", "BandWidth": "2", "PowerEnhance": "1", "TxPower": "1"},
			},
			"WLANAD": {
				{"DeviceName": "MacBook-Pro", "MACAddr": "02:11:22:33:44:02", "RSSI": "-45", "SNR": "48", "MCS": "11", "TXRate": "2402000", "RXRate": "1729400", "CurrentMode": "11be", "Antenna": "2", "BeamForming": "1", "RetransCount": "12", "LastPMKId": "MOCKPMKSECRET0000"},
			},
			"WanDetectStatus":  {{"Enable": "0", "InternetStatus": "1", "FutureField": "omit-synthetic"}},
			"WANCIP":           {{"Enable": "1", "AddressingType": "DHCP", "FutureField": "omit-synthetic"}},
			"WANCPPP":          {{"Enable": "0", "ConnStatus": "0", "FutureField": "omit-synthetic"}},
			"DHCP4sStaticAddr": {},
			"FWPM":             {},
			"UPnPCfg":          {{"EnableUPnPIGD": "0"}},
			"LEDCfg":           {{"EnableLEDCfg": "1"}},
			"dynQoS":           {{"Enable": "1", "UpRate": "1000", "DownRate": "1000"}},
		},
		static: map[string]string{
			"sendcmd 1 wlan_mgr cardbase":           "CardBaseInfo [0]:\nbCardIn: 1\n",
			"sendcmd 1 wlan_mgr get_channel_list 0": "2.4G channel_list=1,2,3,4,5,6,7,8,9,10,11,12,13\n",
			"sendcmd 1 wlan_mgr get_channel_list 1": "5G channel_list=36,40,44,48,52,56,60,64,149,153,157,161\n",
			"/sbin/iw dev":                          "phy#2\n\tInterface wlan4\n\t\tssid ZTE-MOCK-5G\n\t\tchannel 44 (5220 MHz), width: 160 MHz\n\t\ttxpower 29.00 dBm\nphy#1\n\tInterface wlan0\n\t\tssid ZTE-MOCK-2G\n\t\tchannel 7 (2442 MHz), width: 20 MHz\n\t\ttxpower 30.00 dBm\n",
			"/sbin/thermaltool -i wifi0 -get":       "sensor temperature: 52\ncurrent level: 0\n",
			"/sbin/thermaltool -i wifi1 -get":       "sensor temperature: 56\ncurrent level: 0\n",
		},
	}
}

func (c *mockStockCmd) Run(_ context.Context, name string, args ...string) ([]byte, []byte, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	key := name
	for _, a := range args {
		key += " " + a
	}
	if v, ok := c.static[key]; ok {
		return []byte(v), nil, nil
	}
	if name == "sendcmd" && len(args) >= 3 && args[0] == "1" && args[1] == "DB" {
		switch args[2] {
		case "all":
			return []byte("1\tWLANBase\n2\tWLANAD\n3\tDHCP4sStaticAddr\n4\tFWPM\n5\tUPnPCfg\n6\tLEDCfg\n7\tdynQoS\n8\tWanDetectStatus\n9\tWANCIP\n10\tWANCPPP\n"), nil, nil
		case "p":
			rows := c.tables[args[3]]
			var sb strings.Builder
			sb.WriteString(`<Tbl name="` + args[3] + `">` + "\n")
			for idx, r := range rows {
				sb.WriteString(`<Row No="` + strconv.Itoa(idx) + `">` + "\n")
				for k, v := range r {
					sb.WriteString(`<DM name="` + k + `" val="` + v + `"/>` + "\n")
				}
				sb.WriteString("</Row>\n")
			}
			sb.WriteString("</Tbl>\n")
			return []byte(sb.String()), nil, nil
		case "set":
			tbl := args[3]
			rowIdx, _ := strconv.Atoi(args[4])
			if rowIdx >= 0 && rowIdx < len(c.tables[tbl]) {
				c.tables[tbl][rowIdx][args[5]] = args[6]
			}
			return []byte("ok\n"), nil, nil
		case "addr":
			c.tables[args[3]] = append(c.tables[args[3]], map[string]string{})
			return []byte("ok\n"), nil, nil
		case "delr":
			tbl := args[3]
			rowIdx, _ := strconv.Atoi(args[4])
			if rowIdx >= 0 && rowIdx < len(c.tables[tbl]) {
				c.tables[tbl] = append(c.tables[tbl][:rowIdx], c.tables[tbl][rowIdx+1:]...)
			}
			return []byte("ok\n"), nil, nil
		case "save":
			return []byte("ok\n"), nil, nil
		}
	}
	if name == "sendcmd" && len(args) == 4 && args[1] == "wlan_mgr" && args[2] == "wlansetall" {
		return []byte("ok\n"), nil, nil
	}
	return nil, nil, os.ErrNotExist
}

func (b *Backend) initMockStockTuning() {
	mfs := &mockStockFS{
		files: map[string]string{
			"/proc/zte/verinfo/softVersion":                                "V1.0.0.4B8.8000\n",
			"/proc/sys/net/netfilter/nf_conntrack_count":                   "428\n",
			"/proc/sys/net/netfilter/nf_conntrack_max":                     "20000\n",
			"/proc/sys/net/netfilter/nf_conntrack_tcp_timeout_established": "432000\n",
			"/proc/sys/net/netfilter/nf_conntrack_udp_timeout":             "30\n",
			"/proc/meminfo":                           "MemTotal: 491520 kB\nMemAvailable: 256000 kB\nSlab: 72000 kB\nCached: 48000 kB\n",
			"/proc/zte/sys/ffe/ffeinfo":               "version:3.6.6\nenable:1\nmax flow:40000\ncurr:18\nhigh_wm:36000\noverflow_cnt:0\nslowpathcnt:412\n",
			"/proc/softirqs":                          "                CPU0       CPU1\n      NET_RX:  480000     20000\n",
			"/proc/tempsensor":                        "temp: 51 C  volt: 865 mV\n",
			"/sys/class/net/br0/queues/rx-0/rps_cpus": "0\n",
			"/sys/class/mtd/mtd0/bad_blocks":          "0\n",
		},
		dirs: map[string][]string{
			"/sys/class/mtd": {"mtd0"},
		},
	}
	b.stockFS = mfs
	b.stock = stocktune.NewEngine(stocktune.Options{
		ConfigDir:        mockStockConfigDir,
		FallbackFirmware: "V1.0.0.4B8.8000",
		RouterIP:         "192.168.5.1",
		LanCIDR:          "192.168.5.0/24",
		Hardware:         hwprofile.Profile{Tier: hwprofile.TierStandard, CPUCores: 2, WiFiVendor: "mediatek"},
		FreeSpace:        func(string) (int64, error) { return 22_564_480, nil },
		FS:               mfs,
		Cmd:              newMockStockCmd(),
		Now:              b.now,
		Capabilities: &stocktune.Capabilities{
			HasSendcmd:         true,
			HasIW:              true,
			IWPath:             "/sbin/iw",
			HasTempSensor:      true,
			HasThermalTool:     true,
			HasFFEInfo:         true,
			HasConntrackSysctl: true,
			HasRPSSysfs:        true,
			HasWlanMgr:         true,
			WiFiApplyMode:      "wlan_mgr_hot",
			ReadinessMode:      "iw_operstate",
			CSPTables: map[string]bool{
				"WanDetectStatus": true, "WANCIP": true, "WANCPPP": true,
				"WLANBase": true, "WLANAD": true, "DHCP4sStaticAddr": true,
				"FWPM": true, "UPnPCfg": true, "LEDCfg": true, "dynQoS": true,
			},
		},
		ReadyProbe: func(context.Context, int) bool { return true },
	})
}

// SetStockAttestation writes (or removes when att == nil) a simulated
// ZTEPlus-Tool attestation record in devmock for unit tests.
func (b *Backend) SetStockAttestation(att *stocktune.Attestation) {
	if b.stockFS == nil {
		return
	}
	p := stocktune.AttestationPath(mockStockConfigDir)
	b.stockFS.mu.Lock()
	defer b.stockFS.mu.Unlock()
	if att == nil {
		delete(b.stockFS.files, p)
		return
	}
	raw, _ := json.Marshal(att)
	b.stockFS.files[p] = string(raw)
}

// SetStockFirmware updates the simulated /proc/zte/verinfo/softVersion in devmock (tests).
func (b *Backend) SetStockFirmware(fw string) {
	if b.stockFS == nil {
		return
	}
	b.stockFS.mu.Lock()
	b.stockFS.files["/proc/zte/verinfo/softVersion"] = fw + "\n"
	b.stockFS.mu.Unlock()
}

// StockTuningStatus implements server.Backend.
func (b *Backend) StockTuningStatus() stocktune.Status {
	if b.stock == nil {
		return stocktune.Status{RecentEntries: []stocktune.JournalEntry{}}
	}
	return b.stock.Status()
}

func (b *Backend) InspectStockNetwork(ctx context.Context) (stocktune.NetworkSummary, error) {
	return b.stock.InspectNetwork(ctx), nil
}

// InspectStockWiFi implements server.Backend.
func (b *Backend) InspectStockWiFi(ctx context.Context) (stocktune.WiFiStatusReport, error) {
	return b.stock.InspectWiFi(ctx, b.Hardware())
}

// InspectStockHardwarePerf implements server.Backend.
func (b *Backend) InspectStockHardwarePerf(ctx context.Context) (stocktune.HardwarePerfReport, error) {
	return b.stock.InspectHardwarePerf(ctx)
}

// InspectStockCSP implements server.Backend.
func (b *Backend) InspectStockCSP(ctx context.Context, table string) (stocktune.CSPInspectReport, error) {
	return b.stock.InspectCSP(ctx, table)
}

// StockRuntimeTune implements server.Backend.
func (b *Backend) StockRuntimeTune(ctx context.Context, req stocktune.RuntimeTuneRequest) (stocktune.ActionResult, error) {
	return b.stock.RuntimeTune(ctx, req)
}

// StockWiFiTune implements server.Backend.
func (b *Backend) StockWiFiTune(ctx context.Context, req stocktune.WiFiTuneRequest) (stocktune.ActionResult, error) {
	return b.stock.WiFiTune(ctx, req)
}

// StockDHCPLeases implements server.Backend.
func (b *Backend) StockDHCPLeases(ctx context.Context, req stocktune.DHCPLeaseRequest) (stocktune.ActionResult, error) {
	return b.stock.DHCPLeases(ctx, req)
}

// StockPortForward implements server.Backend.
func (b *Backend) StockPortForward(ctx context.Context, req stocktune.PortForwardRequest) (stocktune.ActionResult, error) {
	return b.stock.PortForward(ctx, req)
}

// StockSystemPrefs implements server.Backend.
func (b *Backend) StockSystemPrefs(ctx context.Context, req stocktune.SystemPrefsRequest) (stocktune.ActionResult, error) {
	return b.stock.SystemPrefs(ctx, req)
}

// StockTuningConfirm implements server.Backend.
func (b *Backend) StockTuningConfirm(ctx context.Context, txID string) (stocktune.ActionResult, error) {
	return b.stock.Confirm(ctx, txID)
}

// StockTuningCancel implements server.Backend.
func (b *Backend) StockTuningCancel(ctx context.Context, txID string) (stocktune.ActionResult, error) {
	return b.stock.Cancel(ctx, txID)
}

// StockTuningRollbackAll implements server.Backend.
func (b *Backend) StockTuningRollbackAll(ctx context.Context) (stocktune.ActionResult, error) {
	return b.stock.RollbackAll(ctx)
}
