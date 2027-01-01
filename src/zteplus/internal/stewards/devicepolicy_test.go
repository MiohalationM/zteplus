package stewards

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"zteplus/internal/config"
	"zteplus/internal/model"
)

func TestParseIPv6NeighAndRegistryMerge(t *testing.T) {
	raw := "" +
		"2001:0db8:0000:0000::10 dev br0 lladdr AA:BB:CC:DD:EE:01 REACHABLE\n" +
		"2001:db8::10 dev br0 lladdr aa-bb-cc-dd-ee-01 STALE\n" +
		"fd00::10 dev br0 lladdr aa:bb:cc:dd:ee:01 router DELAY\n" +
		"2001:db8::11 dev br0 lladdr aa:bb:cc:dd:ee:01 REACHABLE\n" +
		"fe80::1 dev br0 lladdr aa:bb:cc:dd:ee:01 REACHABLE\n" +
		"fe80::2%br0 dev br0 lladdr aa:bb:cc:dd:ee:01 STALE\n" +
		"ff02::fb dev br0 lladdr aa:bb:cc:dd:ee:01 PERMANENT\n" +
		"::1 dev lo lladdr aa:bb:cc:dd:ee:01 PERMANENT\n" +
		":: dev br0 lladdr aa:bb:cc:dd:ee:01 STALE\n" +
		"::ffff:192.168.5.10 dev br0 lladdr aa:bb:cc:dd:ee:01 REACHABLE\n" +
		"2001:db8::99 dev br0 FAILED\n" +
		"2001:db8::98 dev br0 lladdr aa:bb:cc:dd:ee:01 FAILED\n" +
		"2001:db8::97 dev br0 lladdr aa:bb:cc:dd:ee:01 INCOMPLETE\n" +
		"2001:db8::96 dev br0 lladdr 01:00:5e:00:00:01 REACHABLE\n" +
		"2001:db8::95 dev br0 lladdr 00:00:00:00:00:00 REACHABLE\n"

	got := ParseIPv6Neigh([]byte(raw))
	want := map[string][]string{
		"aa:bb:cc:dd:ee:01": {"2001:db8::10", "2001:db8::11", "fd00::10"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("ParseIPv6Neigh = %+v, want %+v", got, want)
	}
	if ParseIPv6Neigh([]byte("fe80::1 dev br0 lladdr aa:bb:cc:dd:ee:01 REACHABLE\n")) != nil {
		t.Fatal("expected nil when only link-local rows exist")
	}

	// Verify ApplyIPv6Neighbors preserves existing primary IPv6 while deduplicating & sorting.
	devs := []model.Device{
		{MAC: "aa:bb:cc:dd:ee:01", IP: "192.168.5.10", IPv6: "2001:0db8::10", Online: true},
		{MAC: "aa:bb:cc:dd:ee:02", IP: "192.168.5.11", Online: true},
		{MAC: "aa:bb:cc:dd:ee:03", Internal: true, Online: true},
	}
	ApplyIPv6Neighbors(devs, map[string][]string{
		"aa:bb:cc:dd:ee:01": {"2001:db8::10", "2001:db8::11", "fd00::10"},
		"aa:bb:cc:dd:ee:02": {"2001:db8::22", "2001:db8::20"},
		"aa:bb:cc:dd:ee:03": {"2001:db8::33"},
	})
	if devs[0].IPv6 != "2001:0db8::10" || !reflect.DeepEqual(devs[0].IPv6Addrs, []string{"2001:db8::10", "2001:db8::11", "fd00::10"}) {
		t.Fatalf("dev0 merge mismatch: %+v", devs[0])
	}
	if devs[1].IPv6 != "2001:db8::20" || !reflect.DeepEqual(devs[1].IPv6Addrs, []string{"2001:db8::20", "2001:db8::22"}) {
		t.Fatalf("dev1 fill mismatch: %+v", devs[1])
	}
	if len(devs[2].IPv6Addrs) != 0 {
		t.Fatalf("internal device must not receive IPv6Addrs: %+v", devs[2])
	}

	// Verify ApplyDeviceLinkMeta keeps IPv6Addrs populated with meta.IPv6 deduplicated.
	ApplyDeviceLinkMeta(devs[:1], map[string]DeviceLinkMeta{
		"aa:bb:cc:dd:ee:01": {IPv6: "2001:db8::12"},
	})
	if devs[0].IPv6 != "2001:db8::12" || !reflect.DeepEqual(devs[0].IPv6Addrs, []string{"2001:db8::10", "2001:db8::11", "2001:db8::12", "fd00::10"}) {
		t.Fatalf("ApplyDeviceLinkMeta IPv6Addrs mismatch: %+v", devs[0])
	}

	// Verify DeviceRegistry.SetIPv6Neighbors, nil preservation, slice cloning, and SetTraffic propagation.
	arpPath := filepath.Join(t.TempDir(), "arp")
	if err := os.WriteFile(arpPath, []byte("IP address HW type Flags HW address Mask Device\n192.168.5.10 0x1 0x2 aa:bb:cc:dd:ee:01 * br0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	reg := NewDeviceRegistry(arpPath, "", nil, func() time.Time { return now })
	reg.Refresh()
	reg.SetIPv6Neighbors(got)
	snap := reg.List()
	if snap[0].IPv6 != "2001:db8::10" || !reflect.DeepEqual(snap[0].IPv6Addrs, want["aa:bb:cc:dd:ee:01"]) {
		t.Fatalf("registry SetIPv6Neighbors mismatch: %+v", snap[0])
	}
	// Mutating returned slice must not mutate registry state.
	snap[0].IPv6Addrs[0] = "mutated"
	if gotDev, ok := reg.Get("aa:bb:cc:dd:ee:01"); !ok || gotDev.IPv6Addrs[0] != "2001:db8::10" {
		t.Fatalf("registry slice was aliased: %+v", gotDev)
	}
	// nil map preserves known addresses.
	reg.SetIPv6Neighbors(nil)
	if gotDev, ok := reg.Get("aa:bb:cc:dd:ee:01"); !ok || len(gotDev.IPv6Addrs) != 3 {
		t.Fatalf("nil SetIPv6Neighbors should preserve existing addresses: %+v", gotDev)
	}
	// Empty non-nil map clears stale IPv6Addrs.
	reg.SetIPv6Neighbors(map[string][]string{})
	if gotDev, ok := reg.Get("aa:bb:cc:dd:ee:01"); !ok || len(gotDev.IPv6Addrs) != 0 {
		t.Fatalf("empty SetIPv6Neighbors should clear stale addresses: %+v", gotDev)
	}
	// SetTraffic propagates IPv6Addrs cleanly.
	reg.SetTraffic([]model.Device{{MAC: "aa:bb:cc:dd:ee:01", IPv6: "2001:db8::15", IPv6Addrs: []string{"2001:db8::15", "2001:db8::10"}}})
	if gotDev, ok := reg.Get("aa:bb:cc:dd:ee:01"); !ok || gotDev.IPv6 != "2001:db8::15" || !reflect.DeepEqual(gotDev.IPv6Addrs, []string{"2001:db8::10", "2001:db8::15"}) {
		t.Fatalf("SetTraffic did not propagate IPv6Addrs: %+v", gotDev)
	}
	// Empty neighbor snapshot clears rotated neighbor IPv6 from d.IPv6 when stockIPv6 is unset.
	reg.SetIPv6Neighbors(map[string][]string{})
	if gotDev, ok := reg.Get("aa:bb:cc:dd:ee:01"); !ok || gotDev.IPv6 != "" || len(gotDev.IPv6Addrs) != 0 {
		t.Fatalf("stale neighbor IPv6 lingered in d.IPv6: %+v", gotDev)
	}
	// When stockIPv6 is set separately, clearing neighbor IPv6 preserves stock IPv6.
	reg.SetStockIPv6(map[string]string{"aa:bb:cc:dd:ee:01": "2001:db8::99"})
	reg.SetIPv6Neighbors(map[string][]string{"aa:bb:cc:dd:ee:01": {"2001:db8::50"}})
	if gotDev, ok := reg.Get("aa:bb:cc:dd:ee:01"); !ok || gotDev.IPv6 != "2001:db8::99" || !reflect.DeepEqual(gotDev.IPv6Addrs, []string{"2001:db8::50"}) {
		t.Fatalf("stock IPv6 should stay separate from neighbor IPv6Addrs: %+v", gotDev)
	}
	reg.SetIPv6Neighbors(map[string][]string{})
	if gotDev, ok := reg.Get("aa:bb:cc:dd:ee:01"); !ok || gotDev.IPv6 != "2001:db8::99" || len(gotDev.IPv6Addrs) != 0 {
		t.Fatalf("clearing neighbors should retain stock IPv6 only: %+v", gotDev)
	}
}

func TestSendcmdMultipleRowsOneLine(t *testing.T) {
	rows := parseSendcmdRows([]byte(`<Tbl><Row No="0"><DM name="Name" val="one"/><DM name="Active" val="0"/></Row><Row No="1"><DM name="Name" value="two"/></Row></Tbl>`))
	if !reflect.DeepEqual(rows, []map[string]string{{"Name": "one", "Active": "0"}, {"Name": "two"}}) {
		t.Fatalf("rows=%v", rows)
	}
}

func TestDeviceRegistryCalibratesStaleARP(t *testing.T) {
	const mac = "02:00:00:00:00:17"
	path := filepath.Join(t.TempDir(), "arp")
	if err := os.WriteFile(path, []byte("IP HW Flags MAC Mask Device\n192.0.2.17 0x1 0x2 "+mac+" * br0\n"), 0600); err != nil {
		t.Fatal(err)
	}
	r := NewDeviceRegistry(path, "", nil, nil)
	inactive := map[string]DeviceLinkMeta{mac: {Active: false}}
	for _, tc := range []struct {
		name   string
		links  map[string]DeviceLinkMeta
		sample model.Device
		want   bool
	}{
		{"stale", inactive, model.Device{}, false},
		{"signal", inactive, model.Device{Signal: -65}, true},
		{"idle", inactive, model.Device{}, false},
		{"wifi", inactive, model.Device{RateSource: "wifi"}, true},
		{"mode", inactive, model.Device{WiFiMode: "ax"}, true},
		{"rx", inactive, model.Device{RxBps: 1}, true},
		{"tx", inactive, model.Device{TxBps: 1}, true},
		{"stale-again", inactive, model.Device{}, false},
		{"absent", map[string]DeviceLinkMeta{"other": {}}, model.Device{}, true},
		{"stale-before-nil", inactive, model.Device{}, false},
		{"generic", nil, model.Device{}, true},
		{"active", map[string]DeviceLinkMeta{mac: {Active: true}}, model.Device{}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			devs := r.Refresh()
			r.PrepareTrafficSample(devs)
			if len(devs) != 1 || !devs[0].Online {
				t.Fatal("missing sampling candidate")
			}
			tc.sample.MAC = mac
			r.SetTrafficWithLinks([]model.Device{tc.sample}, tc.links)
			for _, list := range [][]model.Device{r.List(), r.Refresh()} {
				if len(list) != 1 || list[0].Online != tc.want || (r.Summary().Online == 1) != tc.want {
					t.Fatalf("devices=%+v summary=%+v", list, r.Summary())
				}
			}
		})
	}
}

type fakeAccessDevCmd struct {
	xml string
}

func (f *fakeAccessDevCmd) Run(_ context.Context, _ string, args ...string) ([]byte, []byte, error) {
	if len(args) >= 4 && args[3] == "AccessDev" && f.xml != "" {
		return []byte(f.xml), nil, nil
	}
	return nil, nil, nil
}

func TestDeviceRegistryAccessDevActiveOverridesStaleLaninfo(t *testing.T) {
	const mac = "02:00:00:00:00:18"
	path := filepath.Join(t.TempDir(), "arp")
	if err := os.WriteFile(path, []byte("IP HW Flags MAC Mask Device\n192.168.5.18 0x1 0x2 "+mac+" * br0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := &fakeAccessDevCmd{}
	r := NewDeviceRegistry(path, "", nil, nil)
	r.SetCommandRunner(cmd)
	staleLinks := map[string]DeviceLinkMeta{mac: {Active: false}}

	// 1. Without AccessDev evidence, stale LaninfoDev suppresses idle ARP-only entry.
	devs := r.Refresh()
	r.PrepareTrafficSample(devs)
	r.SetTrafficWithLinks(devs, staleLinks)
	if d, ok := r.Get(mac); !ok || d.Online {
		t.Fatalf("expected ARP-only stale suppression, got %+v", d)
	}

	// 2. Once fresh AccessDev reports Active=1, suppression clears immediately
	//    and stale cached LaninfoDev Active=0 must not re-suppress an idle client.
	cmd.xml = `<Tbl name="AccessDev"><Row No="0"><DM name="MACAddress" val="` + mac + `"/><DM name="IPAddress" val="192.168.5.18"/><DM name="Interface" val="eth2"/><DM name="Active" val="1"/></Row></Tbl>`
	for round := 0; round < 3; round++ {
		devs = r.Refresh()
		if len(devs) != 1 || !devs[0].Online {
			t.Fatalf("round %d Refresh online=false despite AccessDev Active=1: %+v", round, devs)
		}
		r.PrepareTrafficSample(devs)
		r.SetTrafficWithLinks(devs, staleLinks)
		if !devs[0].Online {
			t.Fatalf("round %d SetTrafficWithLinks suppressed AccessDev-active client: %+v", round, devs)
		}
		if d, ok := r.Get(mac); !ok || !d.Online {
			t.Fatalf("round %d registry offline despite AccessDev Active=1: %+v", round, d)
		}
	}
}

func TestWANPortRemapChangesARPFiltering(t *testing.T) {
	arp := "IP address HW type Flags HW address Mask Device\n" +
		"192.168.5.10 0x1 0x2 AA:BB:CC:DD:EE:01 * br0\n" +
		"192.168.5.11 0x1 0x2 AA:BB:CC:DD:EE:02 * eth0\n" +
		"192.168.5.12 0x1 0x2 AA:BB:CC:DD:EE:03 * eth4\n"

	// Default mapping: eth0 is WAN, so its ARP entries are uplink noise.
	legacy := ParseARPForBridgeWAN([]byte(arp), "", "")
	if len(legacy) != 2 {
		t.Fatalf("legacy ARP filter = %+v", legacy)
	}
	for _, d := range legacy {
		if d.Interface == "eth0" {
			t.Fatalf("legacy filter leaked eth0 uplink entry: %+v", d)
		}
	}

	// Remapped to eth4: eth0 becomes a LAN port (keep devices), eth4 is WAN.
	remapped := ParseARPForBridgeWAN([]byte(arp), "", "eth4")
	if len(remapped) != 2 {
		t.Fatalf("remapped ARP filter = %+v", remapped)
	}
	got := map[string]bool{}
	for _, d := range remapped {
		got[d.Interface] = true
	}
	if !got["eth0"] || !got["br0"] || got["eth4"] {
		t.Fatalf("remapped filter interfaces = %v", got)
	}

	r := NewDeviceRegistry("", "", nil, nil)
	r.SetWANPort("eth4")
	if r.wanPort != "eth4" {
		t.Fatalf("SetWANPort did not persist: %q", r.wanPort)
	}
	r.SetWANPort("")
	if r.wanPort != "" {
		t.Fatalf("SetWANPort cannot be cleared: %q", r.wanPort)
	}
}

func TestDeviceRegistryDefaultRoleAdblockOnlyAndCustomised(t *testing.T) {
	arpPath := filepath.Join(t.TempDir(), "arp")
	if err := os.WriteFile(arpPath, []byte("IP address HW type Flags HW address Mask Device\n192.168.5.10 0x1 0x2 aa:bb:cc:dd:ee:01 * br0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	r := NewDeviceRegistry(arpPath, "", nil, func() time.Time { return now })
	r.Refresh()

	dev, ok := r.Get("aa:bb:cc:dd:ee:01")
	if !ok || dev.Role != model.RoleAdblockOnly {
		t.Fatalf("new device default role = %q (ok=%v), want %q", dev.Role, ok, model.RoleAdblockOnly)
	}
	if customised(dev) {
		t.Fatalf("unconfigured device with default role should not be marked customised: %+v", dev)
	}
	if customised(model.Device{MAC: dev.MAC, Role: model.RoleSmart}) {
		t.Fatal("legacy smart role without extra overrides should not block offline pruning")
	}
	if !customised(model.Device{MAC: dev.MAC, Role: model.RoleDirectClean}) {
		t.Fatal("direct_clean override must be marked customised")
	}

	// Override with empty Role normalizes to RoleAdblockOnly, and removing override restores RoleAdblockOnly.
	r.ReplaceOverrides(map[string]config.DeviceOverride{
		"aa:bb:cc:dd:ee:01": {Alias: "客厅灯"},
		"aa:bb:cc:dd:ee:02": {Alias: "离线设备"},
	})
	if got, ok := r.Get("aa:bb:cc:dd:ee:01"); !ok || got.Role != model.RoleAdblockOnly || got.Alias != "客厅灯" {
		t.Fatalf("empty override role not normalized: %+v", got)
	}
	if got, ok := r.Get("aa:bb:cc:dd:ee:02"); !ok || got.Role != model.RoleAdblockOnly {
		t.Fatalf("offline override empty role not normalized: %+v", got)
	}

	r.ReplaceOverrides(nil)
	if got, ok := r.Get("aa:bb:cc:dd:ee:01"); !ok || got.Role != model.RoleAdblockOnly || got.Alias != "" {
		t.Fatalf("cleared override did not restore RoleAdblockOnly: %+v", got)
	}
}
