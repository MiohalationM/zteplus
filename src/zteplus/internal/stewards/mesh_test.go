package stewards

import (
	"context"
	"strconv"
	"testing"
	"time"

	"zteplus/internal/model"
)

func TestParseMeshTopologySR1010WiredAndOffline(t *testing.T) {
	now := time.Date(2026, 12, 26, 5, 15, 0, 0, time.UTC)
	cfgXML := `<Tbl name="MultiAPCfg" RowCount="1"><Row No="0"><DM name="Mode" val="2"/><DM name="Enable" val="1"/><DM name="P1905DevNum" val="3"/></Row></Tbl>`
	p1905XML := `<Tbl name="P1905DeviceInfo" RowCount="4">
		<Row No="0"><DM name="MacAddr" val="aa:bb:cc:00:00:01"/><DM name="ModelName" val="ZXSLC SR7010"/><DM name="Active" val="1"/><DM name="Friendlyname" val="巡天BE3600 Pro 青云版"/></Row>
		<Row No="1"><DM name="MacAddr" val="aa:bb:cc:00:00:02"/><DM name="ModelName" val="ZXSLC SR7310"/><DM name="Active" val="1"/><DM name="Friendlyname" val="问天BE6800 Pro+"/></Row>
		<Row No="2"><DM name="MacAddr" val="aa:bb:cc:00:00:03"/><DM name="ModelName" val="ZXSLC SR7100"/><DM name="Active" val="0"/><DM name="Friendlyname" val="书房BE5100"/></Row>
		<Row No="3"><DM name="MacAddr" val="aa:bb:cc:00:00:99"/><DM name="ModelName" val=""/><DM name="Active" val="0"/><DM name="Friendlyname" val=""/></Row>
	</Tbl>`
	lanXML := `<Tbl name="LaninfoDev" RowCount="6">
		<Row No="0"><DM name="MACAddress" val="aa:bb:cc:00:00:01"/><DM name="IPAddress" val="192.0.2.11"/><DM name="Active" val="1"/><DM name="DevMeshType" val="2"/><DM name="InterfaceType" val="1"/><DM name="Interface" val="eth3"/><DM name="IFAliasName" val="LAN3"/><DM name="DownNegorate" val="2500000"/><DM name="UpNegorate" val="2500000"/><DM name="OnlineTime" val="68"/><DM name="LinkTime" val="` + strconv.FormatInt(now.Add(-time.Hour).UnixMilli(), 10) + `"/><DM name="ParentDeviceMac" val="aa:bb:cc:ff:ff:ff"/><DM name="ParentDeviceName" val="中兴星云 全屋组网系列"/></Row>
		<Row No="1"><DM name="MACAddress" val="aa:bb:cc:00:00:02"/><DM name="IPAddress" val="192.0.2.12"/><DM name="Active" val="1"/><DM name="DevMeshType" val="2"/><DM name="InterfaceType" val="1"/><DM name="Interface" val="eth4"/><DM name="IFAliasName" val="LAN4"/><DM name="DownNegorate" val="2500000"/><DM name="UpNegorate" val="2500000"/><DM name="OnlineTime" val="72"/><DM name="LinkTime" val="` + strconv.FormatInt(now.Add(-2*time.Hour).UnixMilli(), 10) + `"/><DM name="ParentDeviceMac" val="aa:bb:cc:ff:ff:ff"/><DM name="ParentDeviceName" val="中兴星云 全屋组网系列"/></Row>
		<Row No="2"><DM name="MACAddress" val="aa:bb:cc:00:00:03"/><DM name="IPAddress" val="192.0.2.13"/><DM name="Active" val="0"/><DM name="DevMeshType" val="2"/><DM name="InterfaceType" val="1"/><DM name="Interface" val="eth2"/><DM name="IFAliasName" val="LAN2"/></Row>
		<Row No="3"><DM name="MACAddress" val="11:22:33:44:55:01"/><DM name="Active" val="1"/><DM name="DevMeshType" val="3"/><DM name="ParentDeviceMac" val="aa:bb:cc:00:00:02"/></Row>
		<Row No="4"><DM name="MACAddress" val="11:22:33:44:55:02"/><DM name="Active" val="1"/><DM name="DevMeshType" val="3"/><DM name="ParentDeviceMac" val="aa:bb:cc:00:00:02"/></Row>
		<Row No="5"><DM name="MACAddress" val="11:22:33:44:55:03"/><DM name="Active" val="1"/><DM name="DevMeshType" val="1"/><DM name="ParentRunningRole" val="1"/><DM name="ParentDeviceMac" val="aa:bb:cc:ff:ff:ff"/></Row>
	</Tbl>`

	topo := ParseMeshTopology(cfgXML, p1905XML, lanXML, now)
	if topo == nil || !topo.Enabled || topo.Role != "master" {
		t.Fatalf("unexpected topology header: %+v", topo)
	}
	if topo.OnlineCount != 2 || topo.TotalCount != 3 || topo.MainClients != 1 {
		t.Fatalf("counts = online:%d total:%d main:%d, want 2/3/1", topo.OnlineCount, topo.TotalCount, topo.MainClients)
	}
	// Sorted: online first by client count desc, then offline.
	if topo.Nodes[0].Model != "ZXSLC SR7310" || topo.Nodes[0].ClientCount != 2 || topo.Nodes[0].LinkMbps != 2500 || topo.Nodes[0].PortLabel != "LAN4" || topo.Nodes[0].Backhaul != "wired" || topo.Nodes[0].IP != "192.0.2.12" || topo.Nodes[0].Hops != 1 || topo.Nodes[0].ParentName != "" {
		t.Fatalf("node[0] = %+v", topo.Nodes[0])
	}
	if topo.Nodes[1].Model != "ZXSLC SR7010" || topo.Nodes[1].ClientCount != 0 || !topo.Nodes[1].Online || topo.Nodes[1].UptimeSeconds != 3600 {
		t.Fatalf("node[1] = %+v", topo.Nodes[1])
	}
	if topo.Nodes[2].Model != "ZXSLC SR7100" || topo.Nodes[2].Online || topo.Nodes[2].Name != "书房BE5100" {
		t.Fatalf("node[2] offline = %+v", topo.Nodes[2])
	}
}

func TestParseMeshTopologyWirelessAndDaisyChain(t *testing.T) {
	cfgXML := `<Tbl name="MultiAPCfg" RowCount="1"><Row No="0"><DM name="Mode" val="2"/><DM name="Enable" val="1"/></Row></Tbl>`
	p1905XML := `<Tbl name="P1905DeviceInfo" RowCount="2">
		<Row No="0"><DM name="MacAddr" val="aa:bb:cc:00:00:10"/><DM name="ModelName" val="ZXSLC SR7310"/><DM name="Active" val="1"/><DM name="Friendlyname" val="客厅主节点"/></Row>
		<Row No="1"><DM name="MacAddr" val="aa:bb:cc:00:00:20"/><DM name="ModelName" val="ZXSLC SR7010"/><DM name="Active" val="1"/><DM name="Friendlyname" val="阳台子节点"/></Row>
	</Tbl>`
	lanXML := `<Tbl name="LaninfoDev" RowCount="2">
		<Row No="0"><DM name="MACAddress" val="aa:bb:cc:00:00:10"/><DM name="Active" val="1"/><DM name="DevMeshType" val="2"/><DM name="InterfaceType" val="1"/><DM name="IFAliasName" val="LAN1"/><DM name="DownNegorate" val="2500000"/></Row>
		<Row No="1"><DM name="MACAddress" val="aa:bb:cc:00:00:20"/><DM name="Active" val="1"/><DM name="DevMeshType" val="2"/><DM name="InterfaceType" val="2"/><DM name="Band" val="5G"/><DM name="Rssi" val="-58"/><DM name="DownNegorate" val="1201000"/><DM name="ParentDeviceMac" val="aa:bb:cc:00:00:10"/></Row>
	</Tbl>`

	topo := ParseMeshTopology(cfgXML, p1905XML, lanXML, time.Now())
	if topo == nil || len(topo.Nodes) != 2 {
		t.Fatalf("unexpected daisy-chain topo: %+v", topo)
	}
	var child model.MeshNode
	for _, n := range topo.Nodes {
		if n.Model == "ZXSLC SR7010" {
			child = n
		}
	}
	if child.Backhaul != "wireless" || child.Band != "5G" || child.RSSI != -58 || child.LinkMbps != 1201 || child.Hops != 2 || child.ParentName != "客厅主节点" {
		t.Fatalf("wireless daisy-chain child = %+v", child)
	}
}

func TestMeshObserverCachingAndDisabledBackoff(t *testing.T) {
	now := time.Date(2026, 12, 26, 5, 20, 0, 0, time.UTC)
	calls := 0
	obs := NewMeshObserver(func(context.Context) *model.MeshTopology {
		calls++
		return nil
	}, func() time.Time { return now })

	if got := obs.Snapshot(); got != nil {
		t.Fatalf("expected nil, got %+v", got)
	}
	now = now.Add(30 * time.Second)
	if got := obs.Snapshot(); got != nil || calls != 1 {
		t.Fatalf("expected 60s backoff cache hit, calls=%d", calls)
	}
	now = now.Add(35 * time.Second)
	obs.Snapshot()
	if calls != 2 {
		t.Fatalf("expected refresh after 60s, calls=%d", calls)
	}
}
