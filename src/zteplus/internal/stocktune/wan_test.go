package stocktune

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"
)

func TestWANFieldProjection(t *testing.T) {
	// Keep the expected contract independent of the production field sets.
	schema := map[string]string{
		"WanDetectStatus": "Enable InternetStatus OnDetecting DetectMode DetectMethod DetectV6 SuccContinueDetectMode DetectFirstPtry DetectFailPtry DetectSuccessPtry DnsDetectGateWay",
		"WANCIP":          "WANCName WANCType ConnType AddressingType IPMode Enable IPInterface DHCPClient EthVlan VLANID MTU",
		"WANCPPP":         "WANCName WANCType ConnType IPMode Enable IPInterface EthVlan VLANID MTU ConnectionTrigger ConnStatus",
	}
	rejected := strings.Fields("UserName Password ServName ACName IPv4Address IPv6Address GateWay WorkIFMac MAC FutureSecretKey FutureField DNS DNSServers enable ENABLE")
	all := slices.Clone(rejected)
	for _, fields := range schema {
		all = append(all, strings.Fields(fields)...)
	}
	slices.Sort(all)
	all = slices.Compact(all)
	for table, allowed := range schema {
		t.Run(table, func(t *testing.T) {
			c := newFakeCSP()
			cmd := "sendcmd 1 DB p " + table
			expected := map[string]string{}
			var raw strings.Builder
			fmt.Fprintf(&raw, "<Tbl name='%s'><Row No='7'>\n", table)
			for i, key := range all {
				val := fmt.Sprintf("omitted-%03d", i)
				if slices.Contains(strings.Fields(allowed), key) {
					val = fmt.Sprintf("case-%03d", i)
					expected[key] = val
				}
				fmt.Fprintf(&raw, "<DM val='%s' name='%s'/>\n", val, key)
			}
			raw.WriteString(`</Row><Row No="8"><DM name="Enable" val="0"/><DM name="FutureSecretKey" val="omitted-priv"/></Row></Tbl>`)
			c.static[cmd] = raw.String()
			eng := NewEngine(Options{ConfigDir: t.TempDir(), FS: newMemFS(), Cmd: c, Capabilities: &Capabilities{HasSendcmd: true, CSPTables: map[string]bool{table: true}}})
			defer eng.Close()
			report, err := eng.InspectCSP(context.Background(), table)
			if err != nil || report.Table != table || report.RowCount != 2 || len(report.Rows) != 2 || len(report.RedactedFields) != 0 {
				t.Fatalf("bad projection metadata: %v", err)
			}
			if report.Rows[0].No != 7 || !maps.Equal(expected, report.Rows[0].Fields) || report.Rows[1].No != 8 || !maps.Equal(report.Rows[1].Fields, map[string]string{"Enable": "0"}) {
				t.Fatal("unexpected WAN field projection")
			}
			b, err := json.Marshal(report)
			if err != nil || strings.Contains(string(b), "omitted-") || strings.Contains(string(b), "redacted_fields") {
				t.Fatal("discarded value or metadata in JSON")
			}
			for _, k := range all {
				if _, ok := expected[k]; !ok && strings.Contains(string(b), `"`+k+`"`) {
					t.Fatalf("unexpected key %s in JSON", k)
				}
			}
			if !slices.Equal(c.calls, []string{cmd}) || !slices.Contains(AllowedCSPTables, table) {
				t.Fatal("unexpected command or missing registration")
			}
		})
	}
}

func TestWANProjectionAttributeBoundaries(t *testing.T) {
	raw := []byte(`<Row No='5'>
 <DM altname="Enable" val="omitted"/>
 <DM name="Enable" name="FutureField" val="omitted"/>
 <DM name="Enable" val="0" val="omitted"/>
 <DM name="Enable" xval="omitted"/>
 <DM name="UserName" val='name="Enable"'/>
 <DM name="UserName" val="omitted"><DM name="MTU" val="omitted"/></DM>
 <!-- <DM name="MTU" val="omitted"/> -->
 <DM name="WANCName" val="192.0.2.7"/>
 <DM name="IPInterface" val="2001:db8::1"/>
 <DM name="EthVlan" val="02:00:00:00:00:01"/>
 <DM name="ConnStatus"
 val="up&amp;ready"/>
 </Row>`)
	rows, err := parseWANRows(raw, "WANCPPP")
	if err != nil || len(rows) != 1 || !maps.Equal(rows[0].Fields, map[string]string{"ConnStatus": "up&ready"}) {
		t.Fatal("ambiguous, nested or address field accepted")
	}
	if _, err := parseWANRows(raw, "Unregistered"); err == nil {
		t.Fatal("missing policy must fail closed")
	}
}

type wanFailure struct{}

func (wanFailure) Run(context.Context, string, ...string) ([]byte, []byte, error) {
	return []byte("omitted"), []byte("omitted"), errors.New("omitted")
}
func TestWANNoPartialOrRawErrors(t *testing.T) {
	for _, raw := range []string{"", `<Tbl name="WANCIP"><Row><DM name="Enable" val="1"/></Row></Tbl>`, `<Row><DM name="Enable" val="1"/></Row><omitted>`, `<Row><DM name="Enable" val="1"></omitted></Row>`} {
		c := newFakeCSP()
		c.static["sendcmd 1 DB p WANCPPP"] = raw
		var cmd CmdRunner = c
		if raw == "" {
			cmd = wanFailure{}
		}
		e := NewEngine(Options{ConfigDir: t.TempDir(), FS: newMemFS(), Cmd: cmd, Capabilities: &Capabilities{HasSendcmd: true}})
		got, err := e.InspectCSP(context.Background(), "WANCPPP")
		e.Close()
		if err == nil || strings.Contains(err.Error(), "omitted") || got.Rows != nil || got.RedactedFields != nil {
			t.Fatal("unexpected WAN command or parse error disclosure")
		}
	}
}
