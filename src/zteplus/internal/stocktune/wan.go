package stocktune

import (
	"bytes"
	"encoding/xml"
	"errors"
	"io"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

// Registration and projection share one policy. No WAN field is inherited from
// another table, including fields that happen to be harmless on that table.
var wanCSPFields = map[string][]string{
	"WanDetectStatus": {
		"Enable", "InternetStatus", "OnDetecting", "DetectMode", "DetectMethod",
		"DetectV6", "SuccContinueDetectMode", "DetectFirstPtry", "DetectFailPtry",
		"DetectSuccessPtry", "DnsDetectGateWay",
	},
	"WANCIP": {
		"WANCName", "WANCType", "ConnType", "AddressingType", "IPMode", "Enable",
		"IPInterface", "DHCPClient", "EthVlan", "VLANID", "MTU",
	},
	"WANCPPP": {
		"WANCName", "WANCType", "ConnType", "IPMode", "Enable", "IPInterface",
		"EthVlan", "VLANID", "MTU", "ConnectionTrigger", "ConnStatus",
	},
}

// IsProjectedCSPTable reports whether the canonical table uses an explicit
// field projection instead of retaining names of redacted fields.
func IsProjectedCSPTable(table string) bool {
	_, ok := wanCSPFields[table]
	return ok
}

// Match one exact, unqualified attribute. Substrings such as altname,
// namespaces and ambiguous duplicate attributes must not select a field.
func wanAttr(tag xml.StartElement, key string) (string, bool) {
	var value string
	found := false
	for i := range tag.Attr {
		a := &tag.Attr[i]
		if a.Name.Local != key {
			continue
		}
		if found || a.Name.Space != "" {
			return "", false
		}
		found = true
		value = a.Value
	}
	return value, found
}

// A firmware may put an address literal in an otherwise permitted label.
func addressLiteral(value string) bool {
	value = strings.TrimSpace(value)
	if !strings.ContainsAny(value, ".:-/") {
		return false
	}
	if _, err := netip.ParseAddr(value); err == nil {
		return true
	}
	if _, err := netip.ParsePrefix(value); err == nil {
		return true
	}
	if _, err := netip.ParseAddrPort(value); err == nil {
		return true
	}
	_, err := net.ParseMAC(value)
	return err == nil
}

func projectWANField(row *CSPRow, tag xml.StartElement, allowed []string) {
	name, ok := wanAttr(tag, "name")
	if !ok || !slices.Contains(allowed, name) {
		return
	}
	if value, ok := wanAttr(tag, "val"); ok && !addressLiteral(value) {
		row.Fields[name] = value
	}
}

var errWANXML = errors.New("无法解析原厂 WAN 状态表")

// parseWANRows consumes just Tbl/Row/DM or bare Row fragments. Never build
// a raw row, collect rejected names, or return XML/decoder errors to callers.
func parseWANRows(raw []byte, table string) ([]CSPRow, error) {
	fields := wanCSPFields[table]
	if len(fields) == 0 {
		return nil, errWANXML
	}
	d := xml.NewDecoder(bytes.NewReader(raw))
	var rows []CSPRow
	var inTable, inRow bool
	for {
		tok, err := d.Token()
		if err == io.EOF {
			return rows, nil
		}
		if err != nil {
			return nil, errWANXML
		}
		switch tag := tok.(type) {
		case xml.StartElement:
			if tag.Name.Space != "" {
				return nil, errWANXML
			}
			switch tag.Name.Local {
			case "Tbl":
				if inTable || inRow {
					return nil, errWANXML
				}
				if name, ok := wanAttr(tag, "name"); !ok || name != table {
					return nil, errWANXML
				}
				inTable = true
			case "Row":
				if inRow {
					return nil, errWANXML
				}
				n := len(rows)
				if s, ok := wanAttr(tag, "No"); ok {
					i, err := strconv.Atoi(s)
					if err != nil || i < 0 {
						return nil, errWANXML
					}
					n = i
				}
				rows = append(rows, CSPRow{No: n, Fields: map[string]string{}})
				inRow = true
			default:
				if inRow && tag.Name.Local == "DM" {
					projectWANField(&rows[len(rows)-1], tag, fields)
				}
				if d.Skip() != nil {
					return nil, errWANXML
				}
			}
		case xml.EndElement:
			switch tag.Name.Local {
			case "Tbl":
				inTable = false
			case "Row":
				inRow = false
			}
		}
	}
}
