package stocktune

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/xml"
	"io"
	"net/netip"
	"strconv"
)

// Host records may be stale or static. Never derive active leases or the
// number of free addresses from this observation.
type DHCPSummary struct {
	Pools     int    `json:"configured_ranges"`
	Addresses uint64 `json:"range_addresses"`
	Observed  *int   `json:"observed_in_ranges,omitempty"`
}

type ipRange struct{ first, last uint32 }

func (e *Engine) dhcpSummary(ctx context.Context) *DHCPSummary {
	if !e.caps.HasSendcmd || e.cmd == nil {
		return nil
	}
	read := func(table string) []byte {
		if ctx.Err() != nil || (len(e.caps.CSPTables) > 0 && !e.caps.CSPTables[table]) {
			return nil
		}
		data, _, err := e.cmd.Run(ctx, "sendcmd", "1", "DB", "p", table)
		if err != nil || len(data) > 1<<20 || ctx.Err() != nil {
			return nil
		}
		return data
	}
	var ranges []ipRange
	var result DHCPSummary
	ok := scanDHCP(read("DHCP4sPool"), "DHCP4sPool", func(r ipRange) bool {
		if len(ranges) >= 64 || r.first == 0 || r.last < r.first {
			return false
		}
		for _, prev := range ranges {
			if prev.first <= r.last && r.first <= prev.last {
				return false
			}
		}
		ranges = append(ranges, r)
		result.Addresses += uint64(r.last) - uint64(r.first) + 1
		return true
	})
	if !ok || len(ranges) == 0 {
		return nil
	}
	result.Pools = len(ranges)
	seen := map[uint32]bool{}
	if scanDHCP(read("DHCPSHostInfo"), "DHCPSHostInfo", func(r ipRange) bool {
		for _, pool := range ranges {
			if pool.first <= r.first && r.first <= pool.last {
				seen[r.first] = true
				break
			}
		}
		return true
	}) {
		n := len(seen)
		result.Observed = &n
	}
	return &result
}

// Consume exactly one named table. Project only IPv4 numbers into scratch
// storage. An unknown layout, duplicate or truncated row invalidates the count.
func scanDHCP(raw []byte, table string, visit func(ipRange) bool) bool {
	if table != "DHCP4sPool" && table != "DHCPSHostInfo" {
		return false
	}
	d := xml.NewDecoder(bytes.NewReader(raw))
	var r ipRange
	var started, ended, inRow, first, last bool
	rows, want := 0, -1
	for {
		tok, err := d.Token()
		if err == io.EOF {
			return ended && (rows == want || want < 0 && rows > 0)
		}
		if err != nil {
			return false
		}
		switch tag := tok.(type) {
		case xml.StartElement:
			if ended || tag.Name.Space != "" {
				return false
			}
			switch tag.Name.Local {
			case "Tbl":
				name, ok := wanAttr(tag, "name")
				if started || !ok || name != table {
					return false
				}
				started = true
				for _, a := range tag.Attr {
					if a.Name.Local == "RowCount" {
						if a.Name.Space != "" || want >= 0 {
							return false
						}
						want, err = strconv.Atoi(a.Value)
						if err != nil || want < 0 {
							return false
						}
					}
				}
			case "Row":
				if !started || inRow || rows >= 4096 {
					return false
				}
				r = ipRange{}
				inRow, first, last = true, false, false
			case "DM":
				if !inRow {
					return false
				}
				key, ok := wanAttr(tag, "name")
				if !ok {
					return false
				}
				pool := table == "DHCP4sPool"
				if pool && (key == "MinAddress" || key == "MaxAddress") || !pool && key == "IpAddr" {
					val, ok := wanAttr(tag, "val")
					ip, err := netip.ParseAddr(val)
					if !ok || err != nil || !ip.Is4() || ip.IsMulticast() || ip.IsLoopback() || val == "255.255.255.255" {
						return false
					}
					b := ip.As4()
					v := binary.BigEndian.Uint32(b[:])
					if key == "MaxAddress" {
						if last {
							return false
						}
						r.last, last = v, true
					} else {
						if first {
							return false
						}
						r.first, first = v, true
					}
				}
				if d.Skip() != nil {
					return false
				}
			default:
				return false
			}
		case xml.EndElement:
			switch tag.Name.Local {
			case "Row":
				if !first || (table == "DHCP4sPool" && !last) || !visit(r) {
					return false
				}
				inRow = false
				rows++
			case "Tbl":
				ended = true
			}
		case xml.CharData:
			if len(bytes.TrimSpace(tag)) > 0 {
				return false
			}
		}
	}
}
