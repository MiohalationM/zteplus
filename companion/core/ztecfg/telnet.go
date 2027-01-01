package ztecfg

import (
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"
	"sync"
)

// TelnetPort is the port written into TelnetCfg.TS_Port.
const TelnetPort = 23

// TelnetUser is the login name written into TelnetCfg.TS_UName.
const TelnetUser = "root"

// Change records one field the patcher wrote, so callers can report exactly
// what happened without ever echoing the value of a secret field.
type Change struct {
	Table string
	Field string
	Value string
	// Secret marks a field whose value must never be logged.
	Secret bool
}

// String renders a change safely (secret values are redacted).
func (c Change) String() string {
	if c.Secret {
		return c.Table + "." + c.Field + "=<set>"
	}
	return c.Table + "." + c.Field + "=" + c.Value
}

// TelnetStatus is the structured read-only view of Telnet-related settings.
// The password itself is never exposed — only whether one is configured.
type TelnetStatus struct {
	// HasTelnetTable is false when the config has no TelnetCfg table at all.
	HasTelnetTable bool `json:"has_telnet_table"`
	// Enabled mirrors TelnetCfg.TS_Enable.
	Enabled bool `json:"enabled"`
	// LanEnabled mirrors TelnetCfg.Lan_Enable.
	LanEnabled bool `json:"lan_enabled"`
	// WanEnabled mirrors TelnetCfg.Wan_Enable (must stay 0 for LAN-only).
	WanEnabled bool `json:"wan_enabled"`
	// Port mirrors TelnetCfg.TS_Port (defaults to 23 when unparseable).
	Port int `json:"port"`
	// Username mirrors TelnetCfg.TS_UName.
	Username string `json:"username"`
	// PasswordSet reports whether TS_UPwd is non-empty. Never the value.
	PasswordSet bool `json:"password_set"`
	// ServIPMode is the PortControl[ServName=TELNET].ServIPMode value.
	ServIPMode int `json:"serv_ip_mode"`
	// ServIPModeKnown is false when the PortControl Telnet row is absent.
	ServIPModeKnown bool `json:"serv_ip_mode_known"`
	// PortEnabled mirrors PortControl[ServName=TELNET].PortEnable on firmware
	// profiles that declare TelnetPortEnable (e.g. ZXHN E2633).
	PortEnabled *bool `json:"port_enabled,omitempty"`

	// EnabledField, LanField, WanField and PortField report field presence so a
	// caller can distinguish "0" from "missing".
	EnabledField bool `json:"enabled_field"`
	LanField     bool `json:"lan_field"`
	WanField     bool `json:"wan_field"`
	PortField    bool `json:"port_field"`
}

// LANAccessible reports whether Telnet is reachable from the LAN, which needs
// both the service switch and the LAN switch, and requires WAN to stay closed.
func (s TelnetStatus) LANAccessible() bool {
	return s.Enabled && s.LanEnabled && !s.WanEnabled && (s.PortEnabled == nil || *s.PortEnabled)
}

var (
	tablePatternMu    sync.RWMutex
	tablePatternCache = map[string]*regexp.Regexp{}
	rowPattern        = regexp.MustCompile(`(?s)(<Row\b[^>]*>)(.*?)(</Row>)`)
	fieldInRowPattern = func(field string) *regexp.Regexp {
		return regexp.MustCompile(`(<DM\s+name="` + regexp.QuoteMeta(field) + `"\s+val=")([^"]*)("(?:\s[^>]*)?\s*/>)`)
	}
	anyFieldInRow = regexp.MustCompile(`(<DM\s+name=")([^"]+)("\s+val=")([^"]*)("(?:\s[^>]*)?\s*/>)`)
	// trailingNewline captures the whitespace just before a closing tag so an
	// appended <DM> keeps the stock indentation.
	trailingNewline = regexp.MustCompile(`\n([ \t]*)$`)
)

func tablePattern(name string) *regexp.Regexp {
	tablePatternMu.RLock()
	re, ok := tablePatternCache[name]
	tablePatternMu.RUnlock()
	if ok {
		return re
	}
	re = regexp.MustCompile(`(?s)(<Tbl\s+name="` + regexp.QuoteMeta(name) + `"[^>]*>)(.*?)(</Tbl>)`)
	tablePatternMu.Lock()
	tablePatternCache[name] = re
	tablePatternMu.Unlock()
	return re
}

// escapeAttr escapes a value for use inside a double-quoted XML attribute.
func escapeAttr(v string) string {
	var b strings.Builder
	b.Grow(len(v) + 8)
	for _, r := range v {
		switch r {
		case '&':
			b.WriteString("&amp;")
		case '<':
			b.WriteString("&lt;")
		case '>':
			b.WriteString("&gt;")
		case '"':
			b.WriteString("&quot;")
		case '\t':
			b.WriteString("&#x9;")
		case '\n':
			b.WriteString("&#xA;")
		case '\r':
			b.WriteString("&#xD;")
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// unescapeAttr reverses escapeAttr for the five predefined entities plus the
// numeric forms this package itself emits.
func unescapeAttr(v string) string {
	replacer := strings.NewReplacer(
		"&lt;", "<", "&gt;", ">", "&quot;", `"`, "&apos;", "'",
		"&#x9;", "\t", "&#xA;", "\n", "&#xD;", "\r", "&amp;", "&",
	)
	return replacer.Replace(v)
}

// ValidateWellFormed parses the document and fails on any XML error. It is the
// gate that stops a bad edit from ever being encoded into a config.bin.
func ValidateWellFormed(doc []byte) error {
	dec := xml.NewDecoder(bytes.NewReader(doc))
	dec.Strict = true
	depth := 0
	sawRoot := false
	for {
		tok, err := dec.Token()
		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return fmt.Errorf("ztecfg: xml is not well-formed: %w", err)
		}
		switch t := tok.(type) {
		case xml.StartElement:
			if depth == 0 {
				sawRoot = true
			}
			depth++
			_ = t
		case xml.EndElement:
			depth--
		case xml.CharData:
			// Text outside the root element is legal per XML but never appears
			// in a ZTE config; ignore it here.
		}
	}
	if !sawRoot || depth != 0 {
		return errors.New("ztecfg: xml has no root element or unbalanced tags")
	}
	return nil
}

// tableSpan returns the byte offsets of a table body: [bodyStart, bodyEnd).
func tableSpan(doc []byte, table string) (outerStart, bodyStart, bodyEnd, outerEnd int, ok bool) {
	m := tablePattern(table).FindSubmatchIndex(doc)
	if m == nil {
		return 0, 0, 0, 0, false
	}
	return m[0], m[4], m[5], m[1], true
}

// firstRowSpan returns the offsets of the first <Row> body inside doc.
func firstRowSpan(doc []byte) (bodyStart, bodyEnd int, ok bool) {
	m := rowPattern.FindSubmatchIndex(doc)
	if m == nil {
		return 0, 0, false
	}
	return m[4], m[5], true
}

// setFieldInFirstRow sets table.field inside the first <Row>, appending the
// <DM> when the field is absent. The document is re-validated before return.
func setFieldInFirstRow(doc []byte, table, field, value string) ([]byte, bool, error) {
	_, bodyStart, bodyEnd, _, ok := tableSpan(doc, table)
	if !ok {
		return doc, false, nil
	}
	rowBodyStart, rowBodyEnd, ok := firstRowSpan(doc[bodyStart:bodyEnd])
	if !ok {
		return doc, false, fmt.Errorf("ztecfg: table %q has no <Row> element", table)
	}
	rowBodyStart += bodyStart
	rowBodyEnd += bodyStart
	rowBody := doc[rowBodyStart:rowBodyEnd]

	newRow, err := setFieldInRowBody(rowBody, field, value)
	if err != nil {
		return doc, false, fmt.Errorf("ztecfg: table %q: %w", table, err)
	}
	out := make([]byte, 0, len(doc)+len(newRow)-len(rowBody))
	out = append(out, doc[:rowBodyStart]...)
	out = append(out, newRow...)
	out = append(out, doc[rowBodyEnd:]...)
	if err := ValidateWellFormed(out); err != nil {
		return doc, false, fmt.Errorf("ztecfg: edited xml is not well-formed after setting %s.%s: %w", table, field, err)
	}
	return out, true, nil
}

// setFieldInRowBody rewrites one <DM> inside a row body, or appends it with the
// stock indentation when missing.
func setFieldInRowBody(rowBody []byte, field, value string) ([]byte, error) {
	escaped := escapeAttr(value)
	re := fieldInRowPattern(field)
	if loc := re.FindSubmatchIndex(rowBody); loc != nil {
		out := make([]byte, 0, len(rowBody)+len(escaped))
		out = append(out, rowBody[:loc[4]]...)
		out = append(out, escaped...)
		out = append(out, rowBody[loc[5]:]...)
		return out, nil
	}
	dm := []byte(`<DM name="` + field + `" val="` + escaped + `"/>`)
	if m := trailingNewline.FindSubmatchIndex(rowBody); m != nil {
		indent := rowBody[m[2]:m[3]]
		out := make([]byte, 0, len(rowBody)+len(dm)+len(indent)+3)
		out = append(out, rowBody[:m[0]]...)
		out = append(out, '\n')
		out = append(out, indent...)
		out = append(out, "  "...)
		out = append(out, dm...)
		out = append(out, rowBody[m[0]:]...)
		return out, nil
	}
	out := make([]byte, 0, len(rowBody)+len(dm))
	out = append(out, rowBody...)
	out = append(out, dm...)
	return out, nil
}

// setFieldInRowWhere sets field in the <Row> of table where matchField == matchValue.
func setFieldInRowWhere(doc []byte, table, matchField, matchValue, field, value string) ([]byte, bool, error) {
	_, bodyStart, bodyEnd, _, ok := tableSpan(doc, table)
	if !ok {
		return doc, false, nil
	}
	body := doc[bodyStart:bodyEnd]
	condRe := regexp.MustCompile(
		`<DM\s+name="` + regexp.QuoteMeta(matchField) + `"\s+val="` + regexp.QuoteMeta(matchValue) + `"(?:\s[^>]*)?\s*/>`)
	for _, m := range rowPattern.FindAllSubmatchIndex(body, -1) {
		rowBody := body[m[4]:m[5]]
		if !condRe.Match(rowBody) {
			continue
		}
		newRow, err := setFieldInRowBody(rowBody, field, value)
		if err != nil {
			return doc, false, fmt.Errorf("ztecfg: table %q: %w", table, err)
		}
		absStart := bodyStart + m[4]
		absEnd := bodyStart + m[5]
		out := make([]byte, 0, len(doc)+len(newRow)-len(rowBody))
		out = append(out, doc[:absStart]...)
		out = append(out, newRow...)
		out = append(out, doc[absEnd:]...)
		if err := ValidateWellFormed(out); err != nil {
			return doc, false, fmt.Errorf("ztecfg: edited xml is not well-formed after setting %s[%s=%s].%s: %w",
				table, matchField, matchValue, field, err)
		}
		return out, true, nil
	}
	return doc, false, nil
}

// validateTelnetPassword rejects values that would break the Telnet login or
// smuggle control sequences into the config.
func validateTelnetPassword(password string) error {
	if password == "" {
		return errors.New("ztecfg: refusing to enable LAN Telnet with an empty password")
	}
	if len(password) > 128 {
		return errors.New("ztecfg: telnet password is longer than 128 bytes")
	}
	for _, r := range password {
		if r < 0x20 || r == 0x7f {
			return errors.New("ztecfg: telnet password must not contain control characters")
		}
	}
	return nil
}

// EnableLANTelnet patches a config XML for LAN-only Telnet access.
//
// It writes TelnetCfg.{TS_Enable=1, Lan_Enable=1, Wan_Enable=0, TS_Port=23,
// TS_UName=root, TS_UPwd=<password>} and additionally flips
// PortControl[ServName=TELNET].ServIPMode to 1 — both are required on 4B8,
// which is why the reference implementation sets both.
func EnableLANTelnet(xmlDoc []byte, password string) ([]byte, []Change, error) {
	return EnableLANTelnetProfile(xmlDoc, password, DefaultProfiles()[0])
}

// EnableLANTelnetProfile is EnableLANTelnet against an explicit device profile.
func EnableLANTelnetProfile(xmlDoc []byte, password string, profile DeviceProfile) ([]byte, []Change, error) {
	if err := validateTelnetPassword(password); err != nil {
		return nil, nil, err
	}
	if err := ValidateWellFormed(xmlDoc); err != nil {
		return nil, nil, err
	}
	table := profile.TelnetTableName()
	if _, _, _, _, ok := tableSpan(xmlDoc, table); !ok {
		return nil, nil, fmt.Errorf("ztecfg: config.xml has no %s table; cannot enable Telnet", table)
	}
	type fieldSet struct {
		field  string
		value  string
		secret bool
	}
	writes := []fieldSet{
		{"TS_Enable", "1", false},
		{"Lan_Enable", "1", false},
		{"Wan_Enable", "0", false},
		{"TS_Port", strconv.Itoa(TelnetPort), false},
		{"TS_UName", TelnetUser, false},
		{"TS_UPwd", password, true},
	}
	out := xmlDoc
	changes := make([]Change, 0, len(writes)+1)
	for _, w := range writes {
		next, applied, err := setFieldInFirstRow(out, table, w.field, w.value)
		if err != nil {
			return nil, nil, err
		}
		if !applied {
			return nil, nil, fmt.Errorf("ztecfg: config.xml has no %s table; cannot enable Telnet", table)
		}
		out = next
		changes = append(changes, Change{Table: table, Field: w.field, Value: w.value, Secret: w.secret})
	}
	pcTable := profile.PortControlTableName()
	if profile.TelnetPortEnable {
		for _, field := range []string{"PortEnable", "PortLANEnable"} {
			next, applied, err := setFieldInRowWhere(out, pcTable, "ServName", profile.TelnetServerName(), field, "1")
			if err != nil {
				return nil, nil, err
			}
			if applied {
				out = next
				changes = append(changes, Change{Table: pcTable + "[" + profile.TelnetServerName() + "]", Field: field, Value: "1"})
			}
		}
	} else {
		next, applied, err := setFieldInRowWhere(out, pcTable, "ServName", profile.TelnetServerName(), "ServIPMode", "1")
		if err != nil {
			return nil, nil, err
		}
		if applied {
			out = next
			changes = append(changes, Change{Table: pcTable + "[" + profile.TelnetServerName() + "]", Field: "ServIPMode", Value: "1"})
		}
	}
	return out, changes, nil
}

// DisableLANTelnet patches a config XML so Telnet is off on both LAN and WAN.
func DisableLANTelnet(xmlDoc []byte) ([]byte, []Change, error) {
	return DisableLANTelnetProfile(xmlDoc, DefaultProfiles()[0])
}

// DisableLANTelnetProfile is DisableLANTelnet against an explicit profile.
func DisableLANTelnetProfile(xmlDoc []byte, profile DeviceProfile) ([]byte, []Change, error) {
	if err := ValidateWellFormed(xmlDoc); err != nil {
		return nil, nil, err
	}
	table := profile.TelnetTableName()
	out := xmlDoc
	changes := make([]Change, 0, 4)
	for _, f := range []string{"TS_Enable", "Lan_Enable", "Wan_Enable"} {
		next, applied, err := setFieldInFirstRow(out, table, f, "0")
		if err != nil {
			return nil, nil, err
		}
		if !applied {
			continue
		}
		out = next
		changes = append(changes, Change{Table: table, Field: f, Value: "0"})
	}
	pcTable := profile.PortControlTableName()
	pcField := "ServIPMode"
	if profile.TelnetPortEnable {
		pcField = "PortEnable"
	}
	next, applied, err := setFieldInRowWhere(out, pcTable, "ServName", profile.TelnetServerName(), pcField, "0")
	if err != nil {
		return nil, nil, err
	}
	if applied {
		out = next
		changes = append(changes, Change{Table: pcTable + "[" + profile.TelnetServerName() + "]", Field: pcField, Value: "0"})
	}
	return out, changes, nil
}

// InspectTelnet reads the Telnet-related settings without modifying anything.
func InspectTelnet(xmlDoc []byte) (TelnetStatus, error) {
	return InspectTelnetProfile(xmlDoc, DefaultProfiles()[0])
}

// InspectTelnetProfile is InspectTelnet against an explicit device profile.
func InspectTelnetProfile(xmlDoc []byte, profile DeviceProfile) (TelnetStatus, error) {
	if err := ValidateWellFormed(xmlDoc); err != nil {
		return TelnetStatus{}, err
	}
	st := TelnetStatus{Port: TelnetPort}
	table := profile.TelnetTableName()
	_, bodyStart, bodyEnd, _, ok := tableSpan(xmlDoc, table)
	if !ok {
		return st, nil
	}
	st.HasTelnetTable = true
	body := xmlDoc[bodyStart:bodyEnd]
	rowStart, rowEnd, ok := firstRowSpan(body)
	if !ok {
		return st, nil
	}
	row := body[rowStart:rowEnd]
	fields := map[string]string{}
	for _, m := range anyFieldInRow.FindAllSubmatch(row, -1) {
		fields[string(m[2])] = unescapeAttr(string(m[4]))
	}
	if v, ok := fields["TS_Enable"]; ok {
		st.EnabledField = true
		st.Enabled = v == "1"
	}
	if v, ok := fields["Lan_Enable"]; ok {
		st.LanField = true
		st.LanEnabled = v == "1"
	}
	if v, ok := fields["Wan_Enable"]; ok {
		st.WanField = true
		st.WanEnabled = v == "1"
	}
	if v, ok := fields["TS_Port"]; ok {
		st.PortField = true
		if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil && n > 0 && n < 65536 {
			st.Port = n
		}
	}
	if v, ok := fields["TS_UName"]; ok {
		st.Username = v
	}
	if v, ok := fields["TS_UPwd"]; ok {
		st.PasswordSet = v != ""
	}

	pcTable := profile.PortControlTableName()
	_, pcStart, pcEnd, _, ok := tableSpan(xmlDoc, pcTable)
	if ok {
		pcBody := xmlDoc[pcStart:pcEnd]
		condRe := regexp.MustCompile(
			`<DM\s+name="ServName"\s+val="` + regexp.QuoteMeta(profile.TelnetServerName()) + `"(?:\s[^>]*)?\s*/>`)
		for _, m := range rowPattern.FindAllSubmatchIndex(pcBody, -1) {
			rowBody := pcBody[m[4]:m[5]]
			if !condRe.Match(rowBody) {
				continue
			}
			if profile.TelnetPortEnable {
				if pem := fieldInRowPattern("PortEnable").FindSubmatch(rowBody); pem != nil {
					v := strings.TrimSpace(unescapeAttr(string(pem[2])))
					if v == "0" || v == "1" {
						open := v == "1"
						st.PortEnabled = &open
					}
				}
			}
			ipm := fieldInRowPattern("ServIPMode").FindSubmatch(rowBody)
			if ipm != nil {
				if n, err := strconv.Atoi(strings.TrimSpace(unescapeAttr(string(ipm[2])))); err == nil {
					st.ServIPMode = n
					st.ServIPModeKnown = true
				}
			}
			break
		}
	}
	return st, nil
}

// ExtractTelnetCredentialsProfile extracts the configured LAN Telnet username
// and password from a decoded config.xml ONLY when LAN Telnet is enabled
// (TS_Enable=1, Lan_Enable=1, Wan_Enable!=1) and TS_UPwd is non-empty.
// Callers must never log or expose the returned password.
func ExtractTelnetCredentialsProfile(xmlDoc []byte, profile DeviceProfile) (user, password string, ok bool) {
	if err := ValidateWellFormed(xmlDoc); err != nil {
		return "", "", false
	}
	table := profile.TelnetTableName()
	_, bodyStart, bodyEnd, _, found := tableSpan(xmlDoc, table)
	if !found {
		return "", "", false
	}
	body := xmlDoc[bodyStart:bodyEnd]
	rowStart, rowEnd, found := firstRowSpan(body)
	if !found {
		return "", "", false
	}
	row := body[rowStart:rowEnd]
	fields := map[string]string{}
	for _, m := range anyFieldInRow.FindAllSubmatch(row, -1) {
		fields[string(m[2])] = unescapeAttr(string(m[4]))
	}
	if fields["TS_Enable"] != "1" || fields["Lan_Enable"] != "1" || fields["Wan_Enable"] == "1" {
		return "", "", false
	}
	pw := fields["TS_UPwd"]
	if pw == "" {
		return "", "", false
	}
	u := strings.TrimSpace(fields["TS_UName"])
	if u == "" {
		u = TelnetUser
	}
	return u, pw, true
}
