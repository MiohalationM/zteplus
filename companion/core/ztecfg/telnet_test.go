package ztecfg

import (
	"bytes"
	"strings"
	"testing"
)

const sampleXML = `<DB>
<Tbl name="AcIptv" RowCount="1">
<Row No="0">
<DM name="IPTVInterface" val="0"/>
</Row>
</Tbl>
<Tbl name="PortControl" RowCount="3">
<Row No="0">
<DM name="ViewName" val="IGD.PortControl1"/>
<DM name="ServName" val="HTTP"/>
<DM name="ServIPMode" val="3"/>
</Row>
<Row No="1">
<DM name="ViewName" val="IGD.PortControl2"/>
<DM name="ServName" val="TELNET"/>
<DM name="ServIPMode" val="0"/>
<DM name="PortLANEnable" val="1"/>
</Row>
<Row No="2">
<DM name="ViewName" val="IGD.PortControl3"/>
<DM name="ServName" val="HTTPS"/>
<DM name="ServIPMode" val="3"/>
</Row>
</Tbl>
<Tbl name="TelnetCfg" RowCount="1">
<Row No="0">
<DM name="TS_Enable" val="0"/>
<DM name="Wan_Enable" val="0"/>
<DM name="Lan_Enable" val="0"/>
<DM name="TS_Port" val="23"/>
<DM name="TS_UName" val="root"/>
<DM name="TS_UPwd" val=""/>
<DM name="Max_Con_Num" val="5"/>
</Row>
</Tbl>
</DB>
`

func TestEnableLANTelnetPatchesBothTables(t *testing.T) {
	out, changes, err := EnableLANTelnet([]byte(sampleXML), "N3w-Pass!word")
	if err != nil {
		t.Fatalf("EnableLANTelnet: %v", err)
	}
	if err := ValidateWellFormed(out); err != nil {
		t.Fatalf("edited xml is not well-formed: %v", err)
	}
	text := string(out)
	for _, want := range []string{
		`<DM name="TS_Enable" val="1"/>`,
		`<DM name="Lan_Enable" val="1"/>`,
		`<DM name="Wan_Enable" val="0"/>`,
		`<DM name="TS_Port" val="23"/>`,
		`<DM name="TS_UName" val="root"/>`,
		`<DM name="TS_UPwd" val="N3w-Pass!word"/>`,
	} {
		if !strings.Contains(text, want) {
			t.Errorf("edited xml missing %q", want)
		}
	}
	// PortControl TELNET row must be flipped, and the other rows untouched.
	if !strings.Contains(text, `<DM name="ServName" val="TELNET"/>
<DM name="ServIPMode" val="1"/>`) {
		t.Errorf("PortControl TELNET ServIPMode was not set to 1:\n%s", telnetRow(text))
	}
	if !strings.Contains(text, `<DM name="ServName" val="HTTP"/>
<DM name="ServIPMode" val="3"/>`) {
		t.Errorf("HTTP PortControl row was modified:\n%s", text)
	}
	if !strings.Contains(text, `<DM name="ServName" val="HTTPS"/>
<DM name="ServIPMode" val="3"/>`) {
		t.Errorf("HTTPS PortControl row was modified")
	}
	// TS_UPwd must never appear in the reported changes.
	for _, ch := range changes {
		if ch.Field == "TS_UPwd" && !ch.Secret {
			t.Error("TS_UPwd change was not marked secret")
		}
		if strings.Contains(ch.String(), "N3w-Pass!word") {
			t.Errorf("change string leaked the password: %s", ch.String())
		}
	}
	if len(changes) != 7 {
		t.Errorf("expected 7 changes, got %d: %v", len(changes), changes)
	}
}

func telnetRow(text string) string {
	i := strings.Index(text, `<DM name="ServName" val="TELNET"/>`)
	if i < 0 {
		return ""
	}
	end := i + 120
	if end > len(text) {
		end = len(text)
	}
	return text[i:end]
}

func TestEnableLANTelnetIdempotent(t *testing.T) {
	once, _, err := EnableLANTelnet([]byte(sampleXML), "pw-1")
	if err != nil {
		t.Fatalf("first pass: %v", err)
	}
	twice, _, err := EnableLANTelnet(once, "pw-1")
	if err != nil {
		t.Fatalf("second pass: %v", err)
	}
	if !bytes.Equal(once, twice) {
		t.Fatalf("EnableLANTelnet is not idempotent")
	}
}

func TestDisableLANTelnet(t *testing.T) {
	enabled, _, err := EnableLANTelnet([]byte(sampleXML), "pw-2")
	if err != nil {
		t.Fatalf("enable: %v", err)
	}
	out, changes, err := DisableLANTelnet(enabled)
	if err != nil {
		t.Fatalf("DisableLANTelnet: %v", err)
	}
	st, err := InspectTelnet(out)
	if err != nil {
		t.Fatalf("InspectTelnet: %v", err)
	}
	if st.Enabled || st.LanEnabled || st.WanEnabled {
		t.Fatalf("telnet still enabled: %+v", st)
	}
	if st.ServIPModeKnown && st.ServIPMode != 0 {
		t.Fatalf("ServIPMode = %d, want 0", st.ServIPMode)
	}
	if len(changes) == 0 {
		t.Fatal("DisableLANTelnet reported no changes")
	}
	// Idempotent on a second pass.
	again, _, err := DisableLANTelnet(out)
	if err != nil {
		t.Fatalf("second disable: %v", err)
	}
	if !bytes.Equal(out, again) {
		t.Fatal("DisableLANTelnet is not idempotent")
	}
}

func TestInspectTelnet(t *testing.T) {
	st, err := InspectTelnet([]byte(sampleXML))
	if err != nil {
		t.Fatalf("InspectTelnet: %v", err)
	}
	if !st.HasTelnetTable {
		t.Fatal("TelnetCfg table not detected")
	}
	if st.Enabled || st.LanEnabled || st.WanEnabled {
		t.Fatalf("unexpected enabled state: %+v", st)
	}
	if st.Port != 23 {
		t.Fatalf("port = %d, want 23", st.Port)
	}
	if st.Username != "root" {
		t.Fatalf("username = %q", st.Username)
	}
	if st.PasswordSet {
		t.Fatal("PasswordSet true for an empty TS_UPwd")
	}
	if !st.ServIPModeKnown || st.ServIPMode != 0 {
		t.Fatalf("ServIPMode = %d known=%v", st.ServIPMode, st.ServIPModeKnown)
	}
	if st.LANAccessible() {
		t.Fatal("LANAccessible true while disabled")
	}

	enabled, _, err := EnableLANTelnet([]byte(sampleXML), "abc")
	if err != nil {
		t.Fatalf("enable: %v", err)
	}
	st2, err := InspectTelnet(enabled)
	if err != nil {
		t.Fatalf("InspectTelnet(enabled): %v", err)
	}
	if !st2.LANAccessible() {
		t.Fatalf("expected LAN-accessible telnet, got %+v", st2)
	}
	if st2.ServIPMode != 1 {
		t.Fatalf("ServIPMode = %d, want 1", st2.ServIPMode)
	}
	if !st2.PasswordSet {
		t.Fatal("PasswordSet false after enable")
	}
}

func TestInspectTelnetWanEnabledBlocksLANAccess(t *testing.T) {
	doc := strings.Replace(sampleXML, `<DM name="TS_Enable" val="0"/>`, `<DM name="TS_Enable" val="1"/>`, 1)
	doc = strings.Replace(doc, `<DM name="Lan_Enable" val="0"/>`, `<DM name="Lan_Enable" val="1"/>`, 1)
	doc = strings.Replace(doc, `<DM name="Wan_Enable" val="0"/>`, `<DM name="Wan_Enable" val="1"/>`, 1)
	st, err := InspectTelnet([]byte(doc))
	if err != nil {
		t.Fatalf("InspectTelnet: %v", err)
	}
	if !st.WanEnabled {
		t.Fatal("WanEnabled not detected")
	}
	if st.LANAccessible() {
		t.Fatal("LANAccessible must be false when WAN is enabled")
	}
}

func TestEnableLANTelnetEscapesPassword(t *testing.T) {
	nasty := `a&b<c>d"e'f`
	out, _, err := EnableLANTelnet([]byte(sampleXML), nasty)
	if err != nil {
		t.Fatalf("EnableLANTelnet: %v", err)
	}
	if err := ValidateWellFormed(out); err != nil {
		t.Fatalf("escaped xml is not well-formed: %v", err)
	}
	if !strings.Contains(string(out), `val="a&amp;b&lt;c&gt;d&quot;e'f"`) {
		t.Fatalf("password was not attribute-escaped:\n%s", telnetRow(string(out)))
	}
	st, err := InspectTelnet(out)
	if err != nil {
		t.Fatalf("InspectTelnet: %v", err)
	}
	if !st.PasswordSet {
		t.Fatal("escaped password not detected")
	}
}

func TestEnableLANTelnetRejectsBadPassword(t *testing.T) {
	for _, pw := range []string{"", "has\nnewline", "has\x00nul", strings.Repeat("x", 129)} {
		if _, _, err := EnableLANTelnet([]byte(sampleXML), pw); err == nil {
			t.Errorf("EnableLANTelnet accepted password %q", pw)
		}
	}
}

func TestEnableLANTelnetRequiresTelnetTable(t *testing.T) {
	doc := `<DB><Tbl name="Other" RowCount="1"><Row No="0"><DM name="A" val="0"/></Row></Tbl></DB>`
	if _, _, err := EnableLANTelnet([]byte(doc), "pw"); err == nil {
		t.Fatal("EnableLANTelnet accepted a config without TelnetCfg")
	} else if !strings.Contains(err.Error(), "TelnetCfg") {
		t.Fatalf("error does not mention TelnetCfg: %v", err)
	}
}

func TestEnableLANTelnetRejectsMalformedXML(t *testing.T) {
	bad := []byte(`<DB><Tbl name="TelnetCfg"><Row No="0"><DM name="TS_Enable" val="0"/></Row></DB>`)
	if _, _, err := EnableLANTelnet(bad, "pw"); err == nil {
		t.Fatal("EnableLANTelnet accepted malformed xml")
	}
}

func TestEnableLANTelnetAppendsMissingFields(t *testing.T) {
	doc := `<DB>
<Tbl name="TelnetCfg" RowCount="1">
<Row No="0">
<DM name="TS_Enable" val="0"/>
</Row>
</Tbl>
</DB>
`
	out, _, err := EnableLANTelnet([]byte(doc), "pw-3")
	if err != nil {
		t.Fatalf("EnableLANTelnet: %v", err)
	}
	if err := ValidateWellFormed(out); err != nil {
		t.Fatalf("appended fields broke well-formedness: %v", err)
	}
	text := string(out)
	for _, want := range []string{"Lan_Enable", "Wan_Enable", "TS_Port", "TS_UName", "TS_UPwd"} {
		if !strings.Contains(text, `name="`+want+`"`) {
			t.Errorf("missing appended field %s:\n%s", want, text)
		}
	}
	// Appended fields must stay inside the row.
	rowStart := strings.Index(text, "<Row")
	rowEnd := strings.Index(text, "</Row>")
	if strings.LastIndex(text, `<DM name="TS_UPwd"`) > rowEnd {
		t.Fatalf("appended field landed outside the row:\n%s", text)
	}
	if rowStart < 0 || rowEnd < 0 {
		t.Fatalf("unexpected row layout:\n%s", text)
	}
}

func TestPatchSurvivesContainerRoundTrip(t *testing.T) {
	c, _ := loadFixture(t)
	edited, _, err := EnableLANTelnet(c.XML, "round-trip-pw")
	if err != nil {
		t.Fatalf("EnableLANTelnet: %v", err)
	}
	blob, err := VerifyRoundTripAfterEdit(c, edited)
	if err != nil {
		t.Fatalf("VerifyRoundTripAfterEdit: %v", err)
	}
	back, err := Decode(blob, KeyPair{Key: c.Key, IV: c.IV})
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}
	st, err := InspectTelnet(back.XML)
	if err != nil {
		t.Fatalf("InspectTelnet: %v", err)
	}
	if !st.LANAccessible() {
		t.Fatalf("patched config is not LAN-accessible after a round trip: %+v", st)
	}
}

func TestValidateWellFormed(t *testing.T) {
	if err := ValidateWellFormed([]byte(`<DB/>`)); err != nil {
		t.Fatalf("simple document rejected: %v", err)
	}
	if err := ValidateWellFormed(nil); err == nil {
		t.Fatal("empty document accepted")
	}
	if err := ValidateWellFormed([]byte(`<a><b></a>`)); err == nil {
		t.Fatal("mismatched tags accepted")
	}
	if err := ValidateWellFormed([]byte(`not xml at all`)); err == nil {
		t.Fatal("plain text accepted")
	}
}

func TestExtractTelnetCredentialsProfile(t *testing.T) {
	prof := DefaultProfiles()[0]

	t.Run("enabled_lan_telnet_returns_user_and_password", func(t *testing.T) {
		nasty := `N3w&Pass<1>"ok`
		enabled, _, err := EnableLANTelnetProfile([]byte(sampleXML), nasty, prof)
		if err != nil {
			t.Fatalf("EnableLANTelnetProfile: %v", err)
		}
		user, pw, ok := ExtractTelnetCredentialsProfile(enabled, prof)
		if !ok || user != "root" || pw != nasty {
			t.Fatalf("got (%q, %q, %v), want (%q, %q, true)", user, pw, ok, "root", nasty)
		}
	})

	t.Run("empty_username_defaults_to_root", func(t *testing.T) {
		doc := `<DB>
<Tbl name="TelnetCfg" RowCount="1">
<Row No="0">
<DM name="TS_Enable" val="1"/>
<DM name="Lan_Enable" val="1"/>
<DM name="Wan_Enable" val="0"/>
<DM name="TS_UName" val=""/>
<DM name="TS_UPwd" val="secret-pw-1"/>
</Row>
</Tbl>
</DB>`
		user, pw, ok := ExtractTelnetCredentialsProfile([]byte(doc), prof)
		if !ok || user != "root" || pw != "secret-pw-1" {
			t.Fatalf("got (%q, %q, %v), want (root, secret-pw-1, true)", user, pw, ok)
		}
	})

	t.Run("custom_username_and_profile_table", func(t *testing.T) {
		doc := `<DB>
<Tbl name="CustomTelnet" RowCount="1">
<Row No="0">
<DM name="TS_Enable" val="1"/>
<DM name="Lan_Enable" val="1"/>
<DM name="TS_UName" val="admin"/>
<DM name="TS_UPwd" val="pw-custom"/>
</Row>
</Tbl>
</DB>`
		customProf := DeviceProfile{ID: "custom", TelnetTable: "CustomTelnet"}
		user, pw, ok := ExtractTelnetCredentialsProfile([]byte(doc), customProf)
		if !ok || user != "admin" || pw != "pw-custom" {
			t.Fatalf("got (%q, %q, %v), want (admin, pw-custom, true)", user, pw, ok)
		}
	})

	t.Run("disabled_wan_enabled_or_empty_password_returns_false", func(t *testing.T) {
		cases := map[string]string{
			"ts_disabled":    `<DB><Tbl name="TelnetCfg"><Row No="0"><DM name="TS_Enable" val="0"/><DM name="Lan_Enable" val="1"/><DM name="Wan_Enable" val="0"/><DM name="TS_UName" val="root"/><DM name="TS_UPwd" val="pw"/></Row></Tbl></DB>`,
			"lan_disabled":   `<DB><Tbl name="TelnetCfg"><Row No="0"><DM name="TS_Enable" val="1"/><DM name="Lan_Enable" val="0"/><DM name="Wan_Enable" val="0"/><DM name="TS_UName" val="root"/><DM name="TS_UPwd" val="pw"/></Row></Tbl></DB>`,
			"wan_enabled":    `<DB><Tbl name="TelnetCfg"><Row No="0"><DM name="TS_Enable" val="1"/><DM name="Lan_Enable" val="1"/><DM name="Wan_Enable" val="1"/><DM name="TS_UName" val="root"/><DM name="TS_UPwd" val="pw"/></Row></Tbl></DB>`,
			"empty_password": `<DB><Tbl name="TelnetCfg"><Row No="0"><DM name="TS_Enable" val="1"/><DM name="Lan_Enable" val="1"/><DM name="Wan_Enable" val="0"/><DM name="TS_UName" val="root"/><DM name="TS_UPwd" val=""/></Row></Tbl></DB>`,
			"missing_table":  `<DB><Tbl name="Other"><Row No="0"><DM name="A" val="1"/></Row></Tbl></DB>`,
			"malformed_xml":  `<DB><Tbl name="TelnetCfg"><Row No="0"></DB>`,
		}
		for name, doc := range cases {
			user, pw, ok := ExtractTelnetCredentialsProfile([]byte(doc), prof)
			if ok || user != "" || pw != "" {
				t.Errorf("%s: got (%q, %q, %v), want (\"\", \"\", false)", name, user, pw, ok)
			}
		}
	})
}
