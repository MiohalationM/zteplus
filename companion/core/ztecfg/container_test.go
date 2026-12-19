package ztecfg

import (
	"bytes"
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func loadFixture(t *testing.T) (*Container, []byte) {
	t.Helper()
	blob, err := os.ReadFile(filepath.Join("testdata", "stock-fixture.bin"))
	if err != nil {
		t.Fatalf("read fixture: %v", err)
	}
	c, err := DecodeAuto(blob)
	if err != nil {
		t.Fatalf("decode fixture: %v", err)
	}
	return c, blob
}

func TestDecodeRealFixtureShape(t *testing.T) {
	c, blob := loadFixture(t)

	if c.Key != "SR7110Key80718010" || c.IV != "SR7110Iv80718010" {
		t.Fatalf("unexpected key discovery: %q/%q", c.Key, c.IV)
	}
	if c.ChunkSize != 65536 {
		t.Fatalf("chunk size = %d, want 65536", c.ChunkSize)
	}
	if len(blob) != OuterHeaderLen+int(binary.BigEndian.Uint32(blob[64:68])) {
		t.Fatalf("outer header size fields disagree with len(blob)")
	}
	if !bytes.HasPrefix(c.XML, []byte("<DB>")) {
		t.Fatalf("xml does not start with <DB>: %q", c.XML[:8])
	}
	wantXML, err := os.ReadFile(filepath.Join("testdata", "stock-fixture.xml"))
	if err != nil {
		t.Fatalf("read fixture xml: %v", err)
	}
	if !bytes.Equal(c.XML, wantXML) {
		t.Fatalf("decoded xml differs from testdata/stock-fixture.xml")
	}
}

func TestEncodeLikeUnchangedIsByteIdentical(t *testing.T) {
	c, blob := loadFixture(t)
	rebuilt, err := EncodeLike(c, c.XML)
	if err != nil {
		t.Fatalf("EncodeLike: %v", err)
	}
	if !bytes.Equal(rebuilt, blob) {
		t.Fatalf("unchanged re-encode is not byte identical (%d vs %d bytes)", len(rebuilt), len(blob))
	}
}

func TestRoundTripVerify(t *testing.T) {
	_, blob := loadFixture(t)
	kp, err := DiscoverKey(blob)
	if err != nil {
		t.Fatalf("DiscoverKey: %v", err)
	}
	if err := RoundTripVerify(blob, kp); err != nil {
		t.Fatalf("RoundTripVerify: %v", err)
	}
}

func TestEncodeProducesDecodableContainer(t *testing.T) {
	c, _ := loadFixture(t)
	kp := KeyPair{Key: c.Key, IV: c.IV}
	fresh, err := Encode(c.XML, kp, c.ChunkSize)
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}
	back, err := Decode(fresh, kp)
	if err != nil {
		t.Fatalf("Decode(fresh): %v", err)
	}
	if !bytes.Equal(back.XML, c.XML) {
		t.Fatalf("fresh encode does not round-trip")
	}
	if back.ChunkSize != c.ChunkSize {
		t.Fatalf("chunk size drifted: %d vs %d", back.ChunkSize, c.ChunkSize)
	}
}

func TestEncodeLikeEditedKeepsUnchangedChunksByteIdentical(t *testing.T) {
	c, _ := loadFixture(t)
	edited := bytes.Replace(c.XML, []byte(`name="TS_Enable" val="0"`), []byte(`name="TS_Enable" val="1"`), 1)
	if bytes.Equal(edited, c.XML) {
		t.Fatalf("fixture does not contain the expected TS_Enable field")
	}
	blob, err := VerifyRoundTripAfterEdit(c, edited)
	if err != nil {
		t.Fatalf("VerifyRoundTripAfterEdit: %v", err)
	}
	back, err := Decode(blob, KeyPair{Key: c.Key, IV: c.IV})
	if err != nil {
		t.Fatalf("decode edited: %v", err)
	}
	if !bytes.Equal(back.XML, edited) {
		t.Fatalf("edited xml did not round-trip")
	}
	// Every chunk except the one holding the edit must be the original bytes.
	changed := 0
	for i := range c.frames {
		if !bytes.Equal(c.frames[i], back.frames[i]) {
			changed++
		}
	}
	if changed > 2 {
		t.Fatalf("%d compressed chunks changed for a single-field edit, expected <= 2", changed)
	}
	// The edited blob must not be larger than a full re-encode (proves reuse).
	full, err := Encode(edited, KeyPair{Key: c.Key, IV: c.IV}, c.ChunkSize)
	if err != nil {
		t.Fatalf("Encode(edited): %v", err)
	}
	if len(blob) > len(full) {
		t.Fatalf("EncodeLike result (%d) larger than full re-encode (%d)", len(blob), len(full))
	}
}

func TestDiscoverKeyRejectsWrongKey(t *testing.T) {
	_, blob := loadFixture(t)
	broken := append([]byte(nil), blob...)
	for i := OuterHeaderLen; i < OuterHeaderLen+16; i++ {
		broken[i] ^= 0xff
	}
	if _, err := DiscoverKey(broken); err == nil {
		t.Fatalf("DiscoverKey accepted a corrupted container")
	}
}

func TestRejectCorruptContainers(t *testing.T) {
	_, blob := loadFixture(t)

	cases := map[string][]byte{
		"empty":                {},
		"tiny":                 blob[:40],
		"bad magic":            func() []byte { b := append([]byte(nil), blob...); b[3] = 0x09; return b }(),
		"bad type":             func() []byte { b := append([]byte(nil), blob...); b[7] = 0x05; return b }(),
		"truncated ciphertext": append([]byte(nil), blob[:len(blob)-16]...),
		"trailing bytes":       append(append([]byte(nil), blob...), 0, 0, 0, 0),
		"unaligned cipher": func() []byte {
			b := append([]byte(nil), blob...)
			binary.BigEndian.PutUint32(b[64:68], uint32(len(blob)-OuterHeaderLen-3))
			return b
		}(),
		"nonzero more": func() []byte { b := append([]byte(nil), blob...); b[71] = 1; return b }(),
		"huge plain size": func() []byte {
			b := append([]byte(nil), blob...)
			binary.BigEndian.PutUint32(b[60:64], 0xfffffff0)
			return b
		}(),
	}
	for name, in := range cases {
		if _, err := DecodeAuto(in); err == nil {
			t.Errorf("%s: DecodeAuto accepted a corrupt container", name)
		}
	}
}

func TestRejectInnerHeaderTampering(t *testing.T) {
	c, blob := loadFixture(t)
	kp := KeyPair{Key: c.Key, IV: c.IV}

	plain, err := decryptPlain(blob, kp)
	if err != nil {
		t.Fatalf("decryptPlain: %v", err)
	}

	// Broken inner header crc.
	broken := append([]byte(nil), plain...)
	broken[24] ^= 0xff
	if _, err := Decode(reencrypt(t, broken, kp), kp); err == nil {
		t.Fatalf("Decode accepted a bad inner header crc")
	}

	// Payload crc mismatch.
	broken2 := append([]byte(nil), plain...)
	broken2[21] ^= 0xff
	if _, err := Decode(reencrypt(t, broken2, kp), kp); err == nil {
		t.Fatalf("Decode accepted a bad payload crc")
	}

	// Oversized declared xml size.
	broken3 := append([]byte(nil), plain...)
	binary.BigEndian.PutUint32(broken3[8:12], MaxXML+1)
	fixInnerCRC(broken3)
	if _, err := Decode(reencrypt(t, broken3, kp), kp); err == nil {
		t.Fatalf("Decode accepted an oversized declared xml size")
	}

	// Bad chunk length.
	broken4 := append([]byte(nil), plain...)
	binary.BigEndian.PutUint32(broken4[16:20], 0)
	fixInnerCRC(broken4)
	if _, err := Decode(reencrypt(t, broken4, kp), kp); err == nil {
		t.Fatalf("Decode accepted chunk size 0")
	}

	// Trailing garbage after the last chunk.
	broken5 := append(append([]byte(nil), plain...), 0, 0, 0, 0)
	if _, err := Decode(reencrypt(t, broken5, kp), kp); err == nil {
		t.Fatalf("Decode accepted trailing plaintext bytes")
	}
}

func TestRejectOversizedXMLCeiling(t *testing.T) {
	big := bytes.Repeat([]byte("A"), MaxXML+1024)
	if _, err := Encode(big, DefaultProfiles()[0].Keys[0], 65536); err == nil {
		t.Fatalf("Encode accepted xml above the 16 MiB ceiling")
	}
	if _, err := Encode([]byte("<DB/>"), DefaultProfiles()[0].Keys[0], 0); err == nil {
		t.Fatalf("Encode accepted chunk size 0")
	}
}

func TestEmptyXMLIsRejected(t *testing.T) {
	kp := DefaultProfiles()[0].Keys[0]
	if _, err := Encode(nil, kp, 65536); err == nil {
		t.Fatal("Encode accepted an empty xml document")
	}
}

func TestGoldenContainerMatchesPythonEncoder(t *testing.T) {
	// testdata/golden-chunk256.bin was produced by tools/zte_cfg.py
	// encode(xml, "SR7110Key80718010", "SR7110Iv80718010", 256). It pins the
	// AES/CBC derivation, the CRC framing and the outer header layout to the
	// Python reference implementation.
	want, err := os.ReadFile(filepath.Join("testdata", "golden-chunk256.bin"))
	if err != nil {
		t.Fatalf("read golden: %v", err)
	}
	wantXML, err := os.ReadFile(filepath.Join("testdata", "golden-chunk256.xml"))
	if err != nil {
		t.Fatalf("read golden xml: %v", err)
	}
	kp, err := DiscoverKey(want)
	if err != nil {
		t.Fatalf("DiscoverKey(golden): %v", err)
	}
	if kp.Key != "SR7110Key80718010" || kp.IV != "SR7110Iv80718010" {
		t.Fatalf("golden key = %q/%q", kp.Key, kp.IV)
	}
	c, err := Decode(want, kp)
	if err != nil {
		t.Fatalf("Decode(golden): %v", err)
	}
	if !bytes.Equal(c.XML, wantXML) {
		t.Fatalf("golden xml mismatch: got %d bytes want %d", len(c.XML), len(wantXML))
	}
	if c.ChunkSize != 256 {
		t.Fatalf("golden chunk size = %d, want 256", c.ChunkSize)
	}
	again, err := EncodeLike(c, c.XML)
	if err != nil {
		t.Fatalf("EncodeLike(golden): %v", err)
	}
	if !bytes.Equal(again, want) {
		t.Fatalf("golden container is not byte-identical after EncodeLike")
	}
	if err := RoundTripVerify(want, kp); err != nil {
		t.Fatalf("RoundTripVerify(golden): %v", err)
	}
	if binary.BigEndian.Uint32(want[0:4]) != Magic || binary.BigEndian.Uint32(want[4:8]) != Type4 {
		t.Fatal("golden outer header magic/type mismatch")
	}
	if binary.BigEndian.Uint32(want[68:72]) != 0 {
		t.Fatal("golden `more` word is not zero")
	}
}

func TestProfileRegistry(t *testing.T) {
	profiles := DefaultProfiles()
	if len(profiles) == 0 {
		t.Fatal("no default profiles")
	}
	first := profiles[0]
	if first.ID != "be5100" {
		t.Fatalf("primary profile id = %q", first.ID)
	}
	if first.TelnetTableName() != "TelnetCfg" || first.PortControlTableName() != "PortControl" {
		t.Fatalf("unexpected default table names: %q/%q", first.TelnetTableName(), first.PortControlTableName())
	}
	if _, ok := ProfileByID("be5100"); !ok {
		t.Fatal("ProfileByID(be5100) failed")
	}
	if _, ok := ProfileByID("nope"); ok {
		t.Fatal("ProfileByID accepted an unknown id")
	}
	if err := RegisterProfile(DeviceProfile{ID: "be5100", Keys: first.Keys}); err == nil {
		t.Fatal("RegisterProfile accepted a duplicate id")
	}
	if err := RegisterProfile(DeviceProfile{ID: "x"}); err == nil {
		t.Fatal("RegisterProfile accepted a profile with no keys")
	}
	if ids := ProfileIDs(); len(ids) != len(profiles) {
		t.Fatalf("ProfileIDs length %d != %d", len(ids), len(profiles))
	}
	keys := CandidateKeys()
	if len(keys) < len(first.Keys) {
		t.Fatalf("CandidateKeys returned %d keys, want >= %d", len(keys), len(first.Keys))
	}
	if keys[0] != first.Keys[0] {
		t.Fatalf("CandidateKeys order drifted: %v", keys[0])
	}
	seenKeys := map[KeyPair]bool{}
	for _, kp := range keys {
		if seenKeys[kp] {
			t.Fatalf("CandidateKeys returned duplicate key pair: %+v", kp)
		}
		seenKeys[kp] = true
	}
}

func TestSR7410ProfileAndRoundTrip(t *testing.T) {
	p, ok := ProfileByID("sr7410")
	if !ok {
		t.Fatal("ProfileByID(sr7410) failed")
	}
	if p.BoardType != "SR7410" {
		t.Fatalf("sr7410 board type = %q, want SR7410", p.BoardType)
	}
	if p.FirmwareMin != "V1.0.0.7B4.8000" {
		t.Fatalf("sr7410 firmware_min = %q, want V1.0.0.7B4.8000", p.FirmwareMin)
	}
	if len(p.Keys) == 0 || p.Keys[0].Key != "SR7410Key80748010" || p.Keys[0].IV != "SR7410Iv80748010" {
		t.Fatalf("sr7410 primary key = %+v", p.Keys)
	}

	// Board / model matching.
	for _, tc := range []struct {
		model, board, wantID string
		wantOK               bool
	}{
		{"ZXSLC SR7410", "", "sr7410", true},
		{"BE7200 Pro+", "", "sr7410", true},
		{"中兴问天 BE7200 Pro+", "", "sr7410", true},
		{"", "type       : SR7410\nflag       : 1\n", "sr7410", true},
		{"ZXSLC SR7100", "", "be5100", true},
		{"BE5100", "", "be5100", true},
		{"", "SR7100", "be5100", true},
		{"Unknown Router", "", "", false},
	} {
		got, gotOK := ProfileByBoardOrModel(tc.model, tc.board)
		if gotOK != tc.wantOK || (gotOK && got.ID != tc.wantID) {
			t.Errorf("ProfileByBoardOrModel(%q, %q) = (%q, %v), want (%q, %v)",
				tc.model, tc.board, got.ID, gotOK, tc.wantID, tc.wantOK)
		}
	}

	// Key-to-profile matching (must resolve SR7410Key80748010 to sr7410, not be5100).
	for _, tc := range []struct {
		key    string
		wantID string
		wantOK bool
	}{
		{"SR7410Key80748010", "sr7410", true},
		{"SR7110Key80718010", "be5100", true},
		{"SR7100Key80748010", "be5100", true},
		{"SR7115Key80718010", "be5100", true},
		{"SR7420Key80748010", "", false},
		{"UnknownKey123", "", false},
		{"", "", false},
	} {
		got, gotOK := ProfileByKey(tc.key)
		if gotOK != tc.wantOK || (gotOK && got.ID != tc.wantID) {
			t.Errorf("ProfileByKey(%q) = (%q, %v), want (%q, %v)",
				tc.key, got.ID, gotOK, tc.wantID, tc.wantOK)
		}
	}

	// Firmware baseline checks for SR7410.
	if !FirmwareSupported("V1.0.0.7B4.8000", p.FirmwareMin) {
		t.Error("V1.0.0.7B4.8000 reported unsupported for sr7410")
	}
	if !FirmwareSupported("V1.0.0.8B4.8000", p.FirmwareMin) {
		t.Error("V1.0.0.8B4.8000 reported unsupported for sr7410")
	}
	if FirmwareSupported("V1.0.0.6B1.8000", p.FirmwareMin) {
		t.Error("V1.0.0.6B1.8000 reported supported for sr7410")
	}

	// Synthetic Type-4 container round-trip + Telnet enable/disable with SR7410 key.
	syntheticXML := []byte(`<DB>
<Tbl name="PortControl" RowCount="2">
<Row No="0">
<DM name="ServName" val="HTTP"/>
<DM name="ServIPMode" val="3"/>
</Row>
<Row No="1">
<DM name="ServName" val="TELNET"/>
<DM name="ServIPMode" val="0"/>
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
</Row>
</Tbl>
</DB>
`)
	blob, err := Encode(syntheticXML, p.Keys[0], p.DefaultChunkSize())
	if err != nil {
		t.Fatalf("Encode(sr7410): %v", err)
	}
	c, err := DecodeAuto(blob)
	if err != nil {
		t.Fatalf("DecodeAuto(sr7410): %v", err)
	}
	if c.Key != "SR7410Key80748010" || c.IV != "SR7410Iv80748010" {
		t.Fatalf("DecodeAuto discovered %s/%s, want SR7410Key80748010", c.Key, c.IV)
	}
	if err := RoundTripVerify(blob, KeyPair{Key: c.Key, IV: c.IV}); err != nil {
		t.Fatalf("RoundTripVerify(sr7410): %v", err)
	}
	edited, _, err := EnableLANTelnetProfile(c.XML, "SynTest-Pass-01", p)
	if err != nil {
		t.Fatalf("EnableLANTelnetProfile(sr7410): %v", err)
	}
	rebuilt, err := VerifyRoundTripAfterEdit(c, edited)
	if err != nil {
		t.Fatalf("VerifyRoundTripAfterEdit(sr7410): %v", err)
	}
	back, err := DecodeAuto(rebuilt)
	if err != nil {
		t.Fatalf("DecodeAuto(rebuilt sr7410): %v", err)
	}
	st, err := InspectTelnetProfile(back.XML, p)
	if err != nil {
		t.Fatalf("InspectTelnetProfile: %v", err)
	}
	if !st.Enabled || !st.LanEnabled || st.WanEnabled || !st.ServIPModeKnown || st.ServIPMode != 1 {
		t.Fatalf("unexpected enabled telnet state: %+v", st)
	}
	disabled, _, err := DisableLANTelnetProfile(back.XML, p)
	if err != nil {
		t.Fatalf("DisableLANTelnetProfile(sr7410): %v", err)
	}
	stOff, err := InspectTelnetProfile(disabled, p)
	if err != nil {
		t.Fatalf("InspectTelnetProfile(off): %v", err)
	}
	if stOff.Enabled || stOff.LanEnabled || stOff.WanEnabled || !stOff.ServIPModeKnown || stOff.ServIPMode != 0 {
		t.Fatalf("unexpected disabled telnet state: %+v", stOff)
	}
}

func TestFirmwareComparison(t *testing.T) {
	cases := []struct {
		cur, min string
		want     int
	}{
		{"V1.0.0.4B8.8000", "V1.0.0.4B8.8000", 0},
		{"V1.0.0.4B8.8001", "V1.0.0.4B8.8000", 1},
		{"V1.0.0.3B7.8000", "V1.0.0.4B8.8000", -1},
		{"V1.0.0.4B9.8000", "V1.0.0.4B8.8000", 1},
		{"V1.0.1.4B8.8000", "V1.0.0.4B8.8000", 1},
		{"v1.0.0.4b8.8000", "V1.0.0.4B8.8000", 0},
	}
	for _, tc := range cases {
		if got := CompareFirmware(tc.cur, tc.min); got != tc.want {
			t.Errorf("CompareFirmware(%q,%q) = %d, want %d", tc.cur, tc.min, got, tc.want)
		}
	}
	if !FirmwareSupported("V1.0.0.4B8.8000", "") {
		t.Error("baseline firmware reported unsupported")
	}
	if FirmwareSupported("V1.0.0.3B7.8000", "") {
		t.Error("old firmware reported supported")
	}
	if FirmwareSupported("", "") {
		t.Error("empty firmware reported supported")
	}
	if _, ok := ParseFirmware("garbage"); ok {
		t.Error("ParseFirmware accepted garbage")
	}
}

func TestErrorMessagesDoNotLeakSecrets(t *testing.T) {
	secret := "S3cr3t-Wifi-PSK!"
	xmlDoc := []byte(`<DB><Tbl name="TelnetCfg" RowCount="1"><Row No="0">` +
		`<DM name="TS_Enable" val="0"/><DM name="TS_UPwd" val="` + secret + `"/>` +
		`</Row></Tbl></DB>`)
	if _, _, err := EnableLANTelnet(xmlDoc, secret); err != nil {
		if strings.Contains(err.Error(), secret) {
			t.Fatalf("error leaked the telnet password: %v", err)
		}
	}
	st, err := InspectTelnet(xmlDoc)
	if err != nil {
		t.Fatalf("InspectTelnet: %v", err)
	}
	if !st.PasswordSet {
		t.Fatal("InspectTelnet did not report an existing password")
	}
}

// --- helpers ---------------------------------------------------------------

func decryptPlain(blob []byte, kp KeyPair) ([]byte, error) {
	plainSize, _, ciphertext, err := SplitHeader(blob)
	if err != nil {
		return nil, err
	}
	dec, _, err := newCBC(kp.Key, kp.IV)
	if err != nil {
		return nil, err
	}
	out := make([]byte, len(ciphertext))
	dec.CryptBlocks(out, ciphertext)
	return out[:plainSize], nil
}

func reencrypt(t *testing.T, plain []byte, kp KeyPair) []byte {
	t.Helper()
	padded := plain
	if pad := len(plain) % 16; pad != 0 {
		padded = append(append([]byte(nil), plain...), make([]byte, 16-pad)...)
	}
	_, enc, err := newCBC(kp.Key, kp.IV)
	if err != nil {
		t.Fatalf("newCBC: %v", err)
	}
	ciphertext := make([]byte, len(padded))
	enc.CryptBlocks(ciphertext, padded)
	out := make([]byte, OuterHeaderLen+len(ciphertext))
	binary.BigEndian.PutUint32(out[0:4], Magic)
	binary.BigEndian.PutUint32(out[4:8], Type4)
	binary.BigEndian.PutUint32(out[60:64], uint32(len(plain)))
	binary.BigEndian.PutUint32(out[64:68], uint32(len(ciphertext)))
	copy(out[OuterHeaderLen:], ciphertext)
	return out
}

func fixInnerCRC(plain []byte) {
	binary.BigEndian.PutUint32(plain[24:28], crc32Sum(plain[:24]))
}
