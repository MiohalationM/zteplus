package plugins

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"zteplus/internal/config"
)

// ---- fixtures ----

func fakeELF(t *testing.T, interp bool) []byte {
	t.Helper()
	b := make([]byte, 64+2*56)
	copy(b[0:4], []byte{0x7f, 'E', 'L', 'F'})
	b[4] = 2 // ELFCLASS64
	b[5] = 1 // LE
	b[6] = 1
	putU16(b[16:18], 2)   // ET_EXEC
	putU16(b[18:20], 183) // EM_AARCH64
	putU16(b[54:56], 56)  // phentsize
	putU16(b[56:58], 2)   // phnum
	putU64(b[32:40], 64)  // phoff
	// First PT_LOAD, second optionally PT_INTERP.
	putU32(b[64:68], 1)
	if interp {
		putU32(b[64+56:64+60], 3)
	}
	return b
}

func fakeARMv7ELF() []byte {
	b := make([]byte, 64+56)
	copy(b[0:4], []byte{0x7f, 'E', 'L', 'F'})
	b[4] = 2
	b[5] = 1
	putU16(b[16:18], 2)
	putU16(b[18:20], 40) // EM_ARM
	putU16(b[54:56], 56)
	putU16(b[56:58], 1)
	putU64(b[32:40], 64)
	putU32(b[64:68], 1)
	return b
}

func putU16(b []byte, v uint16) { b[0] = byte(v); b[1] = byte(v >> 8) }
func putU32(b []byte, v uint32) {
	b[0] = byte(v)
	b[1] = byte(v >> 8)
	b[2] = byte(v >> 16)
	b[3] = byte(v >> 24)
}
func putU64(b []byte, v uint64) {
	for i := 0; i < 8; i++ {
		b[i] = byte(v >> (8 * i))
	}
}

func shaHex(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// fakeXZ "compresses" by prefixing a magic marker; fakeDecomp returns the
// configured payload.  This keeps tests hermetic and fast.
type fakeDecomp struct{ payload []byte }

func (f fakeDecomp) Decompress(_ context.Context, _ string, w io.Writer) error {
	_, err := w.Write(f.payload)
	return err
}

type cpkOptions struct {
	Version     string
	ID          string
	FirmwareMin string
	MemoryMB    int
	Ports       []PortSpec
	Binary      []byte
	BinaryHash  string // override (for mismatch tests)
	Schema      []byte
	Manifest    []byte // override raw manifest
	Sign        bool
	PrivateKey  ed25519.PrivateKey
	ExtraMember string
}

func buildCPK(t *testing.T, dir string, o cpkOptions) string {
	t.Helper()
	if o.ID == "" {
		o.ID = "test-plugin"
	}
	if o.FirmwareMin == "" {
		o.FirmwareMin = "V1.0.0.4B8.8000"
	}
	if o.Binary == nil {
		o.Binary = fakeELF(t, false)
	}
	if o.Schema == nil {
		o.Schema = []byte(`{"version":1,"fields":[{"key":"port","label":"Port","type":"number","min":1,"max":65535,"default":8080}]}`)
	}
	payload := []byte("XZFAKE" + string(o.Binary))
	manifest := Manifest{
		ID: o.ID, Name: "Test Plugin", Version: "1.0.0",
		FirmwareMin: o.FirmwareMin, Arch: "aarch64", MemoryMB: o.MemoryMB,
		Entry: "bin", BinarySHA256: shaHex(o.Binary), Ports: o.Ports,
	}
	if o.Version != "" {
		manifest.Version = o.Version
	}
	hash := manifest.BinarySHA256
	if o.BinaryHash != "" {
		manifest.BinarySHA256 = o.BinaryHash
		hash = o.BinaryHash
	}
	_ = hash
	rawManifest, _ := json.Marshal(manifest)
	if o.Manifest != nil {
		rawManifest = o.Manifest
	}
	var sig []byte
	if o.Sign {
		msg := CanonicalSigningPayload(rawManifest, o.Schema, payload)
		sig = ed25519.Sign(o.PrivateKey, msg)
	}
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	write := func(name string, data []byte) {
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o600, Size: int64(len(data)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(data); err != nil {
			t.Fatal(err)
		}
	}
	write(FileManifest, rawManifest)
	write(FileUISchema, o.Schema)
	write(FilePayload, payload)
	if len(sig) > 0 {
		write(FileSignature, sig)
	}
	if o.ExtraMember != "" {
		write(o.ExtraMember, []byte("x"))
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, o.ID+".cpk")
	if err := os.WriteFile(p, buf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func newManager(t *testing.T, o Options) *Manager {
	t.Helper()
	dir := t.TempDir()
	if o.Config.Dir == "" {
		o.Config.Dir = filepath.Join(dir, "plugins")
	}
	if o.Config.ConfigDir == "" {
		o.Config.ConfigDir = filepath.Join(dir, "plugin-config")
	}
	if o.Config.FlashFloorBytes == 0 {
		o.Config.FlashFloorBytes = config.DefaultFlashFloorBytes
	}
	if o.Config.MemoryCapMB == 0 {
		o.Config.MemoryCapMB = 64
	}
	if o.Config.CurrentFirmware == "" {
		o.Config.CurrentFirmware = "V1.0.0.4B8.8000"
	}
	if err := os.MkdirAll(o.Config.Dir, 0o755); err != nil {
		t.Fatal(err)
	}
	m, err := NewManager(o)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func install(t *testing.T, m *Manager, path string, bin []byte) (Installed, error) {
	t.Helper()
	m.decomp = fakeDecomp{payload: bin}
	return m.Install(context.Background(), path)
}

// ---- gates ----

func TestInstallAllGatesPass(t *testing.T) {
	m := newManager(t, Options{})
	bin := fakeELF(t, false)
	cpk := buildCPK(t, t.TempDir(), cpkOptions{Binary: bin, MemoryMB: 8, Ports: []PortSpec{{Port: 7000, Proto: "tcp"}}})
	rec, err := install(t, m, cpk, bin)
	if err != nil {
		t.Fatalf("install: %v", err)
	}
	if rec.ID != "test-plugin" || !rec.Enabled || !rec.Signed == false {
		t.Fatalf("record=%+v", rec)
	}
	if _, err := os.Stat(filepath.Join(m.pluginDir("test-plugin"), "bin")); err != nil {
		t.Fatalf("binary not installed: %v", err)
	}
	cfg, err := m.GetConfig("test-plugin")
	if err != nil {
		t.Fatal(err)
	}
	if cfg["port"] != float64(8080) {
		t.Fatalf("default config=%v", cfg)
	}
	// Persistence round trip.
	m2, err := NewManager(Options{Config: m.cfg, Decompressor: fakeDecomp{}})
	if err != nil {
		t.Fatal(err)
	}
	if len(m2.List()) != 1 {
		t.Fatalf("registry not persisted: %v", m2.List())
	}
}

func TestGateArchRejectsDynamicBinary(t *testing.T) {
	m := newManager(t, Options{})
	bin := fakeELF(t, true) // PT_INTERP present
	cpk := buildCPK(t, t.TempDir(), cpkOptions{Binary: bin})
	_, err := install(t, m, cpk, bin)
	assertGate(t, err, GateArch, "PT_INTERP")
	if len(m.List()) != 0 {
		t.Fatal("rejected plugin was installed")
	}
}

func TestGateArchRejectsWrongMachine(t *testing.T) {
	m := newManager(t, Options{})
	bin := fakeARMv7ELF()
	cpk := buildCPK(t, t.TempDir(), cpkOptions{Binary: bin})
	_, err := install(t, m, cpk, bin)
	assertGate(t, err, GateArch, "AArch64")
}

func TestGateArchRejectsOldFirmware(t *testing.T) {
	m := newManager(t, Options{})
	bin := fakeELF(t, false)
	cpk := buildCPK(t, t.TempDir(), cpkOptions{Binary: bin, FirmwareMin: "V1.0.0.4C1.8000"})
	_, err := install(t, m, cpk, bin)
	assertGate(t, err, GateArch, "older than required")
}

func TestGateSpaceFloor(t *testing.T) {
	m := newManager(t, Options{})
	// A 1 PiB floor can never be satisfied, proving the gate is enforced.
	m.cfg.FlashFloorBytes = 1 << 50
	bin := fakeELF(t, false)
	cpk := buildCPK(t, t.TempDir(), cpkOptions{Binary: bin})
	_, err := install(t, m, cpk, bin)
	assertGate(t, err, GateSpace, "floor")
	if _, err := os.Stat(filepath.Join(m.cfg.Dir, "test-plugin")); !os.IsNotExist(err) {
		t.Fatal("plugin dir left behind after space gate failure")
	}
}

func TestGateMemoryCap(t *testing.T) {
	m := newManager(t, Options{})
	m.cfg.MemoryCapMB = 16
	bin := fakeELF(t, false)
	cpk := buildCPK(t, t.TempDir(), cpkOptions{Binary: bin, MemoryMB: 20})
	_, err := install(t, m, cpk, bin)
	assertGate(t, err, GateMemory, "cap 16 MiB")
}

func TestGateMemoryCountsEnabledPlugins(t *testing.T) {
	m := newManager(t, Options{})
	m.cfg.MemoryCapMB = 24
	bin := fakeELF(t, false)
	p1 := buildCPK(t, t.TempDir(), cpkOptions{ID: "plugin-a", Binary: bin, MemoryMB: 12})
	if _, err := install(t, m, p1, bin); err != nil {
		t.Fatal(err)
	}
	p2 := buildCPK(t, t.TempDir(), cpkOptions{ID: "plugin-b", Binary: bin, MemoryMB: 12})
	if _, err := install(t, m, p2, bin); err != nil {
		t.Fatal(err)
	}
	p3 := buildCPK(t, t.TempDir(), cpkOptions{ID: "plugin-c", Binary: bin, MemoryMB: 4})
	_, err := install(t, m, p3, bin)
	assertGate(t, err, GateMemory, "would need 28 MiB")
}

func TestGateConflictReservedPorts(t *testing.T) {
	cases := []PortSpec{
		{Port: 9099, Proto: "tcp"},
		{Port: 14554, Proto: "tcp"},
		{Port: 16363, Proto: "udp"},
		{Port: 53, Proto: "udp"},
		{Port: 1054, Proto: "tcp"},
		{Port: 7890, Proto: "tcp"},
		{Port: 8085, Proto: "tcp"},
	}
	for _, c := range cases {
		m := newManager(t, Options{})
		bin := fakeELF(t, false)
		cpk := buildCPK(t, t.TempDir(), cpkOptions{Binary: bin, Ports: []PortSpec{c}})
		_, err := install(t, m, cpk, bin)
		assertGate(t, err, GateConflict, "reserved")
	}
}

func TestGateConflictBetweenPlugins(t *testing.T) {
	m := newManager(t, Options{})
	bin := fakeELF(t, false)
	p1 := buildCPK(t, t.TempDir(), cpkOptions{ID: "plugin-a", Binary: bin, Ports: []PortSpec{{Port: 7100, Proto: "tcp"}}})
	if _, err := install(t, m, p1, bin); err != nil {
		t.Fatal(err)
	}
	p2 := buildCPK(t, t.TempDir(), cpkOptions{ID: "plugin-b", Binary: bin, Ports: []PortSpec{{Port: 7100, Proto: "tcp"}}})
	_, err := install(t, m, p2, bin)
	assertGate(t, err, GateConflict, "already used")
}

func TestGateIntegrityBinaryHashMismatch(t *testing.T) {
	m := newManager(t, Options{})
	bin := fakeELF(t, false)
	cpk := buildCPK(t, t.TempDir(), cpkOptions{Binary: bin, BinaryHash: strings.Repeat("0", 64)})
	_, err := install(t, m, cpk, bin)
	assertGate(t, err, GateIntegrity, "binary sha256 mismatch")
}

func TestGateIntegritySignatureRequired(t *testing.T) {
	m := newManager(t, Options{RequireSignature: true})
	bin := fakeELF(t, false)
	cpk := buildCPK(t, t.TempDir(), cpkOptions{Binary: bin})
	_, err := install(t, m, cpk, bin)
	assertGate(t, err, GateIntegrity, "signature required")
}

func TestGateIntegritySignedAccepted(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	key := base64.StdEncoding.EncodeToString(pub)
	m := newManager(t, Options{RequireSignature: true, TrustedKeys: []string{key}})
	bin := fakeELF(t, false)
	cpk := buildCPK(t, t.TempDir(), cpkOptions{Binary: bin, Sign: true, PrivateKey: priv})
	rec, err := install(t, m, cpk, bin)
	if err != nil {
		t.Fatalf("signed install: %v", err)
	}
	if !rec.Signed {
		t.Fatal("signed flag not recorded")
	}
}

func TestGateIntegrityBadSignature(t *testing.T) {
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	_, otherPriv, _ := ed25519.GenerateKey(rand.Reader)
	key := base64.StdEncoding.EncodeToString(pub)
	m := newManager(t, Options{RequireSignature: true, TrustedKeys: []string{key}})
	bin := fakeELF(t, false)
	cpk := buildCPK(t, t.TempDir(), cpkOptions{Binary: bin, Sign: true, PrivateKey: otherPriv})
	_, err := install(t, m, cpk, bin)
	assertGate(t, err, GateIntegrity, "signature verification failed")
}

func TestArchiveRejectsUnexpectedAndTraversalMembers(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"extra.txt", "../evil.sh", "sub/dir"} {
		m := newManager(t, Options{})
		bin := fakeELF(t, false)
		cpk := buildCPK(t, dir, cpkOptions{Binary: bin, ExtraMember: name})
		_, err := m.Install(context.Background(), cpk)
		if err == nil {
			t.Fatalf("member %q accepted", name)
		}
	}
}

func TestArchiveRejectsOversizeManifest(t *testing.T) {
	dir := t.TempDir()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	big := bytes.Repeat([]byte("a"), maxManifest+1)
	_ = tw.WriteHeader(&tar.Header{Name: FileManifest, Mode: 0o600, Size: int64(len(big)), Typeflag: tar.TypeReg})
	_, _ = tw.Write(big)
	_ = tw.Close()
	_ = gz.Close()
	p := filepath.Join(dir, "big.cpk")
	_ = os.WriteFile(p, buf.Bytes(), 0o644)
	if _, err := ParseArchive(p, dir); err == nil {
		t.Fatal("oversize manifest accepted")
	}
}

func TestInstallRejectsDuplicateID(t *testing.T) {
	m := newManager(t, Options{})
	bin := fakeELF(t, false)
	p := buildCPK(t, t.TempDir(), cpkOptions{Binary: bin})
	if _, err := install(t, m, p, bin); err != nil {
		t.Fatal(err)
	}
	_, err := install(t, m, p, bin)
	assertGate(t, err, GateConflict, "already installed")
}

func TestUninstallLeavesZeroResidue(t *testing.T) {
	m := newManager(t, Options{})
	bin := fakeELF(t, false)
	p := buildCPK(t, t.TempDir(), cpkOptions{Binary: bin})
	if _, err := install(t, m, p, bin); err != nil {
		t.Fatal(err)
	}
	if err := m.Uninstall(context.Background(), "test-plugin"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(m.pluginDir("test-plugin")); !os.IsNotExist(err) {
		t.Fatal("plugin dir residue")
	}
	if _, err := os.Stat(m.configPath("test-plugin")); !os.IsNotExist(err) {
		t.Fatal("config residue")
	}
	if len(m.List()) != 0 {
		t.Fatal("registry residue")
	}
	m2, err := NewManager(Options{Config: m.cfg, Decompressor: fakeDecomp{}})
	if err != nil {
		t.Fatal(err)
	}
	if len(m2.List()) != 0 {
		t.Fatal("registry persisted residue")
	}
}

func TestConfigValidationAgainstUISchema(t *testing.T) {
	m := newManager(t, Options{})
	bin := fakeELF(t, false)
	p := buildCPK(t, t.TempDir(), cpkOptions{Binary: bin})
	if _, err := install(t, m, p, bin); err != nil {
		t.Fatal(err)
	}
	// Unknown key rejected.
	if _, err := m.PutConfig("test-plugin", map[string]any{"nope": 1}); err == nil {
		t.Fatal("unknown key accepted")
	}
	// Out of range rejected.
	if _, err := m.PutConfig("test-plugin", map[string]any{"port": 70000}); err == nil {
		t.Fatal("out-of-range number accepted")
	}
	got, err := m.PutConfig("test-plugin", map[string]any{"port": 8123})
	if err != nil {
		t.Fatal(err)
	}
	if got["port"] != float64(8123) {
		t.Fatalf("config=%v", got)
	}
	reloaded, err := m.GetConfig("test-plugin")
	if err != nil || reloaded["port"] != float64(8123) {
		t.Fatalf("persist=%v err=%v", reloaded, err)
	}
}

func TestSetEnabledMemoryGate(t *testing.T) {
	m := newManager(t, Options{})
	m.cfg.MemoryCapMB = 10
	bin := fakeELF(t, false)
	p := buildCPK(t, t.TempDir(), cpkOptions{Binary: bin, MemoryMB: 8})
	if _, err := install(t, m, p, bin); err != nil {
		t.Fatal(err)
	}
	if err := m.SetEnabled("test-plugin", false); err != nil {
		t.Fatal(err)
	}
	if err := m.SetEnabled("test-plugin", true); err != nil {
		t.Fatalf("re-enable within cap: %v", err)
	}
	if err := m.SetEnabled("missing", true); err == nil {
		t.Fatal("unknown id accepted")
	}
}

func TestFirmwareComparison(t *testing.T) {
	cases := []struct {
		cur, min string
		want     int
	}{
		{"V1.0.0.4B8.8000", "V1.0.0.4B8.8000", 0},
		{"V1.0.0.4B9.8000", "V1.0.0.4B8.8000", 1},
		{"V1.0.0.4B7.8000", "V1.0.0.4B8.8000", -1},
		{"V1.0.0.4A9.8000", "V1.0.0.4B8.8000", -1},
		{"V1.0.0.5A1.8000", "V1.0.0.4B8.8000", 1},
	}
	for _, c := range cases {
		if got := CompareFirmware(c.cur, c.min); got != c.want {
			t.Fatalf("CompareFirmware(%s,%s)=%d want %d", c.cur, c.min, got, c.want)
		}
	}
}

func TestUISchemaRejectsBadDefinitions(t *testing.T) {
	bad := [][]byte{
		[]byte(`{"version":2,"fields":[]}`),
		[]byte(`{"version":1,"fields":[]}`),
		[]byte(`{"version":1,"fields":[{"key":"Bad Key","label":"x","type":"text"}]}`),
		[]byte(`{"version":1,"fields":[{"key":"a","label":"x","type":"slider"}]}`),
		[]byte(`{"version":1,"fields":[{"key":"a","label":"x","type":"select"}]}`),
		[]byte(`{"version":1,"fields":[{"key":"a","label":"x","type":"number","min":10,"max":1}]}`),
		[]byte(`{"version":1,"fields":[{"key":"a","label":"x","type":"text","pattern":"["}]}`),
	}
	for i, b := range bad {
		if _, err := ParseUISchema(b); err == nil {
			t.Fatalf("case %d accepted", i)
		}
	}
}

func TestInspectELFRejectsGarbage(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "x")
	_ = os.WriteFile(p, []byte("not an elf"), 0o644)
	f, _ := os.Open(p)
	defer f.Close()
	if _, err := InspectELF(f, 10); err == nil {
		t.Fatal("garbage accepted")
	}
}

func TestLimitWriterStopsBomb(t *testing.T) {
	m := newManager(t, Options{})
	bin := bytes.Repeat([]byte{0}, maxBinarySize+1024)
	p := buildCPK(t, t.TempDir(), cpkOptions{Binary: fakeELF(t, false)})
	_, err := install(t, m, p, bin)
	assertGate(t, err, GateIntegrity, "exceeds")
}

func assertGate(t *testing.T, err error, gate, contains string) {
	t.Helper()
	if err == nil {
		t.Fatalf("expected gate %s failure", gate)
	}
	ge, ok := err.(*GateError)
	if !ok {
		t.Fatalf("expected GateError, got %T: %v", err, err)
	}
	if ge.Gate != gate {
		t.Fatalf("gate=%s want %s (%v)", ge.Gate, gate, err)
	}
	if contains != "" && !strings.Contains(ge.Detail, contains) {
		t.Fatalf("detail=%q missing %q", ge.Detail, contains)
	}
}

var _ = exec.Command

func TestUpgradePreservesSettingsAndRechecksPackage(t *testing.T) {
	bin := fakeELF(t, false)
	m := newManager(t, Options{Decompressor: fakeDecomp{payload: bin}})
	dir := t.TempDir()
	o := cpkOptions{MemoryMB: 40, Ports: []PortSpec{{Proto: "tcp", Port: 21000}}, Schema: []byte(`{"version":1,"fields":[{"key":"key","label":"Token","type":"password"}]}`)}
	first := buildCPK(t, dir, o)
	ctx := t.Context()
	preview, err := m.Package(ctx, first, PackageRequest{Preview: true})
	if err != nil || len(m.List()) != 0 || preview.FlashBytes <= 0 || preview.Config != nil {
		t.Fatal(preview, err)
	}
	rec, err := m.Install(ctx, first)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = m.PutConfig(rec.ID, map[string]any{"key": "private"}); err != nil {
		t.Fatal(err)
	}
	o.Version = "1.1.0"
	next := buildCPK(t, dir, o)
	info, err := m.Package(ctx, next, PackageRequest{Preview: true})
	if err != nil || info.PreviousVersion != rec.Version || info.PreviousSHA != rec.PackageSHA256 || info.Config != nil {
		t.Fatal(info, err)
	}
	req := PackageRequest{ID: rec.ID, Expected: rec.PackageSHA256, Previous: rec.PackageSHA256}
	if _, err = m.Package(ctx, next, req); err == nil {
		t.Fatal("different file accepted")
	}
	req.Expected = info.PackageSHA256
	if err = m.SetEnabled(rec.ID, false); err != nil {
		t.Fatal(err)
	}
	updated, err := m.Package(ctx, next, req)
	if err != nil || updated.Version != "1.1.0" || updated.Enabled || updated.Config["key"] != "" || len(m.List()) != 1 {
		t.Fatal(updated, err)
	}
	if _, err = m.Package(ctx, next, req); err == nil {
		t.Fatal("stale preview accepted")
	}
	stored, err := m.readConfig(rec.ID)
	if err != nil || stored["key"] != "private" {
		t.Fatal("lost secret", err)
	}
	o.Version = "1.2.0"
	o.Schema = []byte(`{"version":1,"fields":[{"key":"key","type":"text","label":"Token"}]}`)
	if _, err = m.Package(ctx, buildCPK(t, dir, o), PackageRequest{Preview: true}); err == nil {
		t.Fatal("allowed secret demotion")
	}
}
func TestUpgradeRestoresRunningPluginOnStartError(t *testing.T) {
	if _, err := os.Stat("/bin/sh"); err != nil {
		t.Skip("requires shell for test process")
	}
	bin := fakeELF(t, false)
	m := newManager(t, Options{RuntimeDir: t.TempDir(), Decompressor: fakeDecomp{payload: bin}})
	ctx := t.Context()
	first, err := m.Install(ctx, buildCPK(t, t.TempDir(), cpkOptions{MemoryMB: 5}))
	if err != nil {
		t.Fatal(err)
	}
	// The fixture is a manifest-valid ELF, but not a runnable program. The
	// replacement must fail to start and restore the original test process.
	if err = os.WriteFile(filepath.Join(m.pluginDir(first.ID), "bin"), []byte("#!/bin/sh\nexec sleep 60\n"), 0700); err != nil {
		t.Fatal(err)
	}
	if err = m.Start(ctx, first.ID); err != nil {
		t.Fatal(err)
	}
	defer m.StopAll(context.Background())
	second := buildCPK(t, t.TempDir(), cpkOptions{MemoryMB: 6, Version: "2.0.0"})
	info, err := m.Package(ctx, second, PackageRequest{Preview: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = m.Package(ctx, second, PackageRequest{ID: first.ID, Expected: info.PackageSHA256, Previous: info.PreviousSHA}); err == nil {
		t.Fatal("broken update accepted")
	}
	restored, _ := m.Get(first.ID)
	if !restored.Running || restored.Version != first.Version {
		t.Fatal("failed to restart previous plugin", err)
	}
}
