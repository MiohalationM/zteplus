// Package plugins implements the .cpk plugin engine: archive parsing, five
// install gates (architecture/ELF, space, memory, conflicts, integrity/
// signature), tracked zero-residue uninstall and lifecycle management.
package plugins

import (
	"archive/tar"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// Archive member names are fixed by the .cpk specification.
const (
	FileManifest  = "manifest.json"
	FileUISchema  = "ui-schema.json"
	FilePayload   = "payload.xz"
	FileSignature = "signature.sig"

	maxManifest = 64 << 10
	maxUISchema = 128 << 10
	maxPayload  = 16 << 20
	maxSig      = 4 << 10
	maxArchive  = 20 << 20
	maxCPKGz    = 16 << 20
)

// PortSpec declares a TCP/UDP port used by a plugin.
type PortSpec struct {
	Port    int    `json:"port"`
	Proto   string `json:"proto"` // tcp | udp
	Purpose string `json:"purpose,omitempty"`
}

// Manifest is manifest.json.
type Manifest struct {
	ID                   string         `json:"id"`
	Name                 string         `json:"name"`
	Version              string         `json:"version"`
	Description          string         `json:"description,omitempty"`
	Author               string         `json:"author,omitempty"`
	License              string         `json:"license,omitempty"`
	FirmwareMin          string         `json:"firmware_min"`
	Arch                 string         `json:"arch"`
	MemoryMB             int            `json:"memory_mb"`
	MinRAMMB             int            `json:"min_ram_mb,omitempty"`
	RequiresCapabilities []string       `json:"requires_capabilities,omitempty"`
	Entry                string         `json:"entry"`
	Args                 []string       `json:"args,omitempty"`
	Ports                []PortSpec     `json:"ports,omitempty"`
	Conflicts            []string       `json:"conflicts,omitempty"`
	Requires             []string       `json:"requires,omitempty"`
	Provides             []string       `json:"provides,omitempty"`
	Autostart            bool           `json:"autostart"`
	BinarySHA256         string         `json:"binary_sha256"`
	ConfigDefaults       map[string]any `json:"config_defaults,omitempty"`
}

var idRE = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,31}$`)
var versionRE = regexp.MustCompile(`^[0-9A-Za-z][0-9A-Za-z._+-]{0,31}$`)
var capRE = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,31}$`)

// Validate performs static manifest checks (no gates yet).
func (m Manifest) Validate() error {
	if !idRE.MatchString(m.ID) {
		return errors.New("plugins: manifest id must match ^[a-z0-9][a-z0-9-]{1,31}$")
	}
	if strings.TrimSpace(m.Name) == "" || len(m.Name) > 64 {
		return errors.New("plugins: manifest name is required (max 64)")
	}
	if !versionRE.MatchString(m.Version) {
		return errors.New("plugins: manifest version invalid")
	}
	if strings.TrimSpace(m.FirmwareMin) == "" {
		return errors.New("plugins: firmware_min is required")
	}
	if m.Arch != "aarch64" && m.Arch != "arm64" {
		return fmt.Errorf("plugins: arch must be aarch64, got %q", m.Arch)
	}
	if m.MemoryMB < 0 || m.MemoryMB > 4096 {
		return errors.New("plugins: memory_mb out of range")
	}
	if m.MinRAMMB < 0 || m.MinRAMMB > 16384 {
		return errors.New("plugins: min_ram_mb out of range")
	}
	if len(m.RequiresCapabilities) > 16 {
		return errors.New("plugins: too many requires_capabilities entries")
	}
	for _, c := range m.RequiresCapabilities {
		if !capRE.MatchString(c) {
			return fmt.Errorf("plugins: invalid capability token %q", c)
		}
	}
	if err := validateEntry(m.Entry); err != nil {
		return err
	}
	if len(m.BinarySHA256) != 64 {
		return errors.New("plugins: binary_sha256 must be a 64-character hex SHA-256")
	}
	if _, err := hex.DecodeString(m.BinarySHA256); err != nil {
		return errors.New("plugins: binary_sha256 is not hex")
	}
	seenPort := map[string]bool{}
	for _, p := range m.Ports {
		if p.Port < 1 || p.Port > 65535 {
			return fmt.Errorf("plugins: invalid port %d", p.Port)
		}
		if p.Proto != "tcp" && p.Proto != "udp" {
			return fmt.Errorf("plugins: invalid port proto %q", p.Proto)
		}
		k := fmt.Sprintf("%s/%d", p.Proto, p.Port)
		if seenPort[k] {
			return fmt.Errorf("plugins: duplicate port %s", k)
		}
		seenPort[k] = true
	}
	for _, s := range m.Provides {
		if s == "" || len(s) > 32 {
			return errors.New("plugins: invalid provides token")
		}
	}
	return nil
}

func validateEntry(e string) error {
	if e == "" || len(e) > 64 {
		return errors.New("plugins: entry is required")
	}
	if path.Base(e) != e || strings.ContainsAny(e, `/\`) || e == "." || e == ".." {
		return errors.New("plugins: entry must be a plain file name")
	}
	return nil
}

// Archive is the parsed .cpk container.
type Archive struct {
	Manifest    Manifest
	ManifestRaw []byte
	UISchema    []byte
	PayloadPath string
	Signature   []byte
	Size        int64  // sum of stored member sizes
	SHA256      string // sha256 of the whole .cpk file
	TempDir     string
}

// Close removes the temporary extraction directory.
func (a *Archive) Close() {
	if a != nil && a.TempDir != "" {
		_ = os.RemoveAll(a.TempDir)
	}
}

// ParseArchive reads and size-limits a .cpk (tar.gz) into workDir.
func ParseArchive(cpkPath, workDir string) (*Archive, error) {
	st, err := os.Stat(cpkPath)
	if err != nil {
		return nil, err
	}
	if st.Size() > maxCPKGz {
		return nil, fmt.Errorf("plugins: .cpk is %d bytes, limit %d", st.Size(), maxCPKGz)
	}
	if err := os.MkdirAll(workDir, 0o755); err != nil {
		return nil, err
	}
	tmp, err := os.MkdirTemp(workDir, "cpk-*")
	if err != nil {
		return nil, err
	}
	a := &Archive{TempDir: tmp, PayloadPath: filepath.Join(tmp, FilePayload)}
	cleanup := true
	defer func() {
		if cleanup {
			a.Close()
		}
	}()

	f, err := os.Open(cpkPath)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return nil, err
	}
	a.SHA256 = hex.EncodeToString(h.Sum(nil))
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return nil, err
	}
	gz, err := gzip.NewReader(io.LimitReader(f, maxCPKGz))
	if err != nil {
		return nil, fmt.Errorf("plugins: gzip: %w", err)
	}
	defer gz.Close()
	// Bound the decompressed tar stream as well, and never accept a package
	// with an unreasonable number of members.
	tr := tar.NewReader(io.LimitReader(gz, int64(maxBinarySize+(2<<20))))
	seen := map[string]bool{}
	var total int64
	members := 0
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("plugins: tar: %w", err)
		}
		members++
		if members > 32 {
			return nil, errors.New("plugins: archive has too many members")
		}
		name := path.Clean(strings.TrimPrefix(hdr.Name, "./"))
		if hdr.Typeflag == tar.TypeDir {
			continue
		}
		if hdr.Typeflag != tar.TypeReg {
			return nil, fmt.Errorf("plugins: unsupported archive member type for %q", name)
		}
		if path.IsAbs(name) || strings.HasPrefix(name, "../") || strings.Contains(name, "/") {
			return nil, fmt.Errorf("plugins: archive member %q must be a top-level file", name)
		}
		switch name {
		case FileManifest, FileUISchema, FilePayload, FileSignature:
		default:
			return nil, fmt.Errorf("plugins: unexpected archive member %q", name)
		}
		if seen[name] {
			return nil, fmt.Errorf("plugins: duplicate archive member %q", name)
		}
		seen[name] = true
		limit := int64(maxManifest)
		switch name {
		case FileUISchema:
			limit = maxUISchema
		case FilePayload:
			limit = maxPayload
		case FileSignature:
			limit = maxSig
		}
		total += hdr.Size
		if hdr.Size < 0 || total > maxArchive {
			return nil, errors.New("plugins: archive expands beyond limit")
		}
		if hdr.Size > limit {
			return nil, fmt.Errorf("plugins: %s exceeds %d bytes", name, limit)
		}
		switch name {
		case FilePayload:
			out, err := os.OpenFile(a.PayloadPath, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
			if err != nil {
				return nil, err
			}
			n, err := io.CopyN(out, tr, hdr.Size)
			cerr := out.Close()
			if err != nil {
				return nil, err
			}
			if n != hdr.Size || cerr != nil {
				return nil, errors.New("plugins: truncated payload")
			}
		case FileManifest:
			a.ManifestRaw, err = io.ReadAll(io.LimitReader(tr, limit+1))
			if err != nil {
				return nil, err
			}
		case FileUISchema:
			a.UISchema, err = io.ReadAll(io.LimitReader(tr, limit+1))
			if err != nil {
				return nil, err
			}
		case FileSignature:
			a.Signature, err = io.ReadAll(io.LimitReader(tr, limit+1))
			if err != nil {
				return nil, err
			}
		}
	}
	for _, req := range []string{FileManifest, FileUISchema, FilePayload} {
		if !seen[req] {
			return nil, fmt.Errorf("plugins: missing required member %s", req)
		}
	}
	if err := json.Unmarshal(a.ManifestRaw, &a.Manifest); err != nil {
		return nil, fmt.Errorf("plugins: manifest.json: %w", err)
	}
	if err := a.Manifest.Validate(); err != nil {
		return nil, err
	}
	schema, err := ParseUISchema(a.UISchema)
	if err != nil {
		return nil, err
	}
	for k := range schema.SecretKeys() {
		if v, ok := a.Manifest.ConfigDefaults[k].(string); ok && v != "" {
			return nil, fmt.Errorf("plugins: secret field %q must not ship a default value", k)
		}
	}
	a.Size = int64(len(a.ManifestRaw) + len(a.UISchema) + len(a.Signature))
	if st, err := os.Stat(a.PayloadPath); err == nil {
		a.Size += st.Size()
	}
	cleanup = false
	return a, nil
}

// CanonicalSigningPayload is the exact byte string signed by signature.sig:
//
//	"cpk-v1\n" + sha256(manifest.json) + "\n" + sha256(ui-schema.json) + "\n" +
//	sha256(payload.xz) + "\n"
func CanonicalSigningPayload(manifest, ui, payload []byte) []byte {
	m := sha256.Sum256(manifest)
	u := sha256.Sum256(ui)
	p := sha256.Sum256(payload)
	s := "cpk-v1\n" + hex.EncodeToString(m[:]) + "\n" + hex.EncodeToString(u[:]) + "\n" + hex.EncodeToString(p[:]) + "\n"
	return []byte(s)
}

// CompareFirmware compares V1.0.0.4B8.8000-style strings.  It returns -1, 0, 1.
func CompareFirmware(current, min string) int {
	cur, ok1 := parseFirmware(current)
	req, ok2 := parseFirmware(min)
	if !ok1 || !ok2 {
		return strings.Compare(strings.ToLower(current), strings.ToLower(min))
	}
	for i := range cur {
		if cur[i] < req[i] {
			return -1
		}
		if cur[i] > req[i] {
			return 1
		}
	}
	return 0
}

var fwRE = regexp.MustCompile(`^[vV]?(\d+)\.(\d+)\.(\d+)\.(\d+)([A-Za-z]*)(\d*)\.(\d+)$`)

func parseFirmware(s string) ([7]int, bool) {
	var out [7]int
	m := fwRE.FindStringSubmatch(strings.TrimSpace(s))
	if len(m) != 8 {
		return out, false
	}
	for i := 1; i <= 4; i++ {
		n := atoi(m[i])
		out[i-1] = n
	}
	letter := strings.ToUpper(m[5])
	if letter != "" {
		out[4] = int(letter[0])
	}
	out[5] = atoi(m[6])
	out[6] = atoi(m[7])
	return out, true
}

func atoi(s string) int {
	n := 0
	for _, r := range s {
		if r < '0' || r > '9' {
			return n
		}
		n = n*10 + int(r-'0')
	}
	return n
}

// ArchiveBinaryHash returns the SHA-256 of the compressed payload (for tests).
func ArchiveBinaryHash(path string) (string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:]), nil
}

var _ = time.Now
