package rpkg

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
)

var (
	ErrInvalidSignature = errors.New("rpkg: Ed25519 签名校验失败")
	ErrTooLarge         = errors.New("rpkg: 插件包或解压体积超过限制")

	// Overridable in unit tests to simulate non-POSIX chmod failures.
	chmodFile = os.Chmod
)

const (
	SigVerified         = "verified"
	SigSignedUnverified = "signed_unverified"
	SigUnsigned         = "unsigned"

	DefaultMaxFiles       = 2048
	DefaultAllocBlockSize = int64(4096)
)

// ExtractOptions configures extraction limits, block-aligned disk estimation,
// and filesystem compatibility (e.g. non-POSIX USB mounts such as FAT32/exFAT/NTFS).
type ExtractOptions struct {
	MaxPackage       int64
	MaxExpanded      int64
	MaxFiles         int
	AllocBlockSize   int64
	TolerateChmodErr bool
}

// FileEntry summarizes one file inside an .rpkg archive.
type FileEntry struct {
	Path string `json:"path"`
	Size int64  `json:"size"`
}

// Report is the result of inspecting, packing, or extracting an .rpkg file.
type Report struct {
	// Reuse the hashes already computed during inspection to recognize
	// identical payloads independent of tar order and gzip metadata.
	FileDigests        map[string]string `json:"-"`
	Manifest           Manifest          `json:"manifest"`
	Schema             *UISchema         `json:"schema,omitempty"`
	Files              []FileEntry       `json:"files"`
	PackageBytes       int64             `json:"package_bytes"`
	ExpandedBytes      int64             `json:"expanded_bytes"`
	EstimatedDiskBytes int64             `json:"estimated_disk_bytes,omitempty"`
	SHA256             string            `json:"package_sha256"`
	SignatureStatus    string            `json:"signature_status"` // verified | signed_unverified | unsigned
	Publisher          string            `json:"publisher,omitempty"`
	Warnings           []string          `json:"warnings,omitempty"`
}

// PackOptions controls deterministic .rpkg creation.
type PackOptions struct {
	// Format is "tar.gz" (default) or "tar" (uncompressed outer tar, Lite-friendly).
	Format string
	// XZEntry compresses Manifest.Entry inside the archive as <entry>.xz using xz.
	XZEntry bool
	// PrivateKey optionally signs manifest.json into signature.sig.
	PrivateKey ed25519.PrivateKey
	// SigningKeyFile excludes the key and its aliases from directory walks.
	SigningKeyFile os.FileInfo
	// ArchOverride optionally overrides manifest.arch before packing.
	ArchOverride string
	// ExtraFiles maps archive-relative paths to local file paths (overrides/adds to srcDir).
	ExtraFiles map[string]string
}

// GenerateKeypair creates a new Ed25519 keypair for optional .rpkg signing.
func GenerateKeypair() (ed25519.PublicKey, ed25519.PrivateKey, error) {
	return ed25519.GenerateKey(rand.Reader)
}

// FormatPublicKey formats a public key in canonical "rpkg-v1-public <hex>\n" form.
func FormatPublicKey(pub ed25519.PublicKey) string {
	return PublicKeyPrefix + hex.EncodeToString(pub) + "\n"
}

// ParsePublicKey parses "rpkg-v1-public <64-hex>" or raw 64-char hex into an Ed25519 public key.
func ParsePublicKey(raw string) (ed25519.PublicKey, error) {
	s := strings.TrimSpace(raw)
	if rest, ok := strings.CutPrefix(s, PublicKeyPrefix); ok {
		s = strings.TrimSpace(rest)
	}
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != ed25519.PublicKeySize {
		return nil, errors.New("rpkg: 无效的 Ed25519 公钥格式")
	}
	return ed25519.PublicKey(b), nil
}

// SignManifest computes the raw 64-byte Ed25519 signature over SignDomain + manifestRaw.
func SignManifest(manifestRaw []byte, priv ed25519.PrivateKey) []byte {
	msg := make([]byte, 0, len(SignDomain)+len(manifestRaw))
	msg = append(msg, SignDomain...)
	msg = append(msg, manifestRaw...)
	return ed25519.Sign(priv, msg)
}

// VerifyManifest checks a raw 64-byte Ed25519 signature over SignDomain + manifestRaw.
func VerifyManifest(manifestRaw, sig []byte, pub ed25519.PublicKey) bool {
	if len(sig) != ed25519.SignatureSize || len(pub) != ed25519.PublicKeySize {
		return false
	}
	msg := make([]byte, 0, len(SignDomain)+len(manifestRaw))
	msg = append(msg, SignDomain...)
	msg = append(msg, manifestRaw...)
	return ed25519.Verify(pub, msg, sig)
}

// Inspect validates an .rpkg archive without extracting it to disk.
func Inspect(ctx context.Context, r io.ReaderAt, size int64, pub ed25519.PublicKey) (*Report, error) {
	return ExtractWithOptions(ctx, r, size, "", pub, ExtractOptions{})
}

// Extract validates and unpacks an .rpkg archive into dstDir (which must exist).
func Extract(ctx context.Context, r io.ReaderAt, size int64, dstDir string, pub ed25519.PublicKey) (*Report, error) {
	return ExtractLimited(ctx, r, size, dstDir, pub, MaxExpanded)
}

// InspectWithLimits validates an .rpkg archive with explicit package/expanded caps.
func InspectWithLimits(ctx context.Context, r io.ReaderAt, size int64, pub ed25519.PublicKey, maxPkg, maxExp int64) (*Report, error) {
	if maxPkg <= 0 || maxExp <= 0 {
		return nil, ErrTooLarge
	}
	return ExtractWithOptions(ctx, r, size, "", pub, ExtractOptions{
		MaxPackage:  maxPkg,
		MaxExpanded: maxExp,
	})
}

// ExtractLimited caps peak staged bytes, including concurrent .xz and raw entry.
func ExtractLimited(ctx context.Context, r io.ReaderAt, size int64, dstDir string, pub ed25519.PublicKey, limit int64) (*Report, error) {
	if limit <= 0 {
		return nil, ErrTooLarge
	}
	return ExtractWithOptions(ctx, r, size, dstDir, pub, ExtractOptions{
		MaxPackage:  MaxPackage,
		MaxExpanded: min(MaxExpanded, limit),
	})
}

// ExtractWithLimits unpacks an .rpkg archive with explicit package and expanded size limits
// (used for external USB storage targets that safely exceed the 32/64 MiB internal flash cap).
func ExtractWithLimits(ctx context.Context, r io.ReaderAt, size int64, dstDir string, pub ed25519.PublicKey, maxPkg, maxExp int64) (*Report, error) {
	if maxPkg <= 0 || maxExp <= 0 {
		return nil, ErrTooLarge
	}
	return ExtractWithOptions(ctx, r, size, dstDir, pub, ExtractOptions{
		MaxPackage:  maxPkg,
		MaxExpanded: maxExp,
	})
}

// ExtractWithOptions validates and (when dst != "") unpacks an .rpkg archive
// using explicit size, file-count, block-alignment, and chmod-tolerance options.
func ExtractWithOptions(ctx context.Context, r io.ReaderAt, size int64, dst string, trusted ed25519.PublicKey, opts ExtractOptions) (*Report, error) {
	if opts.MaxPackage <= 0 {
		opts.MaxPackage = MaxPackage
	}
	if opts.MaxExpanded <= 0 {
		opts.MaxExpanded = MaxExpanded
	}
	if opts.MaxFiles <= 0 {
		opts.MaxFiles = DefaultMaxFiles
	}
	if opts.AllocBlockSize <= 0 {
		opts.AllocBlockSize = DefaultAllocBlockSize
	}
	return readArchive(ctx, r, size, dst, trusted, opts)
}

func alignUp(n, block int64) int64 {
	if n <= 0 || block <= 1 {
		return n
	}
	rem := n % block
	if rem == 0 {
		return n
	}
	if n > math.MaxInt64-(block-rem) {
		return math.MaxInt64
	}
	return n + (block - rem)
}

func openTarStream(ctx context.Context, r io.ReaderAt, size int64) (*tar.Reader, func(), error) {
	var magic [6]byte
	n, err := r.ReadAt(magic[:], 0)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, nil, err
	}
	sr := io.NewSectionReader(r, 0, size)
	// gzip magic: 1f 8b
	if n >= 2 && magic[0] == 0x1f && magic[1] == 0x8b {
		gz, err := gzip.NewReader(sr)
		if err != nil {
			return nil, nil, fmt.Errorf("rpkg: invalid gzip stream: %w", err)
		}
		return tar.NewReader(gz), func() { _ = gz.Close() }, nil
	}
	// xz magic: fd 37 7a 58 5a 00
	if n >= 6 && bytes.Equal(magic[:6], []byte{0xfd, '7', 'z', 'X', 'Z', 0x00}) {
		pr, pw := io.Pipe()
		cmd, err := startXZDecompress(ctx, sr, pw)
		if err != nil {
			_ = pr.Close()
			_ = pw.Close()
			return nil, nil, err
		}
		done := make(chan struct{})
		go func() {
			err := cmd.Wait()
			_ = pw.CloseWithError(err)
			close(done)
		}()
		return tar.NewReader(bufio.NewReader(pr)), func() {
			_ = pr.Close()
			<-done
		}, nil
	}
	// Plain tar
	return tar.NewReader(sr), func() {}, nil
}

func startXZDecompress(ctx context.Context, src io.Reader, dst io.Writer) (*exec.Cmd, error) {
	for _, cand := range []struct {
		bin  string
		args []string
	}{
		{"/lxc/lxclower/bin/busybox", []string{"xzcat"}},
		{"/bin/busybox", []string{"xzcat"}},
		{"xz", []string{"-dc"}},
	} {
		path, err := exec.LookPath(cand.bin)
		if err != nil {
			continue
		}
		cmd := exec.CommandContext(ctx, path, cand.args...)
		cmd.Stdin = src
		cmd.Stdout = dst
		if err := cmd.Start(); err == nil {
			return cmd, nil
		}
	}
	return nil, errors.New("rpkg: xz decompressor unavailable")
}

func readArchive(ctx context.Context, r io.ReaderAt, size int64, dstDir string, pub ed25519.PublicKey, opts ExtractOptions) (*Report, error) {
	maxPkg := opts.MaxPackage
	maxExp := opts.MaxExpanded
	if size <= 0 || size > maxPkg {
		return nil, ErrTooLarge
	}
	// Hash package bytes first.
	h := sha256.New()
	if n, err := io.Copy(h, io.NewSectionReader(r, 0, size)); err != nil || n != size {
		return nil, fmt.Errorf("rpkg: read archive: %w", err)
	}
	pkgSHA := hex.EncodeToString(h.Sum(nil))

	tr, closeStream, err := openTarStream(ctx, r, size)
	if err != nil {
		return nil, err
	}
	defer closeStream()

	var (
		manifestRaw   []byte
		sigRaw        []byte
		schemaRaw     []byte
		files         []FileEntry
		fileSet       = map[string]bool{}
		fileSizes     = map[string]int64{}
		digests       = map[string]string{}
		expanded      int64
		estimatedDisk int64
	)

	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("rpkg: read tar entry: %w", err)
		}
		if hdr.Typeflag == tar.TypeDir {
			continue
		}
		if hdr.Typeflag != tar.TypeReg {
			return nil, fmt.Errorf("rpkg: unsupported entry type %q for %q", hdr.Typeflag, hdr.Name)
		}
		name, err := SafeRelPath(hdr.Name)
		if err != nil {
			return nil, err
		}
		if fileSet[name] {
			return nil, fmt.Errorf("rpkg: duplicate entry %q", name)
		}
		if len(files) >= opts.MaxFiles {
			return nil, ErrTooLarge
		}
		entryDisk := alignUp(hdr.Size, opts.AllocBlockSize)
		if hdr.Size < 0 || hdr.Size > maxExp-expanded || entryDisk > maxExp-estimatedDisk {
			return nil, ErrTooLarge
		}
		fileSet[name] = true
		fileSizes[name] = hdr.Size
		expanded += hdr.Size
		estimatedDisk += entryDisk
		files = append(files, FileEntry{Path: name, Size: hdr.Size})

		var capture *[]byte
		switch name {
		case "manifest.json":
			if hdr.Size > MaxManifestSize {
				return nil, ErrTooLarge
			}
			capture = &manifestRaw
		case "signature.sig":
			if hdr.Size > 256 {
				return nil, errors.New("rpkg: invalid signature.sig size")
			}
			capture = &sigRaw
		case "ui-schema.json":
			if hdr.Size > MaxSchemaSize {
				return nil, ErrTooLarge
			}
			capture = &schemaRaw
		}

		hash := sha256.New()
		src := io.TeeReader(io.LimitReader(tr, hdr.Size+1), hash)
		if dstDir != "" {
			outPath := filepath.Join(dstDir, filepath.FromSlash(name))
			if err := os.MkdirAll(filepath.Dir(outPath), 0o755); err != nil {
				return nil, err
			}
			mode := os.FileMode(0o644)
			if strings.HasPrefix(name, "bin/") || strings.HasPrefix(name, "scripts/") || hdr.Mode&0o111 != 0 {
				mode = 0o755
			}
			f, err := os.OpenFile(outPath, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, mode)
			if err != nil {
				return nil, err
			}
			var buf bytes.Buffer
			var dst io.Writer = f
			if capture != nil {
				dst = io.MultiWriter(f, &buf)
			}
			n, copyErr := io.Copy(dst, src)
			closeErr := f.Close()
			if copyErr != nil || closeErr != nil || n != hdr.Size {
				return nil, fmt.Errorf("rpkg: extract %q: %v", name, errors.Join(copyErr, closeErr))
			}
			if capture != nil {
				*capture = buf.Bytes()
			}
		} else if capture != nil {
			data, err := io.ReadAll(src)
			if err != nil || int64(len(data)) != hdr.Size {
				return nil, fmt.Errorf("rpkg: read %q: %v", name, err)
			}
			*capture = data
		} else if n, err := io.Copy(io.Discard, src); err != nil || n != hdr.Size {
			return nil, fmt.Errorf("rpkg: incomplete entry %q", name)
		}
		if name != "manifest.json" && name != "signature.sig" {
			digests[name] = hex.EncodeToString(hash.Sum(nil))
		}
	}

	if len(manifestRaw) == 0 {
		return nil, errors.New("rpkg: missing manifest.json")
	}
	m, err := ParseManifest(manifestRaw)
	if err != nil {
		return nil, err
	}
	schema, err := ParseUISchema(schemaRaw)
	if err != nil {
		return nil, err
	}

	if m.Files != nil && !maps.Equal(m.Files, digests) {
		return nil, ErrInvalidSignature
	}
	if len(pub) > 0 && (len(pub) != ed25519.PublicKeySize || !VerifyManifest(manifestRaw, sigRaw, pub) || (m.Publisher != "" && m.Publisher != Digest(pub))) {
		return nil, ErrInvalidSignature
	}

	// Verify entry exists (either directly or as <entry>.xz).
	if m.Entry != "" {
		hasRaw := fileSet[m.Entry]
		hasXZ := fileSet[m.Entry+".xz"]
		if m.EntryMode == EntryModeXZRuntime {
			if !hasXZ {
				return nil, fmt.Errorf("rpkg: entry_mode=xz_runtime requires %q", m.Entry+".xz")
			}
			if dstDir != "" {
				xzPath := filepath.Join(dstDir, filepath.FromSlash(m.Entry+".xz"))
				if err := verifyXZEntryArch(ctx, xzPath, m.Arch, MaxExpanded); err != nil {
					return nil, err
				}
			}
		} else {
			if !hasRaw && !hasXZ {
				return nil, fmt.Errorf("rpkg: missing declared entry %q", m.Entry)
			}
			if dstDir != "" && !hasRaw && hasXZ {
				xzPath := filepath.Join(dstDir, filepath.FromSlash(m.Entry+".xz"))
				rawPath := filepath.Join(dstDir, filepath.FromSlash(m.Entry))
				if err := decompressXZFile(ctx, xzPath, rawPath, min(maxExp-expanded, maxExp-estimatedDisk)); err != nil {
					return nil, err
				}
				if err := os.Remove(xzPath); err != nil {
					return nil, err
				}
			}
			if dstDir != "" {
				rawPath := filepath.Join(dstDir, filepath.FromSlash(m.Entry))
				if err := chmodFile(rawPath, 0o755); err != nil && !opts.TolerateChmodErr {
					return nil, err
				}
			}
		}
	}
	if dstDir != "" {
		normalizeExtractedScripts(dstDir, m, files)
		if m.Entry != "" && m.EntryMode != EntryModeXZRuntime {
			rawPath := filepath.Join(dstDir, filepath.FromSlash(m.Entry))
			if err := checkEntryArch(rawPath, m.Arch); err != nil {
				return nil, err
			}
		}
	}
	if m.Stop != "" && !fileSet[m.Stop] && !fileSet[m.Stop+".xz"] {
		return nil, fmt.Errorf("rpkg: missing declared stop script %q", m.Stop)
	}
	if m.Reload != "" && m.Reload != "sighup" && !fileSet[m.Reload] {
		return nil, fmt.Errorf("rpkg: missing declared reload script %q", m.Reload)
	}
	if m.Icon != "" {
		if !fileSet[m.Icon] {
			return nil, fmt.Errorf("rpkg: missing declared icon %q", m.Icon)
		}
		if sz := fileSizes[m.Icon]; sz <= 0 || sz > MaxIconSize {
			return nil, fmt.Errorf("rpkg: icon %q size out of range (1..%d bytes)", m.Icon, MaxIconSize)
		}
		if dstDir != "" {
			rawIcon, err := os.ReadFile(filepath.Join(dstDir, filepath.FromSlash(m.Icon)))
			if err != nil {
				return nil, fmt.Errorf("rpkg: read icon %q: %w", m.Icon, err)
			}
			if _, _, err := DetectIconMIME(m.Icon, rawIcon); err != nil {
				return nil, fmt.Errorf("rpkg: invalid icon %q: %w", m.Icon, err)
			}
		}
	}
	if m.Network != nil {
		for _, script := range []string{m.Network.NetUp, m.Network.NetDown} {
			if script != "" && !fileSet[script] {
				return nil, fmt.Errorf("rpkg: missing declared script %q", script)
			}
		}
	}
	for _, a := range m.Actions {
		if !fileSet[a.Command] && !fileSet[a.Command+".xz"] {
			return nil, fmt.Errorf("rpkg: missing action command %q", a.Command)
		}
	}

	// Optional Ed25519 signature check.
	sigStatus := SigUnsigned
	publisher := m.Publisher
	var warnings []string
	if len(sigRaw) > 0 {
		if len(pub) == ed25519.PublicKeySize {
			sigStatus = SigVerified
			publisher = Digest(pub)
		} else {
			sigStatus = SigSignedUnverified
			warnings = append(warnings, "安装包附带签名但未提供公钥核验")
		}
	} else {
		warnings = append(warnings, "未签名安装包，请确认来源可信后再启用")
	}
	if m.Privileged {
		warnings = append(warnings, "该插件申请高权限（root / 网络钩子 / TUN），请确认来源可信")
	}
	if m.Network != nil && (m.Network.DNSPort > 0 || m.Network.AutoDNSPort || m.Network.RedirectTCPPort > 0 || m.Network.AutoRedirectTCP || m.Network.RedirectUDPPort > 0 || m.Network.AutoRedirectUDP) {
		warnings = append(warnings, "启动后将自动接入全屋局域网（自动跳过豁免与直连设备），停用或异常时自动恢复原厂直连；可在配置中调整范围")
	}
	if len(m.HostAPI) > 0 {
		var extra []string
		for _, sc := range m.HostAPI {
			if sc != ScopeNotify {
				extra = append(extra, sc)
			}
		}
		if len(extra) > 0 {
			warnings = append(warnings, "该插件申请访问宿主能力桥（"+strings.Join(extra, ", ")+"）")
		}
	}
	if m.RequiresPkg != nil && !m.RequiresPkg.Optional {
		msg := "该插件依赖公共组件 " + m.RequiresPkg.ID
		if m.RequiresPkg.MinVersion != "" {
			msg += "（>= " + m.RequiresPkg.MinVersion + "）"
		}
		warnings = append(warnings, msg)
	}
	if m.Requires != nil && m.Requires.Storage == StorageUSBRequired {
		warnings = append(warnings, "该插件需要外接 USB 扩展存储，请先挂载可用 USB 卷后再安装")
	}

	if dstDir == "" {
		digests["manifest.json"] = Digest(manifestRaw)
		if fileSet["signature.sig"] {
			digests["signature.sig"] = Digest(sigRaw)
		}
	} else {
		digests = nil
	}
	return &Report{
		FileDigests:        digests,
		Manifest:           m,
		Schema:             schema,
		Files:              files,
		PackageBytes:       size,
		ExpandedBytes:      expanded,
		EstimatedDiskBytes: estimatedDisk,
		SHA256:             pkgSHA,
		SignatureStatus:    sigStatus,
		Publisher:          publisher,
		Warnings:           warnings,
	}, nil
}

// DecompressXZFile decompresses an xz file at srcPath to dstPath with an upper
// bound on expanded output bytes.
func DecompressXZFile(ctx context.Context, srcPath, dstPath string, limit int64) error {
	return decompressXZFile(ctx, srcPath, dstPath, limit)
}

// DecompressXZReader decompresses an xz stream from src to dstPath with an upper
// bound on expanded output bytes.
func DecompressXZReader(ctx context.Context, src io.Reader, dstPath string, limit int64) error {
	dst, err := os.OpenFile(dstPath, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o755)
	if err != nil {
		return err
	}
	lw := &limitWriter{w: dst, max: limit}
	cmd, err := startXZDecompress(ctx, src, lw)
	if err != nil {
		_ = dst.Close()
		return err
	}
	waitErr := cmd.Wait()
	closeErr := dst.Close()
	if lw.overflow {
		_ = os.Remove(dstPath)
		return ErrTooLarge
	}
	if waitErr != nil || closeErr != nil {
		_ = os.Remove(dstPath)
		return fmt.Errorf("rpkg: decompress xz stream: %v", errors.Join(waitErr, closeErr))
	}
	return nil
}

func decompressXZFile(ctx context.Context, srcPath, dstPath string, limit int64) error {
	src, err := os.Open(srcPath)
	if err != nil {
		return err
	}
	defer src.Close()
	if err := DecompressXZReader(ctx, src, dstPath, limit); err != nil {
		return fmt.Errorf("rpkg: decompress %s: %w", srcPath, err)
	}
	return nil
}

type limitWriter struct {
	w        io.Writer
	written  int64
	max      int64
	overflow bool
}

func (l *limitWriter) Write(p []byte) (int, error) {
	if l.written+int64(len(p)) > l.max {
		l.overflow = true
		return 0, ErrTooLarge
	}
	n, err := l.w.Write(p)
	l.written += int64(n)
	return n, err
}

const maxScriptNormalizeBytes = 1 << 20

// normalizeExtractedScripts converts CRLF line endings to LF on extracted #!
// shell scripts so Windows-authored .rpkg packages run cleanly on BusyBox.
func normalizeExtractedScripts(dstDir string, m Manifest, files []FileEntry) {
	seen := map[string]bool{}
	add := func(rel string) {
		if rel == "" || seen[rel] {
			return
		}
		seen[rel] = true
		normalizeScriptCRLF(filepath.Join(dstDir, filepath.FromSlash(rel)))
	}
	add(m.Entry)
	add(m.Stop)
	if m.Reload != "" && m.Reload != "sighup" {
		add(m.Reload)
	}
	if m.Network != nil {
		add(m.Network.NetUp)
		add(m.Network.NetDown)
	}
	for _, a := range m.Actions {
		add(a.Command)
	}
	for _, fe := range files {
		if (strings.HasPrefix(fe.Path, "bin/") || strings.HasPrefix(fe.Path, "scripts/")) && strings.HasSuffix(fe.Path, ".sh") {
			add(fe.Path)
		}
	}
}

func normalizeScriptCRLF(path string) {
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() < 2 || info.Size() > maxScriptNormalizeBytes {
		return
	}
	data, err := os.ReadFile(path)
	if err != nil || !bytes.HasPrefix(data, []byte("#!")) {
		return
	}
	if bytes.Contains(data, []byte("\r\n")) {
		norm := bytes.ReplaceAll(data, []byte("\r\n"), []byte("\n"))
		_ = os.WriteFile(path, norm, 0o755)
		return
	}
	if info.Mode().Perm() != 0o755 {
		_ = os.Chmod(path, 0o755)
	}
}

type headCaptureWriter struct {
	head [64]byte
	n    int
}

func (w *headCaptureWriter) Write(p []byte) (int, error) {
	if w.n < len(w.head) {
		copied := copy(w.head[w.n:], p)
		w.n += copied
	}
	return len(p), nil
}

func verifyXZEntryArch(ctx context.Context, xzPath, arch string, limit int64) error {
	src, err := os.Open(xzPath)
	if err != nil {
		return err
	}
	defer src.Close()
	capW := &headCaptureWriter{}
	lw := &limitWriter{w: capW, max: limit}
	cmd, err := startXZDecompress(ctx, src, lw)
	if err != nil {
		return err
	}
	waitErr := cmd.Wait()
	if lw.overflow {
		return ErrTooLarge
	}
	if waitErr != nil {
		return fmt.Errorf("rpkg: verify %s: %w", filepath.Base(xzPath), waitErr)
	}
	return checkEntryHeaderArch(capW.head[:capW.n], filepath.Base(xzPath), arch)
}

// checkEntryArch performs a lightweight sanity check on ELF entry binaries while
// allowing #! scripts (shell/python) for any arch.
func checkEntryArch(path, arch string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	var hdr [64]byte
	n, err := f.ReadAt(hdr[:], 0)
	if err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	return checkEntryHeaderArch(hdr[:n], filepath.Base(path), arch)
}

func checkEntryHeaderArch(hdr []byte, name, arch string) error {
	n := len(hdr)
	if n >= 2 && hdr[0] == '#' && hdr[1] == '!' {
		return nil // script entry
	}
	if n < 20 || string(hdr[0:4]) != "\x7fELF" {
		if arch == ArchAny {
			return nil
		}
		return fmt.Errorf("rpkg: entry %q is neither an ELF binary nor a #! script", name)
	}
	class := hdr[4]
	machine := binary.LittleEndian.Uint16(hdr[18:20])
	switch arch {
	case ArchARM64:
		if class != 2 || machine != 183 {
			return fmt.Errorf("rpkg: entry ELF arch mismatch (class=%d machine=%d, want arm64)", class, machine)
		}
	case ArchARMv5:
		if class != 1 || machine != 40 {
			return fmt.Errorf("rpkg: entry ELF arch mismatch (class=%d machine=%d, want armv5)", class, machine)
		}
	}
	return nil
}

// Pack deterministically packages srcDir (and optional ExtraFiles) into an .rpkg archive.
func Pack(ctx context.Context, srcDir string, out io.Writer, opts PackOptions) (*Report, error) {
	items := map[string][]byte{}
	if srcDir != "" {
		err := filepath.WalkDir(srcDir, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				if d.Name() == ".git" {
					return filepath.SkipDir
				}
				return nil
			}
			rel, err := filepath.Rel(srcDir, p)
			if err != nil {
				return err
			}
			rel = filepath.ToSlash(rel)
			if rel == "signature.sig" || strings.HasPrefix(rel, ".") || strings.HasSuffix(rel, ".rpkg") || strings.HasSuffix(rel, ".pub") || strings.HasSuffix(rel, ".key") {
				return nil
			}
			clean, err := SafeRelPath(rel)
			if err != nil {
				return err
			}
			if opts.SigningKeyFile != nil {
				info, err := os.Stat(p)
				if err != nil {
					return err
				}
				if os.SameFile(info, opts.SigningKeyFile) {
					return nil
				}
			}
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			items[clean] = b
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	for rel, localPath := range opts.ExtraFiles {
		clean, err := SafeRelPath(rel)
		if err != nil {
			return nil, err
		}
		b, err := os.ReadFile(localPath)
		if err != nil {
			return nil, err
		}
		items[clean] = b
	}

	manifestRaw, ok := items["manifest.json"]
	if !ok {
		return nil, errors.New("rpkg: pack requires manifest.json")
	}
	m, err := ParseManifest(manifestRaw)
	if err != nil {
		return nil, err
	}
	if opts.ArchOverride != "" {
		m.Arch = NormalizeArch(opts.ArchOverride)
		if err := m.NormalizeAndValidate(); err != nil {
			return nil, err
		}
	}
	if opts.XZEntry && m.Entry != "" {
		if raw, ok := items[m.Entry]; ok {
			compressed, err := compressXZBytes(ctx, raw)
			if err != nil {
				return nil, err
			}
			delete(items, m.Entry)
			items[m.Entry+".xz"] = compressed
		}
	}
	var pub ed25519.PublicKey
	if len(opts.PrivateKey) == ed25519.PrivateKeySize {
		pub = opts.PrivateKey.Public().(ed25519.PublicKey)
		m.Publisher = Digest(pub)
		m.Files = make(map[string]string)
		for name, data := range items {
			if name != "manifest.json" && name != "signature.sig" {
				m.Files[name] = Digest(data)
			}
		}
	}
	if opts.ArchOverride != "" || len(pub) > 0 {
		manifestRaw, err = jsonMarshalCanonical(m)
		if err != nil {
			return nil, err
		}
		items["manifest.json"] = manifestRaw
	}
	if len(opts.PrivateKey) == ed25519.PrivateKeySize {
		items["signature.sig"] = SignManifest(manifestRaw, opts.PrivateKey)
	}

	// Deterministic entry order: manifest.json, signature.sig (if any), then sorted rest.
	var order []string
	order = append(order, "manifest.json")
	if _, hasSig := items["signature.sig"]; hasSig {
		order = append(order, "signature.sig")
	}
	var rest []string
	for name := range items {
		if name == "manifest.json" || name == "signature.sig" {
			continue
		}
		rest = append(rest, name)
	}
	sort.Strings(rest)
	order = append(order, rest...)

	var buf bytes.Buffer
	format := opts.Format
	if format == "" {
		format = "tar.gz"
	}
	var tw *tar.Writer
	var gz *gzip.Writer
	switch format {
	case "tar.gz", "gz":
		gz, err = gzip.NewWriterLevel(&buf, gzip.BestCompression)
		if err != nil {
			return nil, err
		}
		tw = tar.NewWriter(gz)
	case "tar":
		tw = tar.NewWriter(&buf)
	default:
		return nil, fmt.Errorf("rpkg: unsupported pack format %q", format)
	}

	for _, name := range order {
		data := items[name]
		mode := int64(0o644)
		if strings.HasPrefix(name, "bin/") || strings.HasPrefix(name, "scripts/") || name == m.Entry || (m.Stop != "" && name == m.Stop) || (m.Network != nil && ((m.Network.NetUp != "" && name == m.Network.NetUp) || (m.Network.NetDown != "" && name == m.Network.NetDown))) {
			mode = 0o755
		}
		hdr := &tar.Header{
			Name:     name,
			Mode:     mode,
			Size:     int64(len(data)),
			Typeflag: tar.TypeReg,
			Format:   tar.FormatUSTAR,
		}
		if err := tw.WriteHeader(hdr); err != nil {
			return nil, err
		}
		if _, err := tw.Write(data); err != nil {
			return nil, err
		}
	}
	if err := tw.Close(); err != nil {
		return nil, err
	}
	if gz != nil {
		if err := gz.Close(); err != nil {
			return nil, err
		}
	}
	rawPkg := buf.Bytes()
	if _, err := out.Write(rawPkg); err != nil {
		return nil, err
	}
	return Inspect(ctx, bytes.NewReader(rawPkg), int64(len(rawPkg)), pub)
}

func compressXZBytes(ctx context.Context, data []byte) ([]byte, error) {
	xzBin, err := exec.LookPath("xz")
	if err != nil {
		return nil, errors.New("rpkg: xz binary required for --xz-entry")
	}
	cmd := exec.CommandContext(ctx, xzBin, "-9", "--lzma2=dict=2MiB", "--check=crc32", "-c")
	cmd.Stdin = bytes.NewReader(data)
	var out, errb bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &errb
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("rpkg: xz compress: %v: %s", err, strings.TrimSpace(errb.String()))
	}
	return out.Bytes(), nil
}
