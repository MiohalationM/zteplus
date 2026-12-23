package workflow

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"strings"
)

// BuiltinReleasePublicKey is the embedded Ed25519 release signing public key
// (base64, 32 bytes), matching src/zteplus/internal/app/selfupdate.go.
// Fork builds may override it with -ldflags "-X zteplus-companion/core/workflow.BuiltinReleasePublicKey=...".
var BuiltinReleasePublicKey = "wbdmnfGT8EiOeKEdNnMVhfLo+AUcdJqOX52K1Ljzc+4="

// ErrManifestSignature is returned when release manifest signature verification
// fails or a required signature is missing.
var ErrManifestSignature = errors.New("workflow: 发布清单签名校验失败")

// isValidSHA256Hex reports whether s is a non-empty 64-character hexadecimal SHA-256 digest.
func isValidSHA256Hex(s string) bool {
	s = strings.TrimSpace(s)
	if len(s) != 64 {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

// isOfficialManifestURL reports whether rawURL points at the official ZTEPlus
// GitHub Releases feed (including when accessed through an HTTPS mirror prefix).
func isOfficialManifestURL(rawURL string) bool {
	trimmed := unwrapMirroredURL(rawURL)
	if trimmed == "" {
		return false
	}
	if strings.EqualFold(trimmed, DefaultManifestURL) {
		return true
	}
	return strings.HasPrefix(strings.ToLower(trimmed), "https://github.com/miohalationm/zteplus/releases/")
}

// canonicalPayload constructs the deterministic V1 signing payload matching
// .github/workflows/release.yml:
//
//	ZTEPLUS-MANIFEST-V1\n
//	version=<version>\n
//	build=<build>\n
//	published_at=<published_at>\n
//	url=<url>\n
//	sha256=<lowercase sha256>\n
//	size=<size>\n
//	file=<kind>|<name>|<lowercase sha256>|<url>\n   (sorted by kind, then name)
func (m releaseManifest) canonicalPayload() ([]byte, error) {
	for _, field := range []struct {
		name  string
		value string
	}{
		{"version", m.Version},
		{"build", m.Build},
		{"published_at", m.PublishedAt},
		{"url", m.URL},
		{"sha256", m.SHA256},
	} {
		if strings.ContainsAny(field.value, "\r\n") {
			return nil, fmt.Errorf("%w: 清单字段 %s 包含非法换行符", ErrManifestSignature, field.name)
		}
	}

	files := make([]releaseEntry, len(m.Files))
	copy(files, m.Files)
	for _, f := range files {
		for _, v := range []string{f.Kind, f.Name, f.SHA256, f.URL} {
			if strings.ContainsAny(v, "\r\n|") {
				return nil, fmt.Errorf("%w: 清单文件项包含非法分隔字符", ErrManifestSignature)
			}
		}
	}
	sort.SliceStable(files, func(i, j int) bool {
		ki, kj := strings.TrimSpace(files[i].Kind), strings.TrimSpace(files[j].Kind)
		if ki != kj {
			return ki < kj
		}
		ni, nj := strings.TrimSpace(files[i].Name), strings.TrimSpace(files[j].Name)
		if ni != nj {
			return ni < nj
		}
		return strings.TrimSpace(files[i].URL) < strings.TrimSpace(files[j].URL)
	})

	var b strings.Builder
	b.WriteString("ZTEPLUS-MANIFEST-V1\n")
	fmt.Fprintf(&b, "version=%s\n", strings.TrimSpace(m.Version))
	fmt.Fprintf(&b, "build=%s\n", strings.TrimSpace(m.Build))
	fmt.Fprintf(&b, "published_at=%s\n", strings.TrimSpace(m.PublishedAt))
	fmt.Fprintf(&b, "url=%s\n", strings.TrimSpace(m.URL))
	fmt.Fprintf(&b, "sha256=%s\n", strings.ToLower(strings.TrimSpace(m.SHA256)))
	fmt.Fprintf(&b, "size=%d\n", m.Size)
	for _, f := range files {
		fmt.Fprintf(&b, "file=%s|%s|%s|%s\n",
			strings.TrimSpace(f.Kind),
			strings.TrimSpace(f.Name),
			strings.ToLower(strings.TrimSpace(f.SHA256)),
			strings.TrimSpace(f.URL))
	}
	return []byte(b.String()), nil
}

// canonicalPayloadV2 constructs the deterministic V2 signing payload matching
// .github/workflows/release.yml:
//
//	ZTEPLUS-MANIFEST-V2\n
//	version=<version>\n
//	lite_version=<lite_version>\n
//	build=<build>\n
//	published_at=<published_at>\n
//	url=<url>\n
//	sha256=<lowercase sha256>\n
//	size=<size>\n
//	file=<kind>|<name>|<version>|<lowercase sha256>|<url>\n   (sorted by kind, then name, then url)
func (m releaseManifest) canonicalPayloadV2() ([]byte, error) {
	for _, field := range []struct {
		name  string
		value string
	}{
		{"version", m.Version},
		{"lite_version", m.LiteVersion},
		{"build", m.Build},
		{"published_at", m.PublishedAt},
		{"url", m.URL},
		{"sha256", m.SHA256},
	} {
		if strings.ContainsAny(field.value, "\r\n") {
			return nil, fmt.Errorf("%w: 清单字段 %s 包含非法换行符", ErrManifestSignature, field.name)
		}
	}

	files := make([]releaseEntry, len(m.Files))
	copy(files, m.Files)
	for _, f := range files {
		for _, v := range []string{f.Kind, f.Name, f.Version, f.SHA256, f.URL} {
			if strings.ContainsAny(v, "\r\n|") {
				return nil, fmt.Errorf("%w: 清单文件项包含非法分隔字符", ErrManifestSignature)
			}
		}
	}
	sort.SliceStable(files, func(i, j int) bool {
		ki, kj := strings.TrimSpace(files[i].Kind), strings.TrimSpace(files[j].Kind)
		if ki != kj {
			return ki < kj
		}
		ni, nj := strings.TrimSpace(files[i].Name), strings.TrimSpace(files[j].Name)
		if ni != nj {
			return ni < nj
		}
		return strings.TrimSpace(files[i].URL) < strings.TrimSpace(files[j].URL)
	})

	var b strings.Builder
	b.WriteString("ZTEPLUS-MANIFEST-V2\n")
	fmt.Fprintf(&b, "version=%s\n", strings.TrimSpace(m.Version))
	fmt.Fprintf(&b, "lite_version=%s\n", strings.TrimSpace(m.LiteVersion))
	fmt.Fprintf(&b, "build=%s\n", strings.TrimSpace(m.Build))
	fmt.Fprintf(&b, "published_at=%s\n", strings.TrimSpace(m.PublishedAt))
	fmt.Fprintf(&b, "url=%s\n", strings.TrimSpace(m.URL))
	fmt.Fprintf(&b, "sha256=%s\n", strings.ToLower(strings.TrimSpace(m.SHA256)))
	fmt.Fprintf(&b, "size=%d\n", m.Size)
	for _, f := range files {
		fmt.Fprintf(&b, "file=%s|%s|%s|%s|%s\n",
			strings.TrimSpace(f.Kind),
			strings.TrimSpace(f.Name),
			strings.TrimSpace(f.Version),
			strings.ToLower(strings.TrimSpace(f.SHA256)),
			strings.TrimSpace(f.URL))
	}
	return []byte(b.String()), nil
}

func (m releaseManifest) hasV2Fields() bool {
	if strings.TrimSpace(m.ManifestSignatureV2) != "" || strings.TrimSpace(m.LiteVersion) != "" {
		return true
	}
	for _, f := range m.Files {
		if strings.TrimSpace(f.Version) != "" {
			return true
		}
	}
	return false
}

func decodeEd25519PublicKey(raw string) (ed25519.PublicKey, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil, errors.New("空的 Ed25519 公钥")
	}
	if len(s) == 64 {
		if b, err := hex.DecodeString(s); err == nil && len(b) == ed25519.PublicKeySize {
			return ed25519.PublicKey(b), nil
		}
	}
	for _, enc := range []*base64.Encoding{
		base64.StdEncoding,
		base64.RawStdEncoding,
		base64.URLEncoding,
		base64.RawURLEncoding,
	} {
		if b, err := enc.DecodeString(s); err == nil {
			if len(b) != ed25519.PublicKeySize {
				return nil, fmt.Errorf("Ed25519 公钥长度无效（got %d, want %d）", len(b), ed25519.PublicKeySize)
			}
			return ed25519.PublicKey(b), nil
		}
	}
	return nil, errors.New("Ed25519 公钥格式无效")
}

func decodeEd25519Signature(raw string) ([]byte, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil, errors.New("空的 Ed25519 签名")
	}
	if len(s) == 128 {
		if b, err := hex.DecodeString(s); err == nil && len(b) == ed25519.SignatureSize {
			return b, nil
		}
	}
	for _, enc := range []*base64.Encoding{
		base64.StdEncoding,
		base64.RawStdEncoding,
		base64.URLEncoding,
		base64.RawURLEncoding,
	} {
		if b, err := enc.DecodeString(s); err == nil {
			if len(b) != ed25519.SignatureSize {
				return nil, fmt.Errorf("Ed25519 签名长度无效（got %d, want %d）", len(b), ed25519.SignatureSize)
			}
			return b, nil
		}
	}
	return nil, errors.New("Ed25519 签名格式无效")
}

func resolveManifestVerifyKeys(overrides []string) ([]ed25519.PublicKey, error) {
	if len(overrides) > 0 {
		keys := make([]ed25519.PublicKey, 0, len(overrides))
		for _, k := range overrides {
			pub, err := decodeEd25519PublicKey(k)
			if err != nil {
				return nil, fmt.Errorf("%w: %v", ErrManifestSignature, err)
			}
			keys = append(keys, pub)
		}
		return keys, nil
	}
	pub, err := decodeEd25519PublicKey(BuiltinReleasePublicKey)
	if err != nil {
		return nil, fmt.Errorf("%w: 内置发布公钥无效: %v", ErrManifestSignature, err)
	}
	return []ed25519.PublicKey{pub}, nil
}

// validateReleaseManifest checks required SHA-256 digests on every entry and
// verifies the canonical Ed25519 manifest_signature according to policy.
func validateReleaseManifest(m releaseManifest, manifestURL string, opts InstallOptions) error {
	if len(m.Files) == 0 && strings.TrimSpace(m.URL) == "" {
		return fmt.Errorf("workflow: 发布清单没有文件列表")
	}
	// Require non-empty 64-hex SHA-256 on top-level artifact when present, and
	// on EVERY files[] entry so no entry can silently bypass digest pinning.
	if strings.TrimSpace(m.URL) != "" {
		if !isValidSHA256Hex(m.SHA256) {
			return fmt.Errorf("workflow: 发布清单顶层 sha256 缺失或格式无效（必须为 64 位十六进制）")
		}
	}
	for _, f := range m.Files {
		label := firstNonEmpty(strings.TrimSpace(f.Name), strings.TrimSpace(f.Kind), "unknown")
		if strings.TrimSpace(f.URL) == "" {
			return fmt.Errorf("workflow: 发布清单文件 %s 缺少下载地址", label)
		}
		if !isValidSHA256Hex(f.SHA256) {
			return fmt.Errorf("workflow: 发布清单文件 %s 的 sha256 缺失或格式无效（必须为 64 位十六进制）", label)
		}
	}

	requireSig := isOfficialManifestURL(manifestURL) || opts.RequireManifestSignature
	sigText := strings.TrimSpace(m.ManifestSignature)
	sigV2Text := strings.TrimSpace(m.ManifestSignatureV2)
	requireV2 := m.hasV2Fields()

	if requireSig {
		if sigText == "" {
			return fmt.Errorf("%w: 官方发布清单缺少 manifest_signature", ErrManifestSignature)
		}
	} else if opts.AllowUnsignedManifest || (sigText == "" && !requireV2) {
		return nil
	}

	if sigText == "" {
		return fmt.Errorf("%w: 发布清单缺少 manifest_signature", ErrManifestSignature)
	}
	sigBytes, err := decodeEd25519Signature(sigText)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrManifestSignature, err)
	}
	payload, err := m.canonicalPayload()
	if err != nil {
		return err
	}
	keys, err := resolveManifestVerifyKeys(opts.ReleasePublicKeys)
	if err != nil {
		return err
	}
	v1OK := false
	for _, pub := range keys {
		if ed25519.Verify(pub, payload, sigBytes) {
			v1OK = true
			break
		}
	}
	if !v1OK {
		return fmt.Errorf("%w: manifest_signature 与清单内容或发布公钥不匹配", ErrManifestSignature)
	}

	if !requireV2 {
		return nil
	}
	if sigV2Text == "" {
		return fmt.Errorf("%w: 发布清单包含版本扩展字段但缺少 manifest_signature_v2", ErrManifestSignature)
	}
	sigV2Bytes, err := decodeEd25519Signature(sigV2Text)
	if err != nil {
		return fmt.Errorf("%w: manifest_signature_v2 格式无效: %v", ErrManifestSignature, err)
	}
	payloadV2, err := m.canonicalPayloadV2()
	if err != nil {
		return err
	}
	for _, pub := range keys {
		if ed25519.Verify(pub, payloadV2, sigV2Bytes) {
			return nil
		}
	}
	return fmt.Errorf("%w: manifest_signature_v2 与清单内容或发布公钥不匹配", ErrManifestSignature)
}
