package workflow

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// LocalPackageInfo deliberately contains no path, URL, or manifest text.
type LocalPackageInfo struct {
	SHA256   string `json:"sha256"`
	Size     int64  `json:"size"`
	Official bool   `json:"official"`
	Version  string `json:"version,omitempty"`
}

func readRegularBounded(path string, limit int64) ([]byte, error) {
	fi, err := os.Lstat(path)
	if err != nil || !fi.Mode().IsRegular() || fi.Size() <= 0 || fi.Size() > limit {
		return nil, errors.New("文件应为大小合规的普通文件")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !os.SameFile(opened, fi) {
		return nil, errors.New("文件已变化")
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || int64(len(data)) != fi.Size() {
		return nil, errors.New("读取时文件已变化")
	}
	return data, nil
}

func inspectPackage(path string, lite bool, data []byte, keys []string) LocalPackageInfo {
	info := LocalPackageInfo{Size: int64(len(data)), SHA256: fmt.Sprintf("%x", sha256.Sum256(data))}
	kind, name := "zteplus", "zteplus.xz"
	if lite {
		kind, name = "zteplus-lite", "zteplus-lite-arm5.xz"
	}
	if filepath.Base(path) != name {
		return info
	}
	raw, err := readRegularBounded(filepath.Join(filepath.Dir(path), "manifest.json"), 1<<20)
	var m releaseManifest
	if err != nil || json.Unmarshal(raw, &m) != nil || validateReleaseManifest(m, DefaultManifestURL, InstallOptions{ReleasePublicKeys: keys}) != nil {
		return info
	}
	hits := 0
	for _, e := range m.Files {
		if e.Name != name && e.Kind != kind {
			continue
		}
		if e.Name != name || e.Kind != kind || !strings.EqualFold(info.SHA256, e.SHA256) {
			return info
		}
		hits++
	}
	if hits != 1 {
		return info
	}
	version := m.Version
	if lite {
		e, _ := m.pick(kind)
		version = firstNonEmpty(e.Version, m.LiteVersion)
		if m.LiteVersion != "" && m.LiteVersion != version {
			return info
		}
	} else if (m.Size > 0 && m.Size != info.Size) || !strings.EqualFold(m.SHA256, info.SHA256) {
		return info
	}
	if strings.TrimSpace(version) == "" || strings.ContainsAny(version, "\r\n") {
		return info
	}
	info.Official = true
	info.Version = version
	return info
}

func PreviewLocalPackage(path string, lite bool) (LocalPackageInfo, error) {
	if !strings.EqualFold(filepath.Ext(path), ".xz") {
		return LocalPackageInfo{}, errors.New("请选择 .xz 安装包")
	}
	data, err := readRegularBounded(path, 32<<20)
	if err != nil || !bytes.HasPrefix(data, []byte{0xfd, '7', 'z', 'X', 'Z', 0}) {
		return LocalPackageInfo{}, errors.New("安装包不是有效的 XZ 文件")
	}
	return inspectPackage(path, lite, data, nil), nil
}

func readInstallPackage(opts InstallOptions, lite bool) ([]byte, error) {
	data, err := readRegularBounded(opts.ZteplusXZPath, 32<<20)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrLocalPackageValidation, err)
	}
	// A CLI path explicitly supplied by a local operator remains supported.
	if opts.RequireLocalReview {
		info := inspectPackage(opts.ZteplusXZPath, lite, data, nil)
		if info.SHA256 != opts.ReviewedSHA256 || (!info.Official && !opts.AcceptCustomPackage) {
			return nil, fmt.Errorf("%w: 安装包或签名清单已变化，请重新选择并核对来源", ErrLocalPackageValidation)
		}
	}
	return data, nil
}
