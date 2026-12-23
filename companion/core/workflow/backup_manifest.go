package workflow

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"unicode"
	"unicode/utf8"
)

const maxBackupConfigSize = 2 << 20

type backupRoot interface {
	Lstat(string) (os.FileInfo, error)
	OpenFile(string, int, os.FileMode) (*os.File, error)
	Close() error
}

func checkedBackupRoot(dir string) (backupRoot, error) {
	dir = filepath.Clean(dir)
	before, err := os.Lstat(dir)
	if err != nil {
		return nil, err
	}
	if !before.IsDir() || before.Mode()&os.ModeSymlink != 0 {
		return nil, errors.New("workflow: backup must be a directory, not a link")
	}
	root, err := openBackupRoot(dir)
	if err != nil {
		return nil, err
	}
	opened, err := root.Lstat(".")
	if err != nil || !os.SameFile(before, opened) {
		root.Close()
		return nil, errors.New("workflow: backup directory changed")
	}
	return root, nil
}

// All cold backups use sibling files. Reject path components, alternate
// streams and ambiguous Windows names even when verifying on another OS.
func backupFilename(name string) bool {
	if !filepath.IsLocal(name) || name != strings.TrimSpace(name) || strings.HasSuffix(name, ".") ||
		strings.ContainsAny(name, `/\:*?"<>|`) || strings.IndexFunc(name, unicode.IsControl) >= 0 {
		return false
	}
	base, _, _ := strings.Cut(name, ".")
	base = strings.ToUpper(strings.TrimSpace(base))
	switch base {
	case "CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$":
		return false
	}
	if strings.HasPrefix(base, "COM") || strings.HasPrefix(base, "LPT") {
		return len(base) != 4 || base[3] < '0' || base[3] > '9'
	}
	return true
}

func openBackupFile(root backupRoot, name string) (*os.File, os.FileInfo, error) {
	if !backupFilename(name) {
		return nil, nil, errors.New("workflow: invalid backup file name")
	}
	before, err := root.Lstat(name)
	if err != nil {
		return nil, nil, err
	}
	if !before.Mode().IsRegular() {
		return nil, nil, errors.New("workflow: backup entries must be regular files")
	}
	f, err := root.OpenFile(name, backupReadFlags, 0)
	if err != nil {
		return nil, nil, err
	}
	opened, err := f.Stat()
	if err != nil || !opened.Mode().IsRegular() || !os.SameFile(before, opened) || !singleBackupLink(f, opened) {
		f.Close()
		return nil, nil, errors.New("workflow: backup file changed or has additional links")
	}
	return f, opened, nil
}

func readBackupFile(root backupRoot, name string, limit int64) ([]byte, error) {
	f, info, err := openBackupFile(root, name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if info.Size() > limit {
		return nil, errors.New("workflow: backup file too large")
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) != info.Size() {
		return nil, errors.New("workflow: backup file size changed")
	}
	return data, nil
}

func readBackupSibling(dir, name string, limit int64) ([]byte, error) {
	root, err := checkedBackupRoot(dir)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	return readBackupFile(root, name, limit)
}

func manifestCovers(m Manifest, name string, data []byte) bool {
	for _, entry := range m.Files {
		if entry.Path == name && int64(len(data)) == entry.Size {
			sum := sha256.Sum256(data)
			return strings.EqualFold(entry.SHA256, hex.EncodeToString(sum[:]))
		}
	}
	return false
}

// encoding/json otherwise accepts duplicate fields, including keys that
// differ only by case. Reject those before interpreting ownership or paths.
func uniqueManifestKeys(d *json.Decoder, depth int) bool {
	if depth > 16 {
		return false
	}
	tok, err := d.Token()
	if err != nil {
		return false
	}
	if tok != json.Delim('{') && tok != json.Delim('[') {
		return true
	}
	seen := make(map[string]bool)
	for d.More() {
		if tok == json.Delim('{') {
			key, err := d.Token()
			name, ok := key.(string)
			name = strings.ToUpper(name)
			if err != nil || !ok || seen[name] {
				return false
			}
			seen[name] = true
		}
		if !uniqueManifestKeys(d, depth+1) {
			return false
		}
	}
	_, err = d.Token()
	return err == nil
}

func readBackupManifest(root backupRoot) (Manifest, error) {
	data, err := readBackupFile(root, "manifest.json", 1<<20)
	if err != nil {
		return Manifest{}, fmt.Errorf("workflow: cannot read the manifest: %w", err)
	}
	// Legacy backups may omit the checksum. Never treat a broken link or
	// disappearance after the initial check as an absent checksum.
	if _, err := root.Lstat("manifest.sha256"); err == nil {
		raw, err := readBackupFile(root, "manifest.sha256", 4096)
		if err != nil {
			return Manifest{}, fmt.Errorf("workflow: cannot read manifest.sha256: %w", err)
		}
		fields := strings.Fields(string(raw))
		sum := sha256.Sum256(data)
		if len(fields) == 0 || len(fields) > 2 || len(fields) == 2 && strings.TrimPrefix(fields[1], "*") != "manifest.json" ||
			!strings.EqualFold(fields[0], hex.EncodeToString(sum[:])) {
			return Manifest{}, errors.New("workflow: manifest.sha256 digest mismatch or invalid record")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return Manifest{}, err
	}
	if !utf8.Valid(data) || !uniqueManifestKeys(json.NewDecoder(bytes.NewReader(data)), 0) {
		return Manifest{}, errors.New("workflow: malformed manifest or duplicate JSON key")
	}
	var m Manifest
	if err := json.Unmarshal(data, &m); err != nil {
		return Manifest{}, fmt.Errorf("workflow: malformed manifest: %w", err)
	}
	if len(m.Files) == 0 || len(m.Files) > 128 {
		return Manifest{}, errors.New("workflow: unexpected backup file count")
	}
	seen := map[string]bool{"MANIFEST.JSON": true, "MANIFEST.SHA256": true}
	for _, entry := range m.Files {
		key := strings.ToUpper(entry.Path)
		if !backupFilename(entry.Path) || seen[key] || entry.Size < 0 ||
			len(entry.SHA256) != 64 || !isValidSHA256Hex(entry.SHA256) {
			return Manifest{}, errors.New("workflow: invalid or duplicate backup manifest entry")
		}
		seen[key] = true
	}
	return m, nil
}

// Capture only the explicitly selected entry while hashing. An absent
// selection returns nil, so legacy standalone restores can warn separately.
func verifyBackupManifest(dir, selected string, limit int64) (Manifest, []byte, error) {
	root, err := checkedBackupRoot(dir)
	if err != nil {
		return Manifest{}, nil, err
	}
	defer root.Close()
	m, err := readBackupManifest(root)
	if err != nil {
		return Manifest{}, nil, err
	}
	var selectedData []byte
	var files []os.FileInfo
	for _, entry := range m.Files {
		f, info, err := openBackupFile(root, entry.Path)
		if err != nil {
			return Manifest{}, nil, fmt.Errorf("workflow: cannot open backup entry %q: %w", entry.Path, err)
		}
		for _, other := range files {
			if os.SameFile(other, info) {
				f.Close()
				return Manifest{}, nil, errors.New("workflow: duplicate backup file identity")
			}
		}
		files = append(files, info)
		capture := entry.Path == selected
		if !capture && strings.EqualFold(entry.Path, selected) {
			f.Close()
			return Manifest{}, nil, errors.New("workflow: ambiguous backup file name")
		}
		if info.Size() != entry.Size || capture && (entry.Size == 0 || entry.Size > limit) {
			f.Close()
			return Manifest{}, nil, fmt.Errorf("workflow: invalid backup size for %q", entry.Path)
		}
		h := sha256.New()
		dst := io.Writer(h)
		var buf bytes.Buffer
		if capture {
			dst = io.MultiWriter(h, &buf)
		}
		n, readErr := io.Copy(dst, io.LimitReader(f, entry.Size))
		after, statErr := f.Stat()
		f.Close()
		if readErr != nil || statErr != nil || n != entry.Size || after.Size() != n ||
			!strings.EqualFold(hex.EncodeToString(h.Sum(nil)), entry.SHA256) {
			return Manifest{}, nil, fmt.Errorf("workflow: manifest digest or size mismatch for %q", entry.Path)
		}
		if capture {
			selectedData = buf.Bytes()
		}
	}
	return m, selectedData, nil
}
