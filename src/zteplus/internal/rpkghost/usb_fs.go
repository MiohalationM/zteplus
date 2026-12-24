package rpkghost

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"zteplus/internal/rpkg"
	"zteplus/internal/usbstore"
)

func openUSBPluginsRoot(mountPoint, volID string, create bool) (metaRoot, pluginsRoot *os.Root, err error) {
	metaRoot, err = usbstore.VerifyVolumeAt(mountPoint, volID)
	if err != nil {
		return nil, nil, err
	}
	info, err := metaRoot.Lstat("plugins")
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) || !create {
			_ = metaRoot.Close()
			return nil, nil, err
		}
		if mkErr := metaRoot.Mkdir("plugins", 0o755); mkErr != nil && !errors.Is(mkErr, os.ErrExist) {
			_ = metaRoot.Close()
			return nil, nil, mkErr
		}
		info, err = metaRoot.Lstat("plugins")
		if err != nil {
			_ = metaRoot.Close()
			return nil, nil, err
		}
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		_ = metaRoot.Close()
		return nil, nil, fmt.Errorf("%w: .zteplus/plugins 不是普通目录或为符号链接", ErrUSBIntegrity)
	}
	pluginsRoot, err = metaRoot.OpenRoot("plugins")
	if err != nil {
		_ = metaRoot.Close()
		return nil, nil, err
	}
	openedInfo, err := pluginsRoot.Stat(".")
	if err != nil || !openedInfo.IsDir() || !os.SameFile(info, openedInfo) {
		_ = pluginsRoot.Close()
		_ = metaRoot.Close()
		if err != nil {
			return nil, nil, err
		}
		return nil, nil, fmt.Errorf("%w: .zteplus/plugins 在打开期间发生变化", ErrUSBIntegrity)
	}
	return metaRoot, pluginsRoot, nil
}

func openUSBPluginRoot(mountPoint, volID, id string, create bool) (metaRoot, pluginsRoot, pluginRoot *os.Root, err error) {
	if !rpkg.ValidID(id) {
		return nil, nil, nil, fmt.Errorf("rpkg: invalid plugin id %q", id)
	}
	metaRoot, pluginsRoot, err = openUSBPluginsRoot(mountPoint, volID, create)
	if err != nil {
		return nil, nil, nil, err
	}
	info, err := pluginsRoot.Lstat(id)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) || !create {
			_ = pluginsRoot.Close()
			_ = metaRoot.Close()
			return nil, nil, nil, err
		}
		if mkErr := pluginsRoot.Mkdir(id, 0o755); mkErr != nil && !errors.Is(mkErr, os.ErrExist) {
			_ = pluginsRoot.Close()
			_ = metaRoot.Close()
			return nil, nil, nil, mkErr
		}
		info, err = pluginsRoot.Lstat(id)
		if err != nil {
			_ = pluginsRoot.Close()
			_ = metaRoot.Close()
			return nil, nil, nil, err
		}
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		_ = pluginsRoot.Close()
		_ = metaRoot.Close()
		return nil, nil, nil, fmt.Errorf("%w: .zteplus/plugins/%s 不是普通目录或为符号链接", ErrUSBIntegrity, id)
	}
	pluginRoot, err = pluginsRoot.OpenRoot(id)
	if err != nil {
		_ = pluginsRoot.Close()
		_ = metaRoot.Close()
		return nil, nil, nil, err
	}
	openedInfo, err := pluginRoot.Stat(".")
	if err != nil || !openedInfo.IsDir() || !os.SameFile(info, openedInfo) {
		_ = pluginRoot.Close()
		_ = pluginsRoot.Close()
		_ = metaRoot.Close()
		if err != nil {
			return nil, nil, nil, err
		}
		return nil, nil, nil, fmt.Errorf("%w: .zteplus/plugins/%s 在打开期间发生变化", ErrUSBIntegrity, id)
	}
	return metaRoot, pluginsRoot, pluginRoot, nil
}

func openSubdirNoSymlink(parent *os.Root, name string, create bool) (*os.Root, error) {
	info, err := parent.Lstat(name)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) || !create {
			return nil, err
		}
		if mkErr := parent.Mkdir(name, 0o755); mkErr != nil && !errors.Is(mkErr, os.ErrExist) {
			return nil, mkErr
		}
		info, err = parent.Lstat(name)
		if err != nil {
			return nil, err
		}
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return nil, fmt.Errorf("%w: %s 不是普通目录或为符号链接", ErrUSBIntegrity, name)
	}
	sub, err := parent.OpenRoot(name)
	if err != nil {
		return nil, err
	}
	openedInfo, err := sub.Stat(".")
	if err != nil || !openedInfo.IsDir() || !os.SameFile(info, openedInfo) {
		_ = sub.Close()
		if err != nil {
			return nil, err
		}
		return nil, fmt.Errorf("%w: %s 在打开期间发生变化", ErrUSBIntegrity, name)
	}
	return sub, nil
}

func removeUSBPluginDir(mountPoint, volID, id string) error {
	if !rpkg.ValidID(id) {
		return fmt.Errorf("rpkg: invalid plugin id %q", id)
	}
	metaRoot, pluginsRoot, err := openUSBPluginsRoot(mountPoint, volID, false)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	defer metaRoot.Close()
	defer pluginsRoot.Close()

	info, err := pluginsRoot.Lstat(id)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return fmt.Errorf("%w: 拒绝清理符号链接或非目录 .zteplus/plugins/%s", ErrUSBIntegrity, id)
	}
	return pluginsRoot.RemoveAll(id)
}

func ensureUSBNoOrphanDir(mountPoint, volID, id string) error {
	if !rpkg.ValidID(id) {
		return fmt.Errorf("rpkg: invalid plugin id %q", id)
	}
	metaRoot, pluginsRoot, err := openUSBPluginsRoot(mountPoint, volID, true)
	if err != nil {
		return err
	}
	defer metaRoot.Close()
	defer pluginsRoot.Close()

	info, err := pluginsRoot.Lstat(id)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return fmt.Errorf("%w: .zteplus/plugins/%s 不是普通目录或为符号链接", ErrUSBIntegrity, id)
	}
	quarantine := ".orphan-" + id + "-" + newNonce()[:8]
	if err := pluginsRoot.Rename(id, quarantine); err != nil {
		return pluginsRoot.RemoveAll(id)
	}
	return pluginsRoot.RemoveAll(quarantine)
}

func readRegularFileFromRoot(root *os.Root, rel string, maxBytes int64) ([]byte, error) {
	clean, err := rpkg.SafeRelPath(rel)
	if err != nil {
		return nil, err
	}
	info, err := root.Lstat(clean)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: %s 不是普通文件", ErrUSBIntegrity, clean)
	}
	if maxBytes > 0 && info.Size() > maxBytes {
		return nil, fmt.Errorf("%w: %s 超过大小上限", ErrUSBIntegrity, clean)
	}
	f, err := root.Open(clean)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fInfo, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fInfo.Mode().IsRegular() || !os.SameFile(info, fInfo) {
		return nil, fmt.Errorf("%w: %s 在读取期间发生变化", ErrUSBIntegrity, clean)
	}
	if maxBytes > 0 {
		raw, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
		if err != nil {
			return nil, err
		}
		if int64(len(raw)) > maxBytes {
			return nil, fmt.Errorf("%w: %s 超过大小上限", ErrUSBIntegrity, clean)
		}
		return raw, nil
	}
	return io.ReadAll(f)
}

func fileSHA256InRoot(root *os.Root, rel string) (string, error) {
	clean, err := rpkg.SafeRelPath(rel)
	if err != nil {
		return "", err
	}
	info, err := root.Lstat(clean)
	if err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() {
		return "", fmt.Errorf("%w: %s 不是普通文件", ErrUSBIntegrity, clean)
	}
	f, err := root.Open(clean)
	if err != nil {
		return "", err
	}
	defer f.Close()
	fInfo, err := f.Stat()
	if err != nil {
		return "", err
	}
	if !fInfo.Mode().IsRegular() || !os.SameFile(info, fInfo) {
		return "", fmt.Errorf("%w: %s 在校验期间发生变化", ErrUSBIntegrity, clean)
	}
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func entryFileRel(m rpkg.Manifest) string {
	if m.Entry == "" {
		return ""
	}
	if m.EntryMode == rpkg.EntryModeXZRuntime {
		return m.Entry + ".xz"
	}
	return m.Entry
}

func computeEntrySHA256(pkgDir string, m rpkg.Manifest) (string, error) {
	rel := entryFileRel(m)
	if rel == "" {
		return "", nil
	}
	return fileSHA256(filepath.Join(pkgDir, filepath.FromSlash(rel)))
}

func computeEntrySHA256InRoot(slotRoot *os.Root, m rpkg.Manifest) (string, error) {
	rel := entryFileRel(m)
	if rel == "" {
		return "", nil
	}
	return fileSHA256InRoot(slotRoot, rel)
}

func (m *Manager) verifyUSBSlotLocked(rec *pluginRecord, slotName, expectedVer, expectedEntrySHA string) (rpkg.Manifest, error) {
	mnt, _, _, ok := m.usbActiveForLocked(rec)
	if !ok {
		return rpkg.Manifest{}, ErrUSBUnavailable
	}
	metaRoot, pluginsRoot, pluginRoot, err := openUSBPluginRoot(mnt, rec.USBVolumeID, rec.ID, false)
	if err != nil {
		return rpkg.Manifest{}, fmt.Errorf("%w: %v", ErrUSBIntegrity, err)
	}
	defer metaRoot.Close()
	defer pluginsRoot.Close()
	defer pluginRoot.Close()

	// Ensure data/ is not a symlink either if it exists.
	if dInfo, derr := pluginRoot.Lstat("data"); derr == nil {
		if dInfo.Mode()&os.ModeSymlink != 0 || !dInfo.IsDir() {
			return rpkg.Manifest{}, fmt.Errorf("%w: data 不是普通目录或为符号链接", ErrUSBIntegrity)
		}
	}

	slotRoot, err := openSubdirNoSymlink(pluginRoot, slotName, false)
	if err != nil {
		return rpkg.Manifest{}, fmt.Errorf("%w: %v", ErrUSBIntegrity, err)
	}
	defer slotRoot.Close()

	manifestRaw, err := readRegularFileFromRoot(slotRoot, "manifest.json", rpkg.MaxManifestSize)
	if err != nil {
		return rpkg.Manifest{}, fmt.Errorf("%w: 读取 manifest.json 失败: %v", ErrUSBIntegrity, err)
	}
	manifest, err := rpkg.ParseManifest(manifestRaw)
	if err != nil {
		return rpkg.Manifest{}, fmt.Errorf("%w: manifest.json 无效: %v", ErrUSBIntegrity, err)
	}
	if manifest.ID != rec.ID || (expectedVer != "" && manifest.Version != expectedVer) {
		return rpkg.Manifest{}, fmt.Errorf("%w: ID 或版本不匹配 (%s@%s != %s@%s)", ErrUSBIntegrity, manifest.ID, manifest.Version, rec.ID, expectedVer)
	}
	if slotName == "pkg" && (manifest.Entry != rec.Manifest.Entry || manifest.EntryMode != rec.Manifest.EntryMode) {
		return rpkg.Manifest{}, fmt.Errorf("%w: 入口声明被篡改", ErrUSBIntegrity)
	}
	if expectedEntrySHA != "" {
		gotSHA, err := computeEntrySHA256InRoot(slotRoot, manifest)
		if err != nil {
			return rpkg.Manifest{}, fmt.Errorf("%w: 读取入口文件失败: %v", ErrUSBIntegrity, err)
		}
		if gotSHA != expectedEntrySHA {
			return rpkg.Manifest{}, fmt.Errorf("%w: 入口文件摘要不匹配", ErrUSBIntegrity)
		}
	}
	return manifest, nil
}

func isSecretField(f rpkg.UIField) bool {
	return f.Secret || f.Type == "secret" || f.Type == "password"
}

func schemaSecretKeys(schema *rpkg.UISchema) []string {
	if schema == nil {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	for _, f := range schema.AllFields() {
		if isSecretField(f) && f.Key != "" && !seen[f.Key] {
			seen[f.Key] = true
			out = append(out, f.Key)
		}
	}
	sort.Strings(out)
	return out
}

func unionStrings(a, b []string) []string {
	if len(a) == 0 && len(b) == 0 {
		return nil
	}
	seen := make(map[string]bool, len(a)+len(b))
	out := make([]string, 0, len(a)+len(b))
	for _, s := range a {
		if s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	for _, s := range b {
		if s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}

func cloneUISchema(schema *rpkg.UISchema) *rpkg.UISchema {
	if schema == nil {
		return nil
	}
	raw, err := json.Marshal(schema)
	if err != nil {
		return nil
	}
	var cp rpkg.UISchema
	if err := json.Unmarshal(raw, &cp); err != nil {
		return nil
	}
	return &cp
}

// scrubValuesForSchemaUpgrade drops any key from oldVals that is either not
// declared in newSchema OR was previously marked secret (in oldSchema or
// prevSecretKeys) and is no longer marked secret in newSchema.
func scrubValuesForSchemaUpgrade(oldVals map[string]any, oldSchema *rpkg.UISchema, prevSecretKeys []string, newSchema *rpkg.UISchema) map[string]any {
	out := map[string]any{}
	if newSchema == nil {
		return out
	}
	oldSecrets := map[string]bool{}
	for _, k := range prevSecretKeys {
		if k != "" {
			oldSecrets[k] = true
		}
	}
	for _, k := range schemaSecretKeys(oldSchema) {
		oldSecrets[k] = true
	}
	newFields := map[string]rpkg.UIField{}
	for _, f := range newSchema.AllFields() {
		newFields[f.Key] = f
	}
	for k, v := range oldVals {
		nf, declared := newFields[k]
		if !declared {
			continue
		}
		if oldSecrets[k] && !isSecretField(nf) {
			continue
		}
		out[k] = v
	}
	// Populate defaults for newly introduced fields that aren't present and
	// were not scrubbed due to secret downgrade.
	for _, f := range newSchema.AllFields() {
		if _, exists := out[f.Key]; exists {
			continue
		}
		if oldSecrets[f.Key] && !isSecretField(f) {
			continue
		}
		if _, hadOld := oldVals[f.Key]; !hadOld && f.Default != nil {
			out[f.Key] = f.Default
		}
	}
	return out
}

func isSensitiveSummaryKey(key string) bool {
	lower := strings.ToLower(strings.TrimSpace(key))
	if lower == "" {
		return false
	}
	for _, pat := range []string{
		"token",
		"secret",
		"password",
		"passwd",
		"key",
		"auth",
		"cookie",
		"credential",
	} {
		if strings.Contains(lower, pat) {
			return true
		}
	}
	return false
}

// SanitizeMCPSummary returns a deep-cleaned copy of sum safe for exposure over
// MCP tools. Text, metric keys, and metric values are sanitized with
// SanitizeMCPError, and values whose key matches sensitive patterns are redacted.
func SanitizeMCPSummary(sum *RuntimeSummary) *RuntimeSummary {
	if sum == nil {
		return nil
	}
	cp := &RuntimeSummary{
		Text:      SanitizeMCPError(sum.Text),
		UpdatedAt: sum.UpdatedAt,
	}
	if len(sum.Metrics) > 0 {
		clean := make(map[string]string, len(sum.Metrics))
		for k, v := range sum.Metrics {
			ck := SanitizeMCPError(k)
			if ck == "" {
				continue
			}
			if isSensitiveSummaryKey(k) || isSensitiveSummaryKey(ck) {
				clean[ck] = "[REDACTED]"
			} else {
				clean[ck] = SanitizeMCPError(v)
			}
		}
		if len(clean) > 0 {
			cp.Metrics = clean
		}
	}
	return cp
}

func clonePendingUSBCleanup(in map[string][]string) map[string][]string {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string][]string, len(in))
	for volID, ids := range in {
		if volID == "" || len(ids) == 0 {
			continue
		}
		out[volID] = slices.Clone(ids)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func dirSizeBytesInRoot(root *os.Root) int64 {
	var total int64
	var walk func(rel string)
	walk = func(rel string) {
		f, err := root.Open(rel)
		if err != nil {
			return
		}
		entries, err := f.ReadDir(-1)
		_ = f.Close()
		if err != nil {
			return
		}
		for _, e := range entries {
			if e.Type()&os.ModeSymlink != 0 {
				continue
			}
			child := e.Name()
			if rel != "." {
				child = rel + "/" + e.Name()
			}
			if e.IsDir() {
				walk(child)
				continue
			}
			if info, ierr := e.Info(); ierr == nil && info.Mode().IsRegular() {
				total += info.Size()
			}
		}
	}
	walk(".")
	return total
}
