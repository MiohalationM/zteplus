package localui

import (
	"bufio"
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"

	"zteplus-companion/core/workflow"
)

// discoveredItem is a local key, package, or binary found automatically.
type discoveredItem struct {
	Label string `json:"label"`
	Path  string `json:"path"`
}

// discoveryReport summarizes automatically detected local resources so users
// never have to type file paths manually.
type discoveryReport struct {
	Platform            string           `json:"platform"`
	StorageMode         string           `json:"storage_mode"`
	WorkDir             string           `json:"work_dir"`
	ProfileDir          string           `json:"profile_dir"`
	LegacyWorkDir       string           `json:"legacy_work_dir,omitempty"`
	BackupsDir          string           `json:"backups_dir"`
	KeysDir             string           `json:"keys_dir"`
	SSHKeys             []discoveredItem `json:"ssh_keys"`
	Dropbear            []discoveredItem `json:"dropbear"`
	ZteplusXZ           []discoveredItem `json:"zteplus_xz"`
	ZteplusLiteXZs      []discoveredItem `json:"zteplus_lite_xzs"`
	ConfigBins          []discoveredItem `json:"config_bins"`
	DefaultKey          string           `json:"default_key,omitempty"`
	DefaultZte          string           `json:"default_zteplus_xz,omitempty"`
	DefaultZteLite      string           `json:"default_zteplus_lite_xz,omitempty"`
	DefaultZteLiteARM64 string           `json:"default_zteplus_lite_arm64_xz,omitempty"`
	DefaultDrop         string           `json:"default_dropbear,omitempty"`
}

func searchRoots(workDir, platform string) []string {
	var roots []string
	seen := map[string]bool{}
	add := func(p string) {
		if p == "" {
			return
		}
		abs, err := filepath.Abs(p)
		if err != nil {
			abs = filepath.Clean(p)
		}
		key := strings.ToLower(abs)
		if !seen[key] {
			seen[key] = true
			roots = append(roots, abs)
		}
	}
	add(workDir)
	if isMobilePlatform(platform) {
		return roots
	}
	if exe, err := os.Executable(); err == nil {
		exeDir := filepath.Dir(exe)
		add(exeDir)
		add(filepath.Dir(exeDir))
	}
	if cwd, err := os.Getwd(); err == nil {
		add(cwd)
		add(filepath.Dir(cwd))
	}
	return roots
}

// looksLikePrivateKey checks the first line of a small file for an OpenSSH /
// PEM private key header without ever returning or logging its contents.
func looksLikePrivateKey(path string) bool {
	fi, err := os.Stat(path)
	if err != nil || fi.IsDir() || fi.Size() == 0 || fi.Size() > 32*1024 {
		return false
	}
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	if !sc.Scan() {
		return false
	}
	line := strings.TrimSpace(sc.Text())
	return strings.HasPrefix(line, "-----BEGIN ") && strings.Contains(line, "PRIVATE KEY-----")
}

func bytesLookLikePrivateKey(data []byte) bool {
	if len(data) == 0 || len(data) > 64*1024 {
		return false
	}
	nl := bytes.IndexByte(data, '\n')
	first := data
	if nl >= 0 {
		first = data[:nl]
	}
	line := strings.TrimSpace(string(first))
	return strings.HasPrefix(line, "-----BEGIN ") && strings.Contains(line, "PRIVATE KEY-----")
}

func discoverLocalResources(baseWorkDir, workDirOverride, profileDir, legacyDir, platform string) discoveryReport {
	wd := strings.TrimSpace(workDirOverride)
	if wd == "" {
		wd = strings.TrimSpace(baseWorkDir)
	}
	wd = DefaultWorkDir(wd)
	if strings.TrimSpace(profileDir) == "" {
		profileDir = DefaultProfileDir()
	}
	hasLegacy := legacyDir != "" && !strings.EqualFold(filepath.Clean(legacyDir), filepath.Clean(wd)) && dirHasArtifacts(legacyDir)
	rep := discoveryReport{
		Platform:       platform,
		StorageMode:    StorageMode(platform),
		WorkDir:        wd,
		ProfileDir:     profileDir,
		BackupsDir:     filepath.Join(wd, "backups"),
		KeysDir:        filepath.Join(wd, "keys"),
		SSHKeys:        []discoveredItem{},
		Dropbear:       []discoveredItem{},
		ZteplusXZ:      []discoveredItem{},
		ZteplusLiteXZs: []discoveredItem{},
		ConfigBins:     []discoveredItem{},
	}
	if hasLegacy {
		rep.LegacyWorkDir = legacyDir
	}

	roots := searchRoots(wd, platform)

	seenKey := map[string]bool{}
	addKey := func(path string) {
		abs, err := filepath.Abs(path)
		if err != nil {
			abs = filepath.Clean(path)
		}
		k := strings.ToLower(abs)
		if seenKey[k] || !looksLikePrivateKey(abs) {
			return
		}
		seenKey[k] = true
		rep.SSHKeys = append(rep.SSHKeys, discoveredItem{
			Label: filepath.Base(abs) + " (" + filepath.Base(filepath.Dir(abs)) + ")",
			Path:  abs,
		})
	}

	// 1. Scan ONLY ZTEPlus-managed key directories: active workDir/keys,
	// uploaded keys in workDir/uploads, and legacy ~/.zteplus-companion/keys
	// (when no custom work_dir override is active). Never scan ~/.ssh or
	// unrelated host folders so personal SSH keys are never surfaced here;
	// users who want an external key can pick it explicitly via the file picker.
	keyDirs := []string{rep.KeysDir, filepath.Join(wd, "uploads")}
	if strings.TrimSpace(workDirOverride) == "" && hasLegacy {
		keyDirs = append(keyDirs, filepath.Join(legacyDir, "keys"))
	}
	// Prioritise ZTEPlus/BE5100 named keys first.
	for _, dir := range keyDirs {
		for _, preferred := range []string{"zteplus_ed25519", "be5100_ed25519"} {
			addKey(filepath.Join(dir, preferred))
		}
	}
	for _, dir := range keyDirs {
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if e.IsDir() || strings.HasSuffix(e.Name(), ".pub") || e.Name() == "known_hosts" || e.Name() == "config" {
				continue
			}
			addKey(filepath.Join(dir, e.Name()))
		}
	}
	// Only auto-select a default key from the safe user data dir (or legacy data dir
	// when no custom work_dir override is active) so SetupSSH never writes/reuses a
	// key inside a temporary download or repo folder by accident.
	managedDirs := []string{strings.ToLower(filepath.Clean(rep.KeysDir))}
	if strings.TrimSpace(workDirOverride) == "" && hasLegacy {
		managedDirs = append(managedDirs, strings.ToLower(filepath.Clean(filepath.Join(legacyDir, "keys"))))
	}
	for _, item := range rep.SSHKeys {
		dirLower := strings.ToLower(filepath.Clean(filepath.Dir(item.Path)))
		for _, md := range managedDirs {
			if dirLower == md {
				rep.DefaultKey = item.Path
				break
			}
		}
		if rep.DefaultKey != "" {
			break
		}
	}

	// 2. Scan for dropbear runtime trees.
	seenDrop := map[string]bool{}
	for _, r := range roots {
		for _, rel := range []string{filepath.Join("deploy", "ssh32"), "ssh32"} {
			cand := filepath.Join(r, rel)
			if fi, err := os.Stat(filepath.Join(cand, "dropbear")); err == nil && !fi.IsDir() {
				abs, _ := filepath.Abs(cand)
				k := strings.ToLower(abs)
				if !seenDrop[k] {
					seenDrop[k] = true
					rep.Dropbear = append(rep.Dropbear, discoveredItem{Label: rel, Path: abs})
				}
			}
		}
	}
	if len(rep.Dropbear) > 0 {
		rep.DefaultDrop = rep.Dropbear[0].Path
	}

	// 3. Scan for zteplus.xz and zteplus-lite*.xz packages.
	seenPkg := map[string]bool{}
	addPkgFile := func(p, label string, target *[]discoveredItem) {
		fi, err := os.Stat(p)
		if err != nil || fi.IsDir() || fi.Size() == 0 {
			return
		}
		abs, _ := filepath.Abs(p)
		k := strings.ToLower(abs)
		if seenPkg[k] {
			return
		}
		seenPkg[k] = true
		*target = append(*target, discoveredItem{
			Label: label,
			Path:  abs,
		})
	}
	scanPkg := func(dir, name string, target *[]discoveredItem) {
		p := filepath.Join(dir, name)
		abs, _ := filepath.Abs(p)
		addPkgFile(p, name+" ("+filepath.Base(filepath.Dir(abs))+")", target)
	}
	for _, r := range roots {
		for _, sub := range []string{r, filepath.Join(r, "dist"), filepath.Join(r, "deploy")} {
			scanPkg(sub, "zteplus.xz", &rep.ZteplusXZ)
			if entries, err := os.ReadDir(sub); err == nil {
				for _, e := range entries {
					if e.IsDir() {
						continue
					}
					low := strings.ToLower(e.Name())
					if strings.HasSuffix(low, ".xz") && (strings.HasPrefix(low, "zteplus-lite") || strings.HasPrefix(low, "zteplus_lite")) {
						full := filepath.Join(sub, e.Name())
						abs, _ := filepath.Abs(full)
						addPkgFile(full, e.Name()+" ("+filepath.Base(filepath.Dir(abs))+")", &rep.ZteplusLiteXZs)
					}
				}
			}
		}
	}
	// Also scan recently uploaded packages inside <workDir>/uploads.
	uploadsDir := filepath.Join(wd, "uploads")
	if entries, err := os.ReadDir(uploadsDir); err == nil {
		for i := len(entries) - 1; i >= 0; i-- {
			e := entries[i]
			if e.IsDir() {
				continue
			}
			low := strings.ToLower(e.Name())
			full := filepath.Join(uploadsDir, e.Name())
			switch {
			case strings.HasSuffix(low, ".xz") && (strings.Contains(low, "zteplus-lite") || strings.Contains(low, "zteplus_lite")):
				addPkgFile(full, e.Name()+" (uploads)", &rep.ZteplusLiteXZs)
			case strings.HasSuffix(low, ".xz") && strings.Contains(low, "zteplus"):
				addPkgFile(full, e.Name()+" (uploads)", &rep.ZteplusXZ)
			}
		}
	}
	// A filename alone is not consent or evidence of origin.
	for i, item := range rep.ZteplusXZ {
		if _, err := os.Lstat(filepath.Join(filepath.Dir(item.Path), "manifest.json")); err != nil {
			continue
		}
		if info, err := workflow.PreviewLocalPackageForProduct(item.Path, "zteplus"); err == nil && info.Official {
			rep.ZteplusXZ[i].Label += " · 官方签名已验证"
			if rep.DefaultZte == "" {
				rep.DefaultZte = item.Path
			}
			break
		}
	}
	for i, item := range rep.ZteplusLiteXZs {
		if _, err := os.Lstat(filepath.Join(filepath.Dir(item.Path), "manifest.json")); err != nil {
			continue
		}
		product := "zteplus-lite"
		if strings.EqualFold(filepath.Base(item.Path), "zteplus-lite-arm64.xz") {
			product = "zteplus-lite-arm64"
		}
		if info, err := workflow.PreviewLocalPackageForProduct(item.Path, product); err == nil && info.Official {
			rep.ZteplusLiteXZs[i].Label += " · 官方签名已验证"
			if product == "zteplus-lite-arm64" {
				if rep.DefaultZteLiteARM64 == "" {
					rep.DefaultZteLiteARM64 = item.Path
				}
			} else if rep.DefaultZteLite == "" {
				rep.DefaultZteLite = item.Path
			}
		}
	}
	// 4. Scan recent config.bin cold backups inside workDir/backups, legacy/backups, uploads and repo backups/.
	seenCfg := map[string]bool{}
	backupDirs := []string{rep.BackupsDir}
	if hasLegacy {
		backupDirs = append(backupDirs, filepath.Join(legacyDir, "backups"))
	}
	if len(roots) > 0 && !isMobilePlatform(platform) {
		backupDirs = append(backupDirs, filepath.Join(roots[len(roots)-1], "backups"))
	}
	for _, bdir := range backupDirs {
		entries, err := os.ReadDir(bdir)
		if err != nil {
			continue
		}
		for i := len(entries) - 1; i >= 0 && len(rep.ConfigBins) < 8; i-- {
			e := entries[i]
			if !e.IsDir() {
				continue
			}
			cand := filepath.Join(bdir, e.Name(), "config.bin")
			if fi, err := os.Stat(cand); err == nil && !fi.IsDir() && fi.Size() > 72 {
				// Skip post-install snapshots marked CleanStock=false from restore quick-pick chips.
				if rawM, mErr := os.ReadFile(filepath.Join(bdir, e.Name(), "manifest.json")); mErr == nil {
					var m workflow.Manifest
					if json.Unmarshal(rawM, &m) == nil && m.CleanStock != nil && !*m.CleanStock {
						continue
					}
				}
				abs, _ := filepath.Abs(cand)
				k := strings.ToLower(abs)
				if !seenCfg[k] {
					seenCfg[k] = true
					rep.ConfigBins = append(rep.ConfigBins, discoveredItem{
						Label: e.Name() + "/config.bin",
						Path:  abs,
					})
				}
			}
		}
	}
	if entries, err := os.ReadDir(uploadsDir); err == nil {
		for i := len(entries) - 1; i >= 0 && len(rep.ConfigBins) < 8; i-- {
			e := entries[i]
			if e.IsDir() || !strings.HasSuffix(strings.ToLower(e.Name()), ".bin") {
				continue
			}
			cand := filepath.Join(uploadsDir, e.Name())
			if fi, err := os.Stat(cand); err == nil && !fi.IsDir() && fi.Size() > 72 {
				abs, _ := filepath.Abs(cand)
				k := strings.ToLower(abs)
				if !seenCfg[k] {
					seenCfg[k] = true
					rep.ConfigBins = append(rep.ConfigBins, discoveredItem{
						Label: e.Name() + " (uploads)",
						Path:  abs,
					})
				}
			}
		}
	}

	return rep
}
