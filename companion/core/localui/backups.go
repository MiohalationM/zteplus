package localui

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"zteplus-companion/core/workflow"
	"zteplus-companion/core/ztecfg"
)

// BackupEntry describes one saved config.bin backup inside <workDir>/backups/.
type BackupEntry struct {
	SameDevice       bool     `json:"same_device"`
	ID               string   `json:"id"`
	RelPath          string   `json:"rel_path"`
	DirName          string   `json:"dir_name"`
	Host             string   `json:"host,omitempty"`
	ProfileID        string   `json:"profile_id,omitempty"`
	Model            string   `json:"model,omitempty"`
	Firmware         string   `json:"firmware,omitempty"`
	FirmwareRecorded bool     `json:"firmware_recorded"`
	CreatedAt        string   `json:"created_at"`
	SizeBytes        int64    `json:"size_bytes"`
	Verified         bool     `json:"verified"`
	CleanStock       *bool    `json:"clean_stock,omitempty"`
	ConfigFlags      []string `json:"config_flags,omitempty"`
	DownloadURL      string   `json:"download_url"`
	ConfigBinPath    string   `json:"config_bin_path"`
	SHA256           string   `json:"sha256,omitempty"`
}

// deviceJSONHints reads optional profile_id / boardtype / firmware hints from
// a backup directory's device.json when manifest.json is absent or lacks them.
func deviceJSONHints(dir string) (profileID, firmware string) {
	rawDev := readBackupHint(filepath.Join(dir, "device.json"), 256<<10)
	if len(rawDev) == 0 {
		return "", ""
	}
	var dev struct {
		ProfileID string `json:"profile_id"`
		BoardType string `json:"boardtype"`
		Firmware  string `json:"firmware"`
	}
	if json.Unmarshal(rawDev, &dev) != nil {
		return "", ""
	}
	if matched, ok := ztecfg.ProfileByBoardOrModel("", dev.BoardType); ok {
		profileID = matched.ID
	} else if pid := strings.TrimSpace(dev.ProfileID); pid != "" && !strings.EqualFold(pid, "auto") {
		if prof, ok := ztecfg.ProfileByID(pid); ok {
			profileID = prof.ID
		}
	}
	return profileID, strings.TrimSpace(dev.Firmware)
}

// Bound legacy metadata reads and reject links. A device.json hint cannot
// supply missing firmware on a verified manifest.
func readBackupHint(path string, limit int64) []byte {
	before, err := os.Lstat(path)
	if err != nil || !before.Mode().IsRegular() || before.Size() <= 0 || before.Size() > limit {
		return nil
	}
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !os.SameFile(info, before) || info.Size() != before.Size() {
		return nil
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || int64(len(data)) != info.Size() {
		return nil
	}
	return data
}

func isMobilePlatform(platform string) bool {
	switch strings.ToLower(strings.TrimSpace(platform)) {
	case "android", "ios":
		return true
	default:
		return false
	}
}

// StorageMode returns "app_internal" on sandboxed mobile platforms (Android and
// iOS) and "user_dir" on desktop platforms.
func StorageMode(platform string) string {
	if isMobilePlatform(platform) {
		return "app_internal"
	}
	return "user_dir"
}

// ListBackups scans <workDir>/backups/ and returns all cold backups sorted
// newest first. Symlinks escaping the backups root are ignored.
func ListBackups(workDir string) ([]BackupEntry, error) { return listBackupsForDevice(workDir, nil) }
func listBackupsForDevice(workDir string, live *workflow.InspectResult) ([]BackupEntry, error) {
	wd := DefaultWorkDir(workDir)
	backupsRoot := filepath.Join(wd, "backups")
	absRoot, err := filepath.Abs(backupsRoot)
	if err != nil {
		return nil, err
	}
	realRoot, err := filepath.EvalSymlinks(absRoot)
	if err != nil {
		if os.IsNotExist(err) {
			return []BackupEntry{}, nil
		}
		return nil, err
	}

	entries, err := os.ReadDir(realRoot)
	if err != nil {
		if os.IsNotExist(err) {
			return []BackupEntry{}, nil
		}
		return nil, err
	}

	profileNames := map[string]string{}
	for _, p := range workflow.Profiles() {
		profileNames[p.ID] = p.DisplayName
	}

	type sortable struct {
		entry   BackupEntry
		created time.Time
	}
	items := make([]sortable, 0, len(entries))

	for _, e := range entries {
		name := e.Name()
		if name == "" || strings.HasPrefix(name, ".") {
			continue
		}
		cand := filepath.Join(realRoot, name)
		realCand, evalErr := filepath.EvalSymlinks(cand)
		if evalErr != nil || !isWithinDir(realRoot, realCand) {
			continue
		}
		fi, statErr := os.Stat(realCand)
		if statErr != nil {
			continue
		}

		if fi.IsDir() {
			cfgCand := filepath.Join(realCand, "config.bin")
			realCfg, cfgEvalErr := filepath.EvalSymlinks(cfgCand)
			if cfgEvalErr != nil || !isWithinDir(realRoot, realCfg) {
				continue
			}
			cfgFi, cfgStatErr := os.Stat(realCfg)
			if cfgStatErr != nil || !cfgFi.Mode().IsRegular() {
				continue
			}

			var (
				host        string
				profileID   string
				model       string
				firmware    string
				sha         string
				createdAt   time.Time
				cleanStock  *bool
				configFlags []string
			)
			m, blob, verifyErr := workflow.VerifiedBackupConfig(realCand)
			verified := verifyErr == nil
			recorded := verified && strings.TrimSpace(m.Firmware) != ""
			if verified {
				host = strings.TrimSpace(m.Host)
				profileID = strings.TrimSpace(m.ProfileID)
				model = strings.TrimSpace(m.Model)
				if model == "" && m.ProfileID != "" {
					model = profileNames[m.ProfileID]
				}
				firmware = strings.TrimSpace(m.Firmware)
				if !m.CreatedAt.IsZero() {
					createdAt = m.CreatedAt.UTC()
				}
				if m.CleanStock != nil {
					v := *m.CleanStock
					cleanStock = &v
				}
				if len(m.ConfigFlags) > 0 {
					configFlags = append([]string(nil), m.ConfigFlags...)
				}
				for _, f := range m.Files {
					if f.Path == "config.bin" {
						sha = f.SHA256
						break
					}
				}
			}
			devProfileID, devFirmware := deviceJSONHints(realCand)
			if firmware == "" {
				firmware = devFirmware
			}
			hintProfileID := strings.TrimSpace(profileID)
			if hintProfileID == "" || strings.EqualFold(hintProfileID, "auto") {
				hintProfileID = devProfileID
			}
			// Inspect small config.bin files on demand so:
			// 1) legacy backups missing CleanStock or ProfileID get accurate metadata,
			// 2) non-matching container keys (e.g. SR7410Key80748010) override stale
			//    Stage 1/2 manifests that mislabelled SR7410 backups as be5100, and
			// 3) sibling models sharing a Type-4 key (e.g. be5100 and sr7310) preserve
			//    their explicit DevInfo board/model hint or manifest/device.json profile.
			if !verified && cfgFi.Size() > 72 {
				blob = readBackupHint(cfgCand, 2<<20)
			}
			if len(blob) > 72 {
				if container, decErr := ztecfg.DecodeAuto(blob); decErr == nil {
					inspectProf := ztecfg.DefaultProfiles()[0]
					if prof, ok, _ := workflow.ResolveContainerProfile(hintProfileID, container); ok {
						inspectProf = prof
						if !strings.EqualFold(profileID, prof.ID) {
							profileID = prof.ID
							model = prof.DisplayName
						}
						if model == "" {
							model = prof.DisplayName
						}
					} else {
						if strings.EqualFold(profileID, "auto") {
							profileID = ""
						}
						if hp, ok := ztecfg.ProfileByID(hintProfileID); ok {
							inspectProf = hp
						}
					}
					if cleanStock == nil {
						isClean, flags := workflow.InspectConfigBinState(container.XML, inspectProf)
						cleanStock = &isClean
						configFlags = flags
					}
				}
			}
			if (profileID == "" || strings.EqualFold(profileID, "auto")) && devProfileID != "" {
				profileID = devProfileID
				if model == "" {
					model = profileNames[profileID]
				}
			}
			if createdAt.IsZero() {
				createdAt = cfgFi.ModTime().UTC()
			}

			items = append(items, sortable{
				entry: BackupEntry{
					ID:               name,
					RelPath:          name,
					DirName:          name,
					Host:             host,
					ProfileID:        profileID,
					Model:            model,
					Firmware:         firmware,
					FirmwareRecorded: recorded, SameDevice: verified && m.MatchesInspection(live),
					CreatedAt:     createdAt.Format(time.RFC3339),
					SizeBytes:     cfgFi.Size(),
					Verified:      verified,
					CleanStock:    cleanStock,
					ConfigFlags:   configFlags,
					DownloadURL:   "/api/backups/download?path=" + url.QueryEscape(name),
					ConfigBinPath: realCfg,
					SHA256:        sha,
				},
				created: createdAt,
			})
			continue
		}

		// Loose .bin file directly inside backups/.
		if fi.Mode().IsRegular() && strings.HasSuffix(strings.ToLower(name), ".bin") {
			createdAt := fi.ModTime().UTC()
			var (
				profileID   string
				model       string
				cleanStock  *bool
				configFlags []string
			)
			if fi.Size() > 72 && fi.Size() <= 2*1024*1024 {
				if blob, rErr := os.ReadFile(realCand); rErr == nil {
					if container, decErr := ztecfg.DecodeAuto(blob); decErr == nil {
						inspectProf := ztecfg.DefaultProfiles()[0]
						if prof, ok, _ := workflow.ResolveContainerProfile("", container); ok {
							profileID = prof.ID
							model = prof.DisplayName
							inspectProf = prof
						}
						isClean, flags := workflow.InspectConfigBinState(container.XML, inspectProf)
						cleanStock = &isClean
						configFlags = flags
					}
				}
			}
			items = append(items, sortable{
				entry: BackupEntry{
					ID:            name,
					RelPath:       name,
					DirName:       "",
					ProfileID:     profileID,
					Model:         model,
					CreatedAt:     createdAt.Format(time.RFC3339),
					SizeBytes:     fi.Size(),
					Verified:      false,
					CleanStock:    cleanStock,
					ConfigFlags:   configFlags,
					DownloadURL:   "/api/backups/download?path=" + url.QueryEscape(name),
					ConfigBinPath: realCand,
				},
				created: createdAt,
			})
		}
	}

	sort.Slice(items, func(i, j int) bool {
		if !items[i].created.Equal(items[j].created) {
			return items[i].created.After(items[j].created)
		}
		return items[i].entry.ID > items[j].entry.ID
	})

	out := make([]BackupEntry, len(items))
	for i, it := range items {
		out[i] = it.entry
	}
	return out, nil
}

// validateBackupRelPath validates a user-supplied relative backup path (rejecting
// empty strings, NUL bytes, absolute paths, drive prefixes, and traversal segments)
// and returns the normalized slash-separated relative path.
func validateBackupRelPath(rawPath string) (string, int, error) {
	p := strings.TrimSpace(rawPath)
	if p == "" || strings.ContainsRune(p, '\x00') {
		return "", http.StatusBadRequest, errors.New("缺少备份文件路径")
	}
	if filepath.IsAbs(p) || strings.HasPrefix(p, "/") || strings.HasPrefix(p, "\\") || strings.Contains(p, ":") {
		return "", http.StatusForbidden, errors.New("非法备份路径")
	}
	slashRel := strings.ReplaceAll(p, "\\", "/")
	for _, seg := range strings.Split(slashRel, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return "", http.StatusForbidden, errors.New("非法备份路径")
		}
	}
	return slashRel, 0, nil
}

func (s *server) handleBackups(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		s.handleBackupsList(w, r)
	case http.MethodDelete:
		s.handleBackupDelete(w, r)
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (s *server) handleBackupsList(w http.ResponseWriter, r *http.Request) {
	wd := s.effectiveWorkDir(s.config().WorkDir)
	entries, err := listBackupsForDevice(wd, s.getLastInspect())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":           true,
		"platform":     s.platform,
		"storage_mode": s.storageMode(),
		"work_dir":     wd,
		"backups_dir":  filepath.Join(wd, "backups"),
		"data":         entries,
	})
}

func (s *server) handleBackupDelete(w http.ResponseWriter, r *http.Request) {
	slashRel, statusCode, valErr := validateBackupRelPath(r.URL.Query().Get("path"))
	if valErr != nil {
		writeError(w, statusCode, valErr)
		return
	}

	wd := s.effectiveWorkDir(s.config().WorkDir)
	backupsRoot := filepath.Join(wd, "backups")
	absRoot, err := filepath.Abs(backupsRoot)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	realRoot, err := filepath.EvalSymlinks(absRoot)
	if err != nil {
		if os.IsNotExist(err) {
			writeError(w, http.StatusNotFound, errors.New("备份目录不存在"))
			return
		}
		writeError(w, http.StatusInternalServerError, err)
		return
	}

	candidate := filepath.Join(absRoot, filepath.FromSlash(slashRel))
	if !isWithinDir(absRoot, candidate) {
		writeError(w, http.StatusForbidden, errors.New("禁止删除备份目录之外的路径"))
		return
	}

	// Reject symlinks directly (Lstat before EvalSymlinks) so a symlink inside
	// backups/ can never target or remove anything outside realRoot.
	lfi, err := os.Lstat(candidate)
	if err != nil {
		if os.IsNotExist(err) {
			writeError(w, http.StatusNotFound, errors.New("未找到指定的备份"))
			return
		}
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	if lfi.Mode()&os.ModeSymlink != 0 {
		writeError(w, http.StatusForbidden, errors.New("禁止删除指向外部路径的符号链接"))
		return
	}

	parentReal, err := filepath.EvalSymlinks(filepath.Dir(candidate))
	if err != nil {
		writeError(w, http.StatusForbidden, errors.New("禁止访问备份目录之外的路径"))
		return
	}
	if !strings.EqualFold(filepath.Clean(parentReal), filepath.Clean(realRoot)) && !isWithinDir(realRoot, parentReal) {
		writeError(w, http.StatusForbidden, errors.New("禁止访问备份目录之外的路径"))
		return
	}

	realTarget, err := filepath.EvalSymlinks(candidate)
	if err != nil {
		writeError(w, http.StatusNotFound, errors.New("未找到指定的备份"))
		return
	}
	if !isWithinDir(realRoot, realTarget) {
		writeError(w, http.StatusForbidden, errors.New("禁止删除备份目录之外的文件"))
		return
	}

	if lfi.IsDir() {
		if err := os.RemoveAll(realTarget); err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
	} else {
		if err := os.Remove(realTarget); err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
	}

	// Refresh cached LastBackupDir in profile if it pointed to the deleted item.
	s.mu.Lock()
	host := s.cfg.Host
	profileID := s.cfg.ProfileID
	lastDir := s.profile.LastBackupDir
	dir := s.profileDir
	pw := s.cfg.WebPassword
	needRefresh := lastDir != "" && (strings.EqualFold(filepath.Clean(lastDir), filepath.Clean(realTarget)) ||
		strings.EqualFold(filepath.Clean(lastDir), filepath.Clean(candidate)) ||
		isWithinDir(realTarget, lastDir))
	if needRefresh {
		newDir, newAt, ok := findExistingVerifiedBackupForProfile(wd, host, profileID)
		if ok {
			s.profile.LastBackupDir = newDir
			s.profile.LastBackupAt = newAt
		} else {
			s.profile.LastBackupDir = ""
			s.profile.LastBackupAt = ""
		}
	}
	p := s.profile
	s.mu.Unlock()
	if needRefresh && dir != "" {
		_ = saveProfileToDisk(dir, p, pw)
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"deleted": slashRel,
	})
}
