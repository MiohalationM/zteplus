package localui

import (
	"encoding/json"
	"errors"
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
	ID            string   `json:"id"`
	RelPath       string   `json:"rel_path"`
	DirName       string   `json:"dir_name"`
	Host          string   `json:"host,omitempty"`
	ProfileID     string   `json:"profile_id,omitempty"`
	Model         string   `json:"model,omitempty"`
	Firmware      string   `json:"firmware,omitempty"`
	CreatedAt     string   `json:"created_at"`
	SizeBytes     int64    `json:"size_bytes"`
	Verified      bool     `json:"verified"`
	CleanStock    *bool    `json:"clean_stock,omitempty"`
	ConfigFlags   []string `json:"config_flags,omitempty"`
	DownloadURL   string   `json:"download_url"`
	ConfigBinPath string   `json:"config_bin_path"`
	SHA256        string   `json:"sha256,omitempty"`
}

// StorageMode returns "app_internal" on Android and "user_dir" on desktop
// platforms.
func StorageMode(platform string) string {
	if strings.EqualFold(strings.TrimSpace(platform), "android") {
		return "app_internal"
	}
	return "user_dir"
}

// ListBackups scans <workDir>/backups/ and returns all cold backups sorted
// newest first. Symlinks escaping the backups root are ignored.
func ListBackups(workDir string) ([]BackupEntry, error) {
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
			if raw, readErr := os.ReadFile(filepath.Join(realCand, "manifest.json")); readErr == nil {
				var m workflow.Manifest
				if json.Unmarshal(raw, &m) == nil {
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
			}
			// Inspect small config.bin files on demand so:
			// 1) legacy backups missing CleanStock or ProfileID get accurate metadata, and
			// 2) primary container keys (e.g. SR7410Key80748010) always override stale
			//    Stage 1/2 manifest labels that mislabelled SR7410 backups as be5100.
			if cfgFi.Size() > 72 && cfgFi.Size() <= 2*1024*1024 {
				if blob, rErr := os.ReadFile(realCfg); rErr == nil {
					if container, decErr := ztecfg.DecodeAuto(blob); decErr == nil {
						keyProf, keyOK := ztecfg.ProfileByKey(container.Key)
						prof, ok := ztecfg.ProfileByID(profileID)
						if keyOK {
							if !ok || !strings.EqualFold(prof.ID, keyProf.ID) {
								prof = keyProf
								profileID = keyProf.ID
								model = keyProf.DisplayName
							}
							ok = true
						}
						if !ok {
							prof = ztecfg.DefaultProfiles()[0]
						}
						if profileID == "" || strings.EqualFold(profileID, "auto") {
							profileID = prof.ID
						}
						if model == "" {
							model = prof.DisplayName
						}
						if cleanStock == nil {
							isClean, flags := workflow.InspectConfigBinState(container.XML, prof)
							cleanStock = &isClean
							configFlags = flags
						}
					}
				}
			}
			if firmware == "" {
				if rawDev, devErr := os.ReadFile(filepath.Join(realCand, "device.json")); devErr == nil {
					var dev struct {
						Firmware string `json:"firmware"`
					}
					if json.Unmarshal(rawDev, &dev) == nil {
						firmware = strings.TrimSpace(dev.Firmware)
					}
				}
			}
			if createdAt.IsZero() {
				createdAt = cfgFi.ModTime().UTC()
			}
			verified := workflow.VerifyManifest(realCand) == nil

			items = append(items, sortable{
				entry: BackupEntry{
					ID:            name,
					RelPath:       name,
					DirName:       name,
					Host:          host,
					ProfileID:     profileID,
					Model:         model,
					Firmware:      firmware,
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
			items = append(items, sortable{
				entry: BackupEntry{
					ID:            name,
					RelPath:       name,
					DirName:       "",
					CreatedAt:     createdAt.Format(time.RFC3339),
					SizeBytes:     fi.Size(),
					Verified:      false,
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
	entries, err := ListBackups(wd)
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
	lastDir := s.profile.LastBackupDir
	dir := s.profileDir
	pw := s.cfg.WebPassword
	needRefresh := lastDir != "" && (strings.EqualFold(filepath.Clean(lastDir), filepath.Clean(realTarget)) ||
		strings.EqualFold(filepath.Clean(lastDir), filepath.Clean(candidate)) ||
		isWithinDir(realTarget, lastDir))
	if needRefresh {
		newDir, newAt, ok := findExistingVerifiedBackup(wd, host)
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
