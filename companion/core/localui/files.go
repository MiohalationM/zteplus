package localui

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// maxUploadBytes caps uploaded offline packages/backups/keys at 10 MiB.
const maxUploadBytes int64 = 10 << 20

const maxPrivateKeyUploadBytes int64 = 64 << 10

// handleUpload receives multipart/form-data file uploads (capped at 10 MiB)
// and saves them into <workDir>/uploads/<timestamp>-<rand>-<safe-name> (0600)
// so Android WebView and minimal Linux browsers without zenity can pick local
// zteplus.xz, config.bin, or SSH keys seamlessly.
func (s *server) handleUpload(w http.ResponseWriter, r *http.Request) {
	// Cap total request body to 10 MiB + 256 KiB multipart framing overhead.
	r.Body = http.MaxBytesReader(w, r.Body, maxUploadBytes+256*1024)
	mr, err := r.MultipartReader()
	if err != nil {
		writeError(w, http.StatusBadRequest, fmt.Errorf("无法解析上传表单: %w", err))
		return
	}
	var (
		src      io.ReadCloser
		filename string
	)
	for {
		part, perr := mr.NextPart()
		if errors.Is(perr, io.EOF) {
			break
		}
		if perr != nil {
			var maxErr *http.MaxBytesError
			if errors.As(perr, &maxErr) {
				writeError(w, http.StatusRequestEntityTooLarge, errors.New("上传文件超过 10 MiB 上限"))
				return
			}
			writeError(w, http.StatusBadRequest, fmt.Errorf("无法解析上传表单: %w", perr))
			return
		}
		if part.FormName() == "file" {
			src = part
			filename = part.FileName()
			break
		}
		_ = part.Close()
	}
	if src == nil {
		writeError(w, http.StatusBadRequest, errors.New("缺少上传文件字段 file"))
		return
	}
	defer src.Close()

	baseRaw := rawBaseName(filename)
	if baseRaw == "" || baseRaw == "." || baseRaw == ".." || strings.ContainsRune(baseRaw, '\x00') {
		writeError(w, http.StatusBadRequest, errors.New("文件名无效"))
		return
	}

	ext, allowedExt := allowedUploadExt(baseRaw)

	// Peek up to 4 KiB first so extensionless SSH private keys can be verified
	// before persisting anything to disk.
	head := make([]byte, 4096)
	headN, headErr := io.ReadFull(src, head)
	if headErr != nil && !errors.Is(headErr, io.EOF) && !errors.Is(headErr, io.ErrUnexpectedEOF) {
		var maxErr *http.MaxBytesError
		if errors.As(headErr, &maxErr) {
			writeError(w, http.StatusRequestEntityTooLarge, errors.New("上传文件超过 10 MiB 上限"))
			return
		}
		writeError(w, http.StatusBadRequest, fmt.Errorf("读取上传文件失败: %w", headErr))
		return
	}
	head = head[:headN]
	if headN == 0 {
		writeError(w, http.StatusBadRequest, errors.New("上传文件为空"))
		return
	}

	maxAllowed := maxUploadBytes
	if !allowedExt {
		if ext == "" && bytesLookLikePrivateKey(head) {
			maxAllowed = maxPrivateKeyUploadBytes
		} else if ext == "" && bytesLookLikeELF(head) {
			maxAllowed = maxUploadBytes
		} else {
			writeError(w, http.StatusBadRequest, errors.New("不支持的文件类型（仅支持 .xz / .bin / .tar.gz / .tgz / .zip / .key / .pem、ELF 可执行文件或 OpenSSH 私钥）"))
			return
		}
	}

	safeName := sanitizeUploadFilename(baseRaw, ext)
	if safeName == "" {
		writeError(w, http.StatusBadRequest, errors.New("文件名无效"))
		return
	}

	wd := s.effectiveWorkDir(s.config().WorkDir)
	uploadsDir := filepath.Join(wd, "uploads")
	if err := os.MkdirAll(uploadsDir, 0o700); err != nil {
		writeError(w, http.StatusInternalServerError, fmt.Errorf("无法创建上传目录: %w", err))
		return
	}
	absUploads, err := filepath.Abs(uploadsDir)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}

	randBytes := make([]byte, 4)
	if _, err := rand.Read(randBytes); err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	finalName := fmt.Sprintf("%s-%s-%s", time.Now().UTC().Format("20060102-150405"), hex.EncodeToString(randBytes), safeName)
	finalPath := filepath.Join(absUploads, finalName)
	if !isWithinDir(absUploads, finalPath) {
		writeError(w, http.StatusBadRequest, errors.New("非法上传目标路径"))
		return
	}

	tmpPath := finalPath + ".tmp"
	dst, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		writeError(w, http.StatusInternalServerError, fmt.Errorf("无法创建上传文件: %w", err))
		return
	}
	cleanupTmp := func() {
		_ = dst.Close()
		_ = os.Remove(tmpPath)
	}

	var written int64
	if n, werr := dst.Write(head); werr != nil {
		cleanupTmp()
		writeError(w, http.StatusInternalServerError, fmt.Errorf("写入上传文件失败: %w", werr))
		return
	} else {
		written += int64(n)
	}

	remaining := maxAllowed - written
	if remaining < 0 {
		cleanupTmp()
		writeError(w, http.StatusRequestEntityTooLarge, errors.New("上传文件超过大小上限"))
		return
	}
	n, copyErr := io.Copy(dst, io.LimitReader(src, remaining+1))
	written += n
	if copyErr != nil {
		cleanupTmp()
		var maxErr *http.MaxBytesError
		if errors.As(copyErr, &maxErr) {
			writeError(w, http.StatusRequestEntityTooLarge, errors.New("上传文件超过 10 MiB 上限"))
			return
		}
		writeError(w, http.StatusInternalServerError, fmt.Errorf("保存上传文件失败: %w", copyErr))
		return
	}
	if written > maxAllowed {
		cleanupTmp()
		writeError(w, http.StatusRequestEntityTooLarge, errors.New("上传文件超过 10 MiB 上限"))
		return
	}
	if err := dst.Close(); err != nil {
		_ = os.Remove(tmpPath)
		writeError(w, http.StatusInternalServerError, fmt.Errorf("关闭上传文件失败: %w", err))
		return
	}
	_ = os.Chmod(tmpPath, 0o600)
	if err := os.Rename(tmpPath, finalPath); err != nil {
		_ = os.Remove(tmpPath)
		writeError(w, http.StatusInternalServerError, fmt.Errorf("保存上传文件失败: %w", err))
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":   true,
		"path": finalPath,
		"name": finalName,
		"size": written,
	})
}

// handleBackupDownload serves a backup file (or config.bin inside a backup
// directory) strictly confined within <workDir>/backups/ as an attachment.
func (s *server) handleBackupDownload(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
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
		writeError(w, http.StatusForbidden, errors.New("禁止访问备份目录之外的路径"))
		return
	}
	fi, err := os.Stat(candidate)
	if err != nil {
		if os.IsNotExist(err) {
			writeError(w, http.StatusNotFound, errors.New("未找到指定的备份文件"))
			return
		}
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	if fi.IsDir() {
		if strings.EqualFold(strings.TrimSpace(r.URL.Query().Get("format")), "zip") {
			realDir, evalErr := filepath.EvalSymlinks(candidate)
			if evalErr != nil {
				writeError(w, http.StatusNotFound, errors.New("未找到指定的备份目录"))
				return
			}
			if !isWithinDir(realRoot, realDir) {
				writeError(w, http.StatusForbidden, errors.New("禁止访问备份目录之外的目录"))
				return
			}
			dirName := filepath.Base(realDir)
			zipBytes, _, zipErr := ExportSingleBackupBundle(wd, dirName, s.version)
			if zipErr != nil {
				if os.IsNotExist(zipErr) || strings.Contains(zipErr.Error(), "不包含 config.bin") {
					writeError(w, http.StatusNotFound, zipErr)
				} else {
					writeError(w, http.StatusBadRequest, zipErr)
				}
				return
			}
			zipName := sanitizeDownloadName(dirName)
			if zipName == "" {
				zipName = "zteplus-backup"
			}
			zipName += ".zip"
			w.Header().Set("Content-Type", "application/zip")
			w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, zipName))
			w.Header().Set("X-Content-Type-Options", "nosniff")
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("Content-Length", strconv.Itoa(len(zipBytes)))
			if r.Method == http.MethodHead {
				w.WriteHeader(http.StatusOK)
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(zipBytes)
			return
		}
		candidate = filepath.Join(candidate, "config.bin")
		fi, err = os.Stat(candidate)
		if err != nil || fi.IsDir() {
			writeError(w, http.StatusNotFound, errors.New("该备份目录中不包含 config.bin"))
			return
		}
	} else if strings.EqualFold(strings.TrimSpace(r.URL.Query().Get("format")), "zip") {
		writeError(w, http.StatusBadRequest, errors.New("仅目录形式的结构化备份支持导出为含同机清单的 ZIP 备份包"))
		return
	}

	realTarget, err := filepath.EvalSymlinks(candidate)
	if err != nil {
		writeError(w, http.StatusNotFound, errors.New("未找到指定的备份文件"))
		return
	}
	if !isWithinDir(realRoot, realTarget) {
		writeError(w, http.StatusForbidden, errors.New("禁止访问备份目录之外的文件"))
		return
	}
	fi, err = os.Stat(realTarget)
	if err != nil || !fi.Mode().IsRegular() {
		writeError(w, http.StatusNotFound, errors.New("目标不是常规备份文件"))
		return
	}

	relFromRoot, err := filepath.Rel(realRoot, realTarget)
	if err != nil || relFromRoot == "." || strings.HasPrefix(relFromRoot, "..") {
		writeError(w, http.StatusForbidden, errors.New("禁止访问备份目录之外的文件"))
		return
	}
	downloadName := sanitizeDownloadName(strings.ReplaceAll(filepath.ToSlash(relFromRoot), "/", "-"))
	if downloadName == "" {
		downloadName = "config.bin"
	}

	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, downloadName))
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Length", strconv.FormatInt(fi.Size(), 10))
	if r.Method == http.MethodHead {
		w.WriteHeader(http.StatusOK)
		return
	}

	f, err := os.Open(realTarget)
	if err != nil {
		writeError(w, http.StatusInternalServerError, fmt.Errorf("无法读取备份文件: %w", err))
		return
	}
	defer f.Close()

	w.WriteHeader(http.StatusOK)
	_, _ = io.Copy(w, f)
}

// handleKeyDownload exports a single ZTEPlus-managed SSH private key strictly
// confined inside <workDir>/keys/ or <workDir>/uploads/ as a no-store
// attachment. Only verified regular private-key files (<= 64 KiB, non-symlink)
// are served.
func (s *server) handleKeyDownload(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	source := strings.TrimSpace(r.URL.Query().Get("source"))
	if source == "" {
		source = "keys"
	}
	if source != "keys" && source != "uploads" {
		writeError(w, http.StatusBadRequest, errors.New("不支持的密钥来源目录"))
		return
	}
	name := strings.TrimSpace(r.URL.Query().Get("name"))
	if !isSafeSingleSegment(name) || strings.HasSuffix(strings.ToLower(name), ".pub") {
		writeError(w, http.StatusBadRequest, errors.New("无效的私钥文件名"))
		return
	}

	wd := s.effectiveWorkDir(s.config().WorkDir)
	rootDir := filepath.Join(wd, source)
	absRoot, err := filepath.Abs(rootDir)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	realRoot, err := filepath.EvalSymlinks(absRoot)
	if err != nil {
		if os.IsNotExist(err) {
			writeError(w, http.StatusNotFound, errors.New("密钥目录不存在"))
			return
		}
		writeError(w, http.StatusInternalServerError, err)
		return
	}

	candidate := filepath.Join(absRoot, name)
	if !isWithinDir(absRoot, candidate) {
		writeError(w, http.StatusForbidden, errors.New("禁止访问密钥目录之外的路径"))
		return
	}
	linfo, err := os.Lstat(candidate)
	if err != nil {
		if os.IsNotExist(err) {
			writeError(w, http.StatusNotFound, errors.New("未找到指定的 SSH 私钥"))
			return
		}
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	if linfo.Mode()&os.ModeSymlink != 0 {
		writeError(w, http.StatusForbidden, errors.New("禁止导出符号链接文件"))
		return
	}
	if !linfo.Mode().IsRegular() {
		writeError(w, http.StatusNotFound, errors.New("目标不是常规密钥文件"))
		return
	}
	if linfo.Size() <= 0 || linfo.Size() > maxPrivateKeyUploadBytes {
		writeError(w, http.StatusForbidden, errors.New("目标文件不符合 SSH 私钥大小限制"))
		return
	}

	realTarget, err := filepath.EvalSymlinks(candidate)
	if err != nil {
		writeError(w, http.StatusNotFound, errors.New("未找到指定的 SSH 私钥"))
		return
	}
	if !isWithinDir(realRoot, realTarget) {
		writeError(w, http.StatusForbidden, errors.New("禁止访问密钥目录之外的文件"))
		return
	}

	f, err := os.Open(realTarget)
	if err != nil {
		writeError(w, http.StatusInternalServerError, fmt.Errorf("无法读取私钥文件: %w", err))
		return
	}
	defer f.Close()

	finfo, err := f.Stat()
	if err != nil || !os.SameFile(finfo, linfo) || !finfo.Mode().IsRegular() {
		writeError(w, http.StatusForbidden, errors.New("密钥文件状态变化，请重试"))
		return
	}
	data, err := io.ReadAll(io.LimitReader(f, maxPrivateKeyUploadBytes+1))
	if err != nil {
		writeError(w, http.StatusInternalServerError, fmt.Errorf("读取私钥文件失败: %w", err))
		return
	}
	if int64(len(data)) > maxPrivateKeyUploadBytes || !bytesLookLikePrivateKey(data) {
		writeError(w, http.StatusForbidden, errors.New("仅允许导出有效的 SSH 私钥文件"))
		return
	}

	downloadName := sanitizeDownloadName(name)
	if downloadName == "" {
		downloadName = "zteplus_ed25519"
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, downloadName))
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Length", strconv.Itoa(len(data)))
	if r.Method == http.MethodHead {
		w.WriteHeader(http.StatusOK)
		return
	}
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}

func rawBaseName(name string) string {
	name = strings.ReplaceAll(name, "\\", "/")
	if idx := strings.LastIndexByte(name, '/'); idx >= 0 {
		name = name[idx+1:]
	}
	return strings.TrimSpace(name)
}

func allowedUploadExt(base string) (string, bool) {
	low := strings.ToLower(base)
	for _, ext := range []string{".tar.gz", ".tgz", ".xz", ".bin", ".zip", ".key", ".pem"} {
		if strings.HasSuffix(low, ext) {
			return ext, true
		}
	}
	return strings.ToLower(filepath.Ext(base)), false
}

func bytesLookLikeELF(data []byte) bool {
	return len(data) >= 4 && data[0] == 0x7f && data[1] == 'E' && data[2] == 'L' && data[3] == 'F'
}

func sanitizeUploadFilename(base, ext string) string {
	stem := base
	if ext != "" && len(base) >= len(ext) && strings.EqualFold(base[len(base)-len(ext):], ext) {
		stem = base[:len(base)-len(ext)]
	}
	stem = sanitizeASCIIIdent(stem, 64)
	if stem == "" {
		stem = "file"
	}
	if ext != "" {
		return stem + ext
	}
	return stem
}

func sanitizeDownloadName(raw string) string {
	return sanitizeASCIIIdent(raw, 120)
}

func sanitizeASCIIIdent(raw string, maxLen int) string {
	var b strings.Builder
	b.Grow(len(raw))
	lastUnderscore := false
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '-' || c == '_' {
			if c == '_' {
				if lastUnderscore {
					continue
				}
				lastUnderscore = true
			} else {
				lastUnderscore = false
			}
			b.WriteByte(c)
		} else {
			if !lastUnderscore {
				b.WriteByte('_')
				lastUnderscore = true
			}
		}
	}
	s := b.String()
	for strings.Contains(s, "..") {
		s = strings.ReplaceAll(s, "..", "_")
	}
	s = strings.Trim(s, "._-")
	if len(s) > maxLen {
		s = strings.Trim(s[:maxLen], "._-")
	}
	return s
}

// isWithinDir returns true iff target is strictly inside root (never equal to
// root and never escaping via "..").
func isWithinDir(root, target string) bool {
	absRoot, err := filepath.Abs(root)
	if err != nil {
		return false
	}
	absTarget, err := filepath.Abs(target)
	if err != nil {
		return false
	}
	rel, err := filepath.Rel(absRoot, absTarget)
	if err != nil {
		return false
	}
	if rel == "." || rel == ".." {
		return false
	}
	if strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
		return false
	}
	return !filepath.IsAbs(rel)
}
