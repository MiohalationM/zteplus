package server

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path"
	"strconv"
	"strings"
	"time"

	"zteplus/internal/config"
	"zteplus/internal/rpkg"
	"zteplus/internal/rpkghost"
	"zteplus/internal/util"
)

type rpkgBackend interface {
	RPKGList() rpkghost.Inventory
	RPKGConfigFiles(string) (map[string]string, error)
	RPKGInspect(context.Context, io.ReaderAt, int64, ed25519.PublicKey) (*rpkg.Report, error)
	RPKGInstall(context.Context, io.ReaderAt, int64, ed25519.PublicKey, string, int64) (rpkghost.Item, error)
	RPKGConfigure(context.Context, string, rpkghost.ConfigPatch) (rpkghost.Item, error)
	RPKGStart(context.Context, string) (rpkghost.Item, error)
	RPKGStop(context.Context, string) (rpkghost.Item, error)
	RPKGRestart(context.Context, string) (rpkghost.Item, error)
	RPKGRollback(context.Context, string) (rpkghost.Item, error)
	RPKGRemove(context.Context, string) error
	RPKGLogs(string) (string, error)
	RPKGRunAction(context.Context, string, string) (rpkghost.ActionResult, error)
	RPKGServeUI(http.ResponseWriter, *http.Request, string, string)
	RPKGPlacements() []rpkghost.Placement
}

type rpkgScriptBackend interface {
	RPKGInstallScript(context.Context, rpkghost.ScriptSpec) (rpkghost.Item, error)
}

type rpkgConfigBundleBackend interface {
	RPKGConfigBundle(string) (rpkghost.ConfigBundle, error)
}

type rpkgLogTailBackend interface {
	RPKGRedactedLogTail(string, int, int) (string, error)
}

type rpkgIconBackend interface {
	RPKGIcon(string) ([]byte, string, error)
	RPKGSetIcon(string, string, []byte) (rpkghost.Item, error)
	RPKGClearIcon(string) (rpkghost.Item, error)
}

type rpkgClearRollbackBackend interface {
	RPKGClearRollback(string) (int64, rpkghost.Item, error)
}

type rpkgCacheReclaimBackend interface {
	RPKGReclaimStoppedCache() int64
}

func writeMissingDependencyError(w http.ResponseWriter, err error) bool {
	var depErr *rpkghost.MissingDependencyError
	if !errors.As(err, &depErr) {
		return false
	}
	reason := depErr.Reason
	if reason == "" {
		if depErr.InstalledVersion != "" {
			reason = "outdated"
		} else {
			reason = "missing"
		}
	}
	errCode := "runtime_outdated"
	if reason == "usb_detached" || reason == "quarantined" {
		errCode = "runtime_unavailable"
	}
	writeJSON(w, http.StatusConflict, map[string]any{
		"error":                errCode,
		"reason":               reason,
		"message":              depErr.Error(),
		"required_id":          depErr.ID,
		"required_min_version": depErr.MinVersion,
		"installed_version":    depErr.InstalledVersion,
		"required_repo":        depErr.Repo,
	})
	return true
}

func (s *Server) handleRPKGList(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if b, ok := s.be.(rpkgBackend); ok {
		writeJSON(w, http.StatusOK, b.RPKGList())
		return
	}
	writeJSON(w, http.StatusOK, rpkghost.Inventory{Items: []rpkghost.Item{}, Reason: "当前环境不支持插件宿主"})
}

func (s *Server) handlePlacements(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if b, ok := s.be.(rpkgBackend); ok {
		writeJSON(w, http.StatusOK, b.RPKGPlacements())
		return
	}
	writeJSON(w, http.StatusOK, []rpkghost.Placement{})
}

func (s *Server) handleRPKGInspect(w http.ResponseWriter, r *http.Request) {
	s.handleRPKGUpload(w, r, false)
}

func (s *Server) handleRPKGInstall(w http.ResponseWriter, r *http.Request) {
	s.handleRPKGUpload(w, r, true)
}

const (
	maxRPKGPublicKeyBytes = 512
	maxRPKGOtherPartBytes = 4 << 10
)

var tmpFreeSpace = util.FreeSpace

func tmpfsCopyBudget(floor int64) (int64, error) {
	free, err := tmpFreeSpace(os.TempDir())
	if err != nil {
		return 0, err
	}
	budget := free - floor
	if budget <= 0 {
		return 0, errors.New("insufficient temp space")
	}
	if budget > rpkg.MaxPackage {
		return rpkg.MaxPackage, nil
	}
	return budget, nil
}

func isMaxBytesError(err error) bool {
	var maxErr *http.MaxBytesError
	return errors.As(err, &maxErr)
}

func ensureSafeUSBStageDir(dir string) error {
	fi, err := os.Lstat(dir)
	if err == nil {
		if !fi.IsDir() || fi.Mode()&os.ModeSymlink != 0 {
			return errors.New("USB 暂存目录异常，拒绝写入符号链接或非目录")
		}
		return nil
	}
	if errors.Is(err, os.ErrNotExist) {
		return os.MkdirAll(dir, 0o755)
	}
	return err
}

type usbStageRootBackend interface {
	OpenUSBStageRoot() (*os.Root, string, error)
}

type usbStageDirBackend interface {
	ActiveUSBStageDir() (string, error)
}

func openUSBStageHandle(be any) (*os.Root, string, error) {
	if rb, ok := be.(usbStageRootBackend); ok {
		root, dir, err := rb.OpenUSBStageRoot()
		if err != nil {
			return nil, "", err
		}
		if root == nil || strings.TrimSpace(dir) == "" {
			if root != nil {
				_ = root.Close()
			}
			return nil, "", rpkghost.ErrUSBUnavailable
		}
		return root, dir, nil
	}
	db, ok := be.(usbStageDirBackend)
	if !ok {
		return nil, "", rpkghost.ErrUSBUnavailable
	}
	dir, err := db.ActiveUSBStageDir()
	if err != nil {
		return nil, "", err
	}
	if strings.TrimSpace(dir) == "" {
		return nil, "", rpkghost.ErrUSBUnavailable
	}
	if err := ensureSafeUSBStageDir(dir); err != nil {
		return nil, "", err
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, "", err
	}
	return root, dir, nil
}

func createTempInStageRoot(root *os.Root, prefix string) (*os.File, string, error) {
	var b [8]byte
	for range 16 {
		if _, err := rand.Read(b[:]); err != nil {
			return nil, "", err
		}
		name := prefix + hex.EncodeToString(b[:]) + ".rpkg"
		f, err := root.OpenFile(name, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
		if errors.Is(err, os.ErrExist) {
			continue
		}
		if err != nil {
			return nil, "", err
		}
		return f, name, nil
	}
	return nil, "", errors.New("无法创建唯一的 USB 暂存文件")
}

func hasActiveUSB(be any) bool {
	if ub, ok := be.(interface{ ActiveUSBFreeSpace() (int64, bool) }); ok {
		_, bound := ub.ActiveUSBFreeSpace()
		return bound
	}
	return false
}

func hasInstalledUSBPlugin(rb rpkgBackend) bool {
	if rb == nil {
		return false
	}
	for _, item := range rb.RPKGList().Items {
		if item.StorageLocation == rpkghost.StorageUSB {
			return true
		}
	}
	return false
}

func isPluginInstalledOnUSB(rb rpkgBackend, id string) bool {
	if rb == nil || strings.TrimSpace(id) == "" {
		return false
	}
	for _, item := range rb.RPKGList().Items {
		if item.ID == id && item.StorageLocation == rpkghost.StorageUSB {
			return true
		}
	}
	return false
}

func (s *Server) handleRPKGUpload(w http.ResponseWriter, r *http.Request, install bool) {
	w.Header().Set("Cache-Control", "no-store")
	storageTarget := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("storage")))
	if storageTarget != "" && storageTarget != rpkghost.StorageInternal && storageTarget != rpkghost.StorageUSB {
		writeError(w, http.StatusBadRequest, "invalid_storage", "无效的存储目标（仅支持 internal 或 usb）")
		return
	}
	b, ok := s.be.(rpkgBackend)
	if install && !ok {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "插件宿主未就绪")
		return
	}
	if !s.rpkgGate.TryLock() {
		writeError(w, http.StatusConflict, "busy", "已有插件正在处理，请稍后重试")
		return
	}
	defer s.rpkgGate.Unlock()

	if gate, ok := s.be.(interface{ TryPackageWork() (func(), bool) }); ok {
		release, acquired := gate.TryPackageWork()
		if !acquired {
			writeError(w, http.StatusConflict, "busy", rpkghost.ErrBusy.Error())
			return
		}
		defer release()
	}

	var (
		stageRoot  *os.Root
		stageDir   string
		stagedUSB  bool
		tmp        *os.File
		tmpRelName string
		tmpPath    string
		pkgSize    int64
		pubKey     ed25519.PublicKey
		pubKeySet  bool
	)
	defer func() {
		if tmp != nil {
			_ = tmp.Close()
		}
		if stageRoot != nil {
			if tmpRelName != "" {
				_ = stageRoot.Remove(tmpRelName)
			}
			_ = stageRoot.Close()
		} else if tmpPath != "" {
			_ = os.Remove(tmpPath)
		}
	}()

	maxPkgCap := int64(rpkg.MaxPackage)
	maxExpCap := int64(rpkg.MaxExpanded)
	maxBodyCap := int64(rpkg.MaxPackage)
	usbBound := false
	usbInstalled := false
	if storageTarget == rpkghost.StorageUSB {
		root, dir, err := openUSBStageHandle(s.be)
		if err != nil {
			writeError(w, http.StatusConflict, "usb_unavailable", err.Error())
			return
		}
		stageRoot = root
		stageDir = dir
		stagedUSB = true
		maxPkgCap = rpkghost.USBMaxPackage
		maxExpCap = rpkghost.USBMaxExpanded
		maxBodyCap = rpkghost.USBMaxPackage
	} else if storageTarget == "" {
		usbBound = hasActiveUSB(s.be)
		usbInstalled = hasInstalledUSBPlugin(b)
		if usbBound && usbInstalled {
			maxBodyCap = rpkghost.USBMaxPackage
			if r.ContentLength > rpkg.MaxPackage {
				if root, dir, err := openUSBStageHandle(s.be); err == nil {
					stageRoot = root
					stageDir = dir
					stagedUSB = true
					maxPkgCap = rpkghost.USBMaxPackage
					maxExpCap = rpkghost.USBMaxExpanded
				}
			}
		}
	}

	control := http.NewResponseController(w)
	_ = control.SetReadDeadline(time.Now().Add(2 * time.Minute))
	defer func() { _ = control.SetReadDeadline(time.Time{}) }()

	r.Body = http.MaxBytesReader(w, r.Body, maxBodyCap+(256<<10))
	mr, err := r.MultipartReader()
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_upload", "请上传 .rpkg 插件包（multipart/form-data）")
		return
	}

	for {
		part, err := mr.NextPart()
		if err == io.EOF {
			break
		}
		if err != nil {
			if isMaxBytesError(err) {
				writeError(w, http.StatusRequestEntityTooLarge, "too_large", fmt.Sprintf("上传请求超过 %d MiB 限制", maxBodyCap>>20))
				return
			}
			writeError(w, http.StatusBadRequest, "invalid_upload", "请上传 .rpkg 插件包（multipart/form-data）")
			return
		}
		switch part.FormName() {
		case "package":
			if tmp != nil {
				_ = part.Close()
				writeError(w, http.StatusBadRequest, "invalid_upload", "只能上传一个插件包")
				return
			}
			if !strings.HasSuffix(strings.ToLower(part.FileName()), ".rpkg") {
				_ = part.Close()
				writeError(w, http.StatusBadRequest, "invalid_package", "插件包文件必须以 .rpkg 结尾")
				return
			}
			var copyLimit int64
			var freeErr error
			if stagedUSB {
				free, ferr := tmpFreeSpace(stageDir)
				if ferr != nil || free-rpkghost.USBFloorBytes <= 0 {
					freeErr = errors.New("insufficient usb space")
				} else {
					copyLimit = min(free-rpkghost.USBFloorBytes, maxPkgCap)
				}
			} else {
				copyLimit, freeErr = tmpfsCopyBudget(config.DefaultFlashFloorBytes)
				if freeErr != nil || copyLimit < maxPkgCap {
					if rb, ok := s.be.(rpkgCacheReclaimBackend); ok && rb.RPKGReclaimStoppedCache() > 0 {
						copyLimit, freeErr = tmpfsCopyBudget(config.DefaultFlashFloorBytes)
					}
				}
			}
			if freeErr != nil {
				_ = part.Close()
				writeError(w, http.StatusServiceUnavailable, "temp_unavailable", "临时空间不足或不可用，无法暂存插件包")
				return
			}
			if stagedUSB {
				f, relName, cerr := createTempInStageRoot(stageRoot, "zteplus-rpkg-")
				if cerr != nil {
					_ = part.Close()
					writeError(w, http.StatusServiceUnavailable, "temp_unavailable", "无法创建临时文件")
					return
				}
				tmp = f
				tmpRelName = relName
				tmpPath = f.Name()
			} else {
				f, cerr := os.CreateTemp("", "zteplus-rpkg-*.rpkg")
				if cerr != nil {
					_ = part.Close()
					writeError(w, http.StatusServiceUnavailable, "temp_unavailable", "无法创建临时文件")
					return
				}
				tmp = f
				tmpPath = f.Name()
			}
			n, copyErr := io.Copy(tmp, io.LimitReader(part, copyLimit+1))
			if copyErr != nil {
				if isMaxBytesError(copyErr) {
					writeError(w, http.StatusRequestEntityTooLarge, "too_large", "插件包超过大小限制")
					return
				}
				writeError(w, http.StatusBadRequest, "invalid_upload", "插件包读取失败")
				return
			}
			if !stagedUSB && storageTarget == "" && usbBound && usbInstalled && n > copyLimit {
				root, dir, serr := openUSBStageHandle(s.be)
				if serr == nil {
					free, ferr := tmpFreeSpace(dir)
					if ferr != nil || free-rpkghost.USBFloorBytes <= n {
						_ = root.Close()
					} else {
						uf, uRel, cerr := createTempInStageRoot(root, "zteplus-rpkg-")
						if cerr != nil {
							_ = root.Close()
						} else if _, skErr := tmp.Seek(0, io.SeekStart); skErr != nil {
							_ = uf.Close()
							_ = root.Remove(uRel)
							_ = root.Close()
						} else if _, cpErr := io.Copy(uf, tmp); cpErr != nil {
							_ = uf.Close()
							_ = root.Remove(uRel)
							_ = root.Close()
						} else {
							_ = tmp.Close()
							_ = os.Remove(tmpPath)
							tmp = uf
							tmpPath = uf.Name()
							tmpRelName = uRel
							stageRoot = root
							stageDir = dir
							stagedUSB = true
							maxPkgCap = rpkghost.USBMaxPackage
							maxExpCap = rpkghost.USBMaxExpanded
							copyLimit = min(free-rpkghost.USBFloorBytes, maxPkgCap)
							more, moreErr := io.Copy(tmp, io.LimitReader(part, copyLimit-n+1))
							n += more
							if moreErr != nil {
								if isMaxBytesError(moreErr) {
									writeError(w, http.StatusRequestEntityTooLarge, "too_large", "插件包超过大小限制")
									return
								}
								writeError(w, http.StatusBadRequest, "invalid_upload", "插件包读取失败")
								return
							}
						}
					}
				}
			}
			if n == 0 {
				writeError(w, http.StatusBadRequest, "invalid_package", "插件包大小无效")
				return
			}
			if n > maxPkgCap {
				writeError(w, http.StatusRequestEntityTooLarge, "too_large", "插件包超过大小限制")
				return
			}
			if n > copyLimit {
				writeError(w, http.StatusServiceUnavailable, "temp_unavailable", "临时空间不足，无法完整暂存插件包")
				return
			}
			_ = part.Close()
			pkgSize = n
		case "public_key":
			raw, readErr := io.ReadAll(io.LimitReader(part, maxRPKGPublicKeyBytes))
			_ = part.Close()
			if readErr != nil {
				if isMaxBytesError(readErr) {
					writeError(w, http.StatusRequestEntityTooLarge, "too_large", fmt.Sprintf("上传请求超过 %d MiB 限制", maxBodyCap>>20))
					return
				}
				writeError(w, http.StatusBadRequest, "invalid_upload", "公钥字段读取失败")
				return
			}
			if len(raw) == maxRPKGPublicKeyBytes {
				writeError(w, http.StatusBadRequest, "invalid_public_key", "公钥字段过长")
				return
			}
			if rawPub := strings.TrimSpace(string(raw)); rawPub != "" {
				if pubKeySet {
					writeError(w, http.StatusBadRequest, "invalid_public_key", "重复的公钥字段")
					return
				}
				k, err := rpkg.ParsePublicKey(rawPub)
				if err != nil {
					writeError(w, http.StatusBadRequest, "invalid_public_key", err.Error())
					return
				}
				pubKey = k
				pubKeySet = true
			}
		default:
			copied, drainErr := io.Copy(io.Discard, io.LimitReader(part, maxRPKGOtherPartBytes+1))
			_ = part.Close()
			if drainErr != nil {
				if isMaxBytesError(drainErr) {
					writeError(w, http.StatusRequestEntityTooLarge, "too_large", fmt.Sprintf("上传请求超过 %d MiB 限制", maxBodyCap>>20))
					return
				}
				writeError(w, http.StatusBadRequest, "invalid_upload", "上传表单字段无效")
				return
			}
			if copied > maxRPKGOtherPartBytes {
				writeError(w, http.StatusRequestEntityTooLarge, "too_large", "表单附加字段过大")
				return
			}
		}
	}

	if tmp == nil {
		writeError(w, http.StatusBadRequest, "missing_package", "请选择要上传的 .rpkg 文件")
		return
	}

	if !install {
		rep, err := rpkg.InspectWithLimits(r.Context(), tmp, pkgSize, pubKey, maxPkgCap, maxExpCap)
		if err != nil {
			writeError(w, http.StatusBadRequest, "inspect_failed", err.Error())
			return
		}
		if storageTarget == "" && pkgSize > rpkg.MaxPackage && !isPluginInstalledOnUSB(b, rep.Manifest.ID) {
			writeError(w, http.StatusRequestEntityTooLarge, "too_large", fmt.Sprintf("插件包超过内置闪存上限（%d MiB），如需安装到外接 USB 请显式指定 ?storage=usb", rpkg.MaxPackage>>20))
			return
		}
		writeJSON(w, http.StatusOK, rep)
		return
	}

	if storageTarget == "" && pkgSize > rpkg.MaxPackage {
		rep, err := rpkg.InspectWithLimits(r.Context(), tmp, pkgSize, pubKey, rpkghost.USBMaxPackage, rpkghost.USBMaxExpanded)
		if err != nil {
			writeError(w, http.StatusBadRequest, "inspect_failed", err.Error())
			return
		}
		if !isPluginInstalledOnUSB(b, rep.Manifest.ID) {
			writeError(w, http.StatusRequestEntityTooLarge, "too_large", fmt.Sprintf("插件包超过内置闪存上限（%d MiB），如需安装到外接 USB 请显式指定 ?storage=usb", rpkg.MaxPackage>>20))
			return
		}
	}

	installCtx, installCancel := context.WithTimeout(context.WithoutCancel(r.Context()), marketInstallTimeout)
	defer installCancel()
	var (
		item rpkghost.Item
		ierr error
	)
	switch storageTarget {
	case rpkghost.StorageUSB:
		if optBe, ok := s.be.(rpkgInstallOptsBackend); ok {
			item, ierr = optBe.RPKGInstallWithOptions(installCtx, tmp, pkgSize, pubKey, "", 0, rpkghost.InstallOptions{Storage: rpkghost.StorageUSB, CheckDeps: true})
		} else {
			ierr = rpkghost.ErrUSBUnavailable
		}
	case rpkghost.StorageInternal:
		if optBe, ok := s.be.(rpkgInstallOptsBackend); ok {
			item, ierr = optBe.RPKGInstallWithOptions(installCtx, tmp, pkgSize, pubKey, "", 0, rpkghost.InstallOptions{Storage: rpkghost.StorageInternal, CheckDeps: true})
		} else {
			item, ierr = b.RPKGInstall(installCtx, tmp, pkgSize, pubKey, "", 0)
		}
	default:
		item, ierr = b.RPKGInstall(installCtx, tmp, pkgSize, pubKey, "", 0)
	}
	if ierr != nil {
		if writeMissingDependencyError(w, ierr) {
			return
		}
		writeError(w, http.StatusConflict, "install_failed", ierr.Error())
		return
	}
	writeJSON(w, http.StatusOK, item)
}

func (s *Server) handleRPKGInstallScript(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	b, ok := s.be.(rpkgScriptBackend)
	if !ok {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "插件宿主未就绪")
		return
	}
	var spec rpkghost.ScriptSpec
	if !decodeJSON(w, r, &spec, 256<<10) {
		return
	}
	if strings.TrimSpace(spec.RunScript) == "" {
		writeError(w, http.StatusBadRequest, "invalid_script", "启动脚本不能为空")
		return
	}
	if !s.rpkgGate.TryLock() {
		writeError(w, http.StatusConflict, "busy", "已有插件正在处理，请稍后重试")
		return
	}
	defer s.rpkgGate.Unlock()

	if gate, ok := s.be.(interface{ TryPackageWork() (func(), bool) }); ok {
		release, acquired := gate.TryPackageWork()
		if !acquired {
			writeError(w, http.StatusConflict, "busy", rpkghost.ErrBusy.Error())
			return
		}
		defer release()
	}

	item, err := b.RPKGInstallScript(r.Context(), spec)
	if err != nil {
		switch {
		case errors.Is(err, rpkghost.ErrUnavailable):
			writeError(w, http.StatusServiceUnavailable, "unavailable", err.Error())
		case errors.Is(err, rpkghost.ErrBusy):
			writeError(w, http.StatusConflict, "busy", err.Error())
		default:
			writeError(w, http.StatusConflict, "install_failed", err.Error())
		}
		return
	}
	writeJSON(w, http.StatusOK, item)
}

func (s *Server) handleRPKGConfigFiles(w http.ResponseWriter, r *http.Request) {
	b, ok := s.be.(rpkgBackend)
	if !ok {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "插件宿主未就绪")
		return
	}
	id := r.PathValue("id")
	if bb, ok := b.(rpkgConfigBundleBackend); ok {
		bundle, err := bb.RPKGConfigBundle(id)
		if err != nil {
			writeError(w, http.StatusNotFound, "config_unavailable", err.Error())
			return
		}
		if bundle.ConfigFiles == nil {
			bundle.ConfigFiles = map[string]string{}
		}
		writeJSON(w, http.StatusOK, bundle)
		return
	}
	files, err := b.RPKGConfigFiles(id)
	if err != nil {
		writeError(w, http.StatusNotFound, "config_unavailable", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"config_files": files})
}

func (s *Server) handleRPKGConfigure(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	b, ok := s.be.(rpkgBackend)
	if !ok {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "插件宿主未就绪")
		return
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 4<<20))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_config", "配置请求体过大或读取失败")
		return
	}
	var patch rpkghost.ConfigPatch
	if err := json.Unmarshal(raw, &patch); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_config", "配置 JSON 格式无效: "+err.Error())
		return
	}
	item, err := b.RPKGConfigure(r.Context(), r.PathValue("id"), patch)
	if err != nil {
		writeError(w, http.StatusConflict, "config_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, item)
}

func (s *Server) handleRPKGAction(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	b, ok := s.be.(rpkgBackend)
	if !ok {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "插件宿主未就绪")
		return
	}
	id := r.PathValue("id")
	op := r.PathValue("action")
	actionCtx, actionCancel := context.WithTimeout(context.WithoutCancel(r.Context()), 45*time.Second)
	defer actionCancel()
	var (
		item rpkghost.Item
		err  error
	)
	switch op {
	case "start":
		item, err = b.RPKGStart(actionCtx, id)
	case "stop":
		item, err = b.RPKGStop(actionCtx, id)
	case "restart":
		item, err = b.RPKGRestart(actionCtx, id)
	case "rollback":
		item, err = b.RPKGRollback(actionCtx, id)
	case "remove":
		err = b.RPKGRemove(actionCtx, id)
		if err == nil {
			writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
			return
		}
	default:
		writeError(w, http.StatusBadRequest, "invalid_action", "未知的插件操作: "+op)
		return
	}
	if err != nil {
		if writeMissingDependencyError(w, err) {
			return
		}
		writeError(w, http.StatusConflict, "action_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, item)
}

func (s *Server) handleRPKGLogs(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	b, ok := s.be.(rpkgBackend)
	if !ok {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "插件宿主未就绪")
		return
	}
	logs, err := b.RPKGLogs(r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusNotFound, "not_found", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"logs": logs})
}

func (s *Server) handleRPKGIconGet(w http.ResponseWriter, r *http.Request) {
	b, ok := s.be.(rpkgIconBackend)
	if !ok {
		http.NotFound(w, r)
		return
	}
	raw, mimeType, err := b.RPKGIcon(r.PathValue("id"))
	if err != nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", mimeType)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; sandbox")
	if r.URL.Query().Get("v") != "" {
		w.Header().Set("Cache-Control", "private, max-age=300")
	} else {
		w.Header().Set("Cache-Control", "no-store")
	}
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(raw)
}

func (s *Server) handleRPKGIconSet(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	b, ok := s.be.(rpkgIconBackend)
	if !ok {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "插件宿主未就绪")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, rpkg.MaxIconSize+(32<<10))
	mr, err := r.MultipartReader()
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_upload", "请上传图标文件（multipart/form-data）")
		return
	}
	var (
		iconData []byte
		iconName string
		found    bool
	)
	for {
		part, err := mr.NextPart()
		if err == io.EOF {
			break
		}
		if err != nil {
			if isMaxBytesError(err) {
				writeError(w, http.StatusRequestEntityTooLarge, "too_large", "图标文件超过 64 KiB 限制")
				return
			}
			writeError(w, http.StatusBadRequest, "invalid_upload", "图标上传读取失败")
			return
		}
		if part.FormName() == "icon" {
			if found {
				_ = part.Close()
				writeError(w, http.StatusBadRequest, "invalid_upload", "一次只能上传一个图标文件")
				return
			}
			data, readErr := io.ReadAll(io.LimitReader(part, rpkg.MaxIconSize+1))
			iconName = part.FileName()
			_ = part.Close()
			if readErr != nil {
				if isMaxBytesError(readErr) {
					writeError(w, http.StatusRequestEntityTooLarge, "too_large", "图标文件超过 64 KiB 限制")
					return
				}
				writeError(w, http.StatusBadRequest, "invalid_upload", "图标读取失败")
				return
			}
			if len(data) > rpkg.MaxIconSize {
				writeError(w, http.StatusRequestEntityTooLarge, "too_large", "图标文件超过 64 KiB 限制")
				return
			}
			iconData = data
			found = true
		} else {
			_, _ = io.Copy(io.Discard, io.LimitReader(part, maxRPKGOtherPartBytes+1))
			_ = part.Close()
		}
	}
	if !found {
		writeError(w, http.StatusBadRequest, "missing_icon", "请选择要上传的图标文件")
		return
	}
	item, err := b.RPKGSetIcon(r.PathValue("id"), iconName, iconData)
	if err != nil {
		switch {
		case errors.Is(err, rpkghost.ErrNotFound):
			writeError(w, http.StatusNotFound, "not_found", err.Error())
		case errors.Is(err, rpkghost.ErrBusy), errors.Is(err, rpkghost.ErrSpace):
			writeError(w, http.StatusConflict, "icon_failed", err.Error())
		default:
			writeError(w, http.StatusBadRequest, "invalid_icon", err.Error())
		}
		return
	}
	writeJSON(w, http.StatusOK, item)
}

func (s *Server) handleRPKGIconDelete(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	b, ok := s.be.(rpkgIconBackend)
	if !ok {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "插件宿主未就绪")
		return
	}
	item, err := b.RPKGClearIcon(r.PathValue("id"))
	if err != nil {
		switch {
		case errors.Is(err, rpkghost.ErrNotFound):
			writeError(w, http.StatusNotFound, "not_found", err.Error())
		default:
			writeError(w, http.StatusConflict, "icon_failed", err.Error())
		}
		return
	}
	writeJSON(w, http.StatusOK, item)
}

func (s *Server) handleRPKGRollbackClear(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	b, ok := s.be.(rpkgClearRollbackBackend)
	if !ok {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "插件宿主未就绪")
		return
	}
	id := r.PathValue("id")
	freed, item, err := b.RPKGClearRollback(id)
	if err != nil {
		switch {
		case errors.Is(err, rpkghost.ErrNotFound):
			writeError(w, http.StatusNotFound, "not_found", err.Error())
		default:
			writeError(w, http.StatusConflict, "rollback_clear_failed", err.Error())
		}
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":          true,
		"id":          id,
		"freed_bytes": freed,
		"item":        item,
	})
}

func (s *Server) handleRPKGRunCustomAction(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	b, ok := s.be.(rpkgBackend)
	if !ok {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "插件宿主未就绪")
		return
	}
	res, err := b.RPKGRunAction(r.Context(), r.PathValue("id"), r.PathValue("action"))
	if err != nil {
		if writeMissingDependencyError(w, err) {
			return
		}
		writeError(w, http.StatusConflict, "action_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func isCacheableRPKGUIAsset(method, rest string) bool {
	if method != http.MethodGet && method != http.MethodHead {
		return false
	}
	clean := strings.TrimPrefix(path.Clean("/"+rest), "/")
	if clean == "" || clean == "." || clean == "api" || strings.HasPrefix(clean, "api/") || strings.Contains(clean, "/api/") {
		return false
	}
	switch strings.ToLower(path.Ext(clean)) {
	case ".css", ".js", ".mjs", ".svg", ".png", ".jpg", ".jpeg", ".webp", ".woff", ".woff2", ".ico":
		return true
	default:
		return false
	}
}

func isCacheableRPKGUIMIME(ct string) bool {
	ct = strings.ToLower(strings.TrimSpace(ct))
	if semi := strings.IndexByte(ct, ';'); semi >= 0 {
		ct = strings.TrimSpace(ct[:semi])
	}
	if ct == "" {
		return true
	}
	switch ct {
	case "text/css", "text/javascript", "application/javascript", "application/x-javascript",
		"image/svg+xml", "image/png", "image/jpeg", "image/webp", "image/x-icon", "image/vnd.microsoft.icon",
		"font/woff", "font/woff2", "application/font-woff", "application/font-woff2":
		return true
	default:
		return false
	}
}

type rpkgUICacheWriter struct {
	http.ResponseWriter
	wroteHeader bool
}

func (w *rpkgUICacheWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w *rpkgUICacheWriter) WriteHeader(code int) {
	if code >= 100 && code < 200 {
		w.ResponseWriter.WriteHeader(code)
		return
	}
	if !w.wroteHeader {
		w.wroteHeader = true
		h := w.Header()
		maxAge := 300
		for _, line := range h.Values("Cache-Control") {
			for directive := range strings.SplitSeq(strings.ToLower(line), ",") {
				key, value, _ := strings.Cut(directive, "=")
				switch strings.TrimSpace(key) {
				case "no-store", "no-cache", "must-revalidate":
					maxAge = 0
				case "max-age":
					age, err := strconv.Atoi(strings.Trim(strings.TrimSpace(value), "\""))
					if err != nil {
						maxAge = 0
					} else {
						maxAge = min(maxAge, age)
					}
				}
			}
		}
		hasCookie := len(h.Values("Set-Cookie")) > 0
		if (code == http.StatusOK || code == http.StatusNotModified) && maxAge > 0 && !hasCookie &&
			(code == http.StatusNotModified || isCacheableRPKGUIMIME(h.Get("Content-Type"))) {
			h.Set("Cache-Control", "private, max-age="+strconv.Itoa(maxAge))
		} else {
			h.Set("Cache-Control", "no-store")
		}
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *rpkgUICacheWriter) Write(p []byte) (int, error) {
	if !w.wroteHeader {
		w.WriteHeader(http.StatusOK)
	}
	return w.ResponseWriter.Write(p)
}

func (s *Server) handleRPKGUI(w http.ResponseWriter, r *http.Request) {
	origin := r.Header.Get("Origin")
	write := r.Method != "GET" && r.Method != "HEAD" && r.Method != "OPTIONS"
	if (write || origin != "") && !s.sameOrigin(origin, r.Host) {
		writeError(w, http.StatusForbidden, "origin_invalid", "插件请求来源不匹配")
		return
	}
	b, ok := s.be.(rpkgBackend)
	if !ok {
		http.Error(w, "插件宿主未就绪", http.StatusServiceUnavailable)
		return
	}
	rest := r.PathValue("rest")
	target := w
	if isCacheableRPKGUIAsset(r.Method, rest) {
		w.Header().Del("Cache-Control")
		target = &rpkgUICacheWriter{ResponseWriter: w}
	}
	b.RPKGServeUI(target, r, r.PathValue("id"), rest)
}
