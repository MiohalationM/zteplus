package server

import (
	"context"
	"crypto/ed25519"
	"io"
	"net/http"
	"strings"

	"zteplus/internal/rpkghost"
)

type rpkgUSBBackend interface {
	USBStorageStatus() any
}

type rpkgUSBControlBackend interface {
	BindUSBVolume(mountPoint string) (any, error)
	EjectUSBVolume(ctx context.Context) error
	UnbindUSBVolume(ctx context.Context) (any, error)
	ActiveUSBStageDir() (string, error)
}

type rpkgInstallOptsBackend interface {
	RPKGInstallWithOptions(context.Context, io.ReaderAt, int64, ed25519.PublicKey, string, int64, rpkghost.InstallOptions) (rpkghost.Item, error)
}

type backupPluginRecipesBackend interface {
	PendingPluginRecipesJSON() any
	ApplyPluginRecipeConfig(ctx context.Context, id string) (rpkghost.Item, error)
	ClearPendingPluginRecipes()
}

func (s *Server) handleRPKGUSBStatus(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if b, ok := s.be.(interface{ USBStorageStatusAny() any }); ok {
		writeJSON(w, http.StatusOK, b.USBStorageStatusAny())
		return
	}
	if b, ok := s.be.(rpkgUSBBackend); ok {
		writeJSON(w, http.StatusOK, b.USBStorageStatus())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"bound_volume_id": "",
		"volumes":         []any{},
		"beta":            true,
	})
}

func (s *Server) handleRPKGUSBBind(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	b, ok := s.be.(interface {
		BindUSBVolumeAny(mountPoint string) (any, error)
	})
	if !ok {
		writeError(w, http.StatusNotImplemented, "not_supported", "当前环境不支持 USB 扩展存储绑定")
		return
	}
	var req struct {
		MountPoint string `json:"mount_point"`
	}
	if !decodeJSON(w, r, &req, 8<<10) {
		return
	}
	if strings.TrimSpace(req.MountPoint) == "" {
		writeError(w, http.StatusBadRequest, "invalid_mount", "请提供有效的 USB 挂载路径")
		return
	}
	if !s.rpkgGate.TryLock() {
		writeError(w, http.StatusConflict, "busy", "已有插件正在安装或下载，请稍后再绑定 USB")
		return
	}
	defer s.rpkgGate.Unlock()
	st, err := b.BindUSBVolumeAny(req.MountPoint)
	if err != nil {
		writeError(w, http.StatusConflict, "usb_bind_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, st)
}

func (s *Server) handleRPKGUSBEject(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	b, ok := s.be.(interface {
		EjectUSBVolume(ctx context.Context) error
	})
	if !ok {
		writeError(w, http.StatusNotImplemented, "not_supported", "当前环境不支持安全弹出 USB")
		return
	}
	if !s.rpkgGate.TryLock() {
		writeError(w, http.StatusConflict, "busy", "已有插件正在安装或下载，请稍后再弹出 USB")
		return
	}
	defer s.rpkgGate.Unlock()
	if err := b.EjectUSBVolume(r.Context()); err != nil {
		writeError(w, http.StatusConflict, "usb_eject_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleRPKGUSBUnbind(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	b, ok := s.be.(interface {
		UnbindUSBVolumeAny(ctx context.Context) (any, error)
	})
	if !ok {
		writeError(w, http.StatusNotImplemented, "not_supported", "当前环境不支持解绑 USB 扩展存储")
		return
	}
	if !s.rpkgGate.TryLock() {
		writeError(w, http.StatusConflict, "busy", "已有插件正在安装或下载，请稍后再弹出 USB")
		return
	}
	defer s.rpkgGate.Unlock()
	st, err := b.UnbindUSBVolumeAny(r.Context())
	if err != nil {
		writeError(w, http.StatusConflict, "usb_unbind_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, st)
}

func (s *Server) handleBackupPluginRecipesGet(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if b, ok := s.be.(backupPluginRecipesBackend); ok {
		writeJSON(w, http.StatusOK, map[string]any{"recipes": b.PendingPluginRecipesJSON()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"recipes": []any{}})
}

func (s *Server) handleBackupPluginRecipeApply(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	b, ok := s.be.(backupPluginRecipesBackend)
	if !ok {
		writeError(w, http.StatusNotImplemented, "not_supported", "当前环境不支持应用插件备份配方")
		return
	}
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		writeError(w, http.StatusBadRequest, "invalid_id", "插件 ID 不能为空")
		return
	}
	item, err := b.ApplyPluginRecipeConfig(r.Context(), id)
	if err != nil {
		writeError(w, http.StatusConflict, "recipe_apply_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, item)
}

func (s *Server) handleBackupPluginRecipesClear(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if b, ok := s.be.(backupPluginRecipesBackend); ok {
		b.ClearPendingPluginRecipes()
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}
