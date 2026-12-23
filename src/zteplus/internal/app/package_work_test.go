package app

import (
	"errors"
	"net/http"
	"testing"

	"zteplus/internal/server"
)

func TestPackageScratchExcludesOTAWithoutBlockingRescue(t *testing.T) {
	a := signedCore(t, t.TempDir())
	release, ok := a.TryPackageWork()
	if !ok {
		t.Fatal("empty slot unavailable")
	}
	if _, err := a.PreviewUpdate(t.Context(), server.UpdatePreviewRequest{}); !errors.Is(err, errPackageBusy) {
		t.Fatal("OTA preview raced upload", err)
	}
	if _, err := a.ApplyUpdate(t.Context(), "invalid"); !errors.Is(err, errPackageBusy) {
		t.Fatal("OTA application raced upload", err)
	}
	if got := pluginCtl(t, a, http.MethodPost, "/plugins/disable-all", 200); got["disabled"] != true {
		t.Fatal("rescue unavailable")
	}
	release()
	if _, err := a.PreviewUpdate(t.Context(), server.UpdatePreviewRequest{}); err == nil || errors.Is(err, errPackageBusy) {
		t.Fatal("unexpected preview result", err)
	}
	if _, err := a.ApplyUpdate(t.Context(), "invalid"); err == nil || errors.Is(err, errPackageBusy) {
		t.Fatal("unexpected apply result", err)
	}
	release, ok = a.TryPackageWork()
	if !ok {
		t.Fatal("failed OTA leaked scratch reservation")
	}
	release()
}
