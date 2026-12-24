package server

import (
	"context"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"zteplus/internal/config"
	"zteplus/internal/rpkg"
	"zteplus/internal/rpkghost"
)

type marketUpdater interface {
	MarketClient() *http.Client
	TryPackageWork() (func(), bool)
	PluginUpdateTargets() []rpkghost.UpdateTarget
	PluginUpdateStatus(rpkghost.UpdateTarget, string)
	PluginAutoInstall(context.Context, rpkghost.UpdateTarget, int64, io.ReaderAt, int64) error
}

func (s *Server) checkUpdates(ctx context.Context) {
	b, ok := s.be.(marketUpdater)
	if !ok {
		return
	}
	timer := time.NewTimer(2 * time.Minute)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
		for _, t := range b.PluginUpdateTargets() {
			if ctx.Err() != nil {
				return
			}
			c := prepareMarketDownloadClient(b.MarketClient())
			c.Jar = nil
			check, done := context.WithTimeout(ctx, marketMetaTimeout+marketDownloadMaxTimeout+marketInstallTimeout)
			status := checkRelease(check, c, b, t)
			done()
			b.PluginUpdateStatus(t, status)
		}
		timer.Reset(24 * time.Hour)
	}
}

func checkRelease(ctx context.Context, c *http.Client, b marketUpdater, t rpkghost.UpdateTarget) string {
	if !validRepo(t.Repo) {
		return "manual"
	}
	metaCtx, metaCancel := context.WithTimeout(ctx, marketMetaTimeout)
	rel, metaErr := fetchMarketRelease(metaCtx, c, t.Repo, nil)
	metaCancel()
	if metaErr != nil || rel.Tag == "" {
		return "failed"
	}
	isUSB := t.StorageLocation == rpkghost.StorageUSB
	maxPkgCap := int64(rpkg.MaxPackage)
	if isUSB {
		maxPkgCap = rpkghost.USBMaxPackage
	}
	var rpkgs []marketAsset
	for _, a := range rel.Assets {
		name := strings.ToLower(a.Name)
		if a.State != "uploaded" || a.ID <= 0 || !strings.HasSuffix(name, ".rpkg") || a.Size <= 0 {
			continue
		}
		if a.ID == t.AssetID {
			return "current"
		}
		if a.Size > maxPkgCap {
			continue
		}
		rpkgs = append(rpkgs, a)
	}
	if len(rpkgs) == 0 {
		return "manual"
	}
	if !t.Auto || !t.Verified {
		return "available"
	}
	candidates := rpkgs
	if !t.RequiresSharedRuntime {
		filtered := make([]marketAsset, 0, len(rpkgs))
		for _, a := range rpkgs {
			if _, vTag := classifyMarketAsset(a.Name); vTag == "shared" {
				continue
			}
			filtered = append(filtered, a)
		}
		candidates = filtered
		if len(candidates) == 0 {
			return "manual"
		}
	}
	internalReclaimable := t.DiskBytes
	if isUSB {
		internalReclaimable = 0
	}
	host := marketHostInfoWithRepo(b, internalReclaimable, nil, false, t.Repo)
	if isUSB {
		if !host.USBBound || host.USBFreeBytes < 0 {
			return "manual"
		}
		host.USBFreeBytes += max(0, t.DiskBytes)
	}
	_, rec, _, _, ambiguous := selectMarketPackageWithTarget(candidates, host, isUSB)
	fits := rec.FitsStorage
	if isUSB {
		fits = rec.FitsUSB
	}
	if rec.ID <= 0 || !rec.ArchMatch || !fits || ambiguous {
		return "manual"
	}
	a := rec
	release, ok := b.TryPackageWork()
	if !ok {
		return "available"
	}
	defer release()
	stageDir := ""
	freeCheckDir := os.TempDir()
	floor := int64(config.DefaultFlashFloorBytes)
	if isUSB {
		usbStageBe, ok := b.(interface{ ActiveUSBStageDir() (string, error) })
		if !ok {
			return "manual"
		}
		dir, err := usbStageBe.ActiveUSBStageDir()
		if err != nil || strings.TrimSpace(dir) == "" {
			return "manual"
		}
		if err := ensureSafeUSBStageDir(dir); err != nil {
			return "manual"
		}
		stageDir = dir
		freeCheckDir = dir
		floor = rpkghost.USBFloorBytes
	}
	if free, e := tmpFreeSpace(freeCheckDir); e != nil || free < a.Size+floor {
		return "manual"
	}
	f, e := os.CreateTemp(stageDir, "zteplus-market-*.rpkg")
	if e != nil {
		return "failed"
	}
	tmpName := f.Name()
	defer func() {
		_ = f.Close()
		_ = os.Remove(tmpName)
	}()
	dlClient := prepareMarketDownloadClient(c)
	defer dlClient.CloseIdleConnections()
	dlCtx, dlCancel := context.WithTimeout(ctx, marketDownloadMaxTimeout)
	n, e := downloadMarketAssetWithMirrors(dlCtx, dlClient, t.Repo, a, f, false, nil)
	dlErr := dlCtx.Err()
	dlCancel()
	if e != nil || n != a.Size || dlErr != nil || ctx.Err() != nil {
		return "failed"
	}
	installCtx, installCancel := context.WithTimeout(ctx, marketInstallTimeout)
	defer installCancel()
	if b.PluginAutoInstall(installCtx, t, a.ID, f, n) != nil {
		return "manual"
	}
	return "updated"
}
