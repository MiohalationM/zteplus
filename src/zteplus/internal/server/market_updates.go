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
	var rpkgs []marketAsset
	for _, a := range rel.Assets {
		name := strings.ToLower(a.Name)
		if a.State != "uploaded" || a.ID <= 0 || !strings.HasSuffix(name, ".rpkg") || a.Size <= 0 || a.Size > rpkg.MaxPackage {
			continue
		}
		if a.ID == t.AssetID {
			return "current"
		}
		rpkgs = append(rpkgs, a)
	}
	if len(rpkgs) == 0 {
		return "manual"
	}
	if !t.Auto || !t.Verified {
		return "available"
	}
	host := marketHostInfoFromBackend(b, t.DiskBytes)
	_, rec, _, _, ambiguous := selectMarketPackage(rpkgs, host)
	if rec.ID <= 0 || !rec.ArchMatch || !rec.FitsStorage || ambiguous {
		return "manual"
	}
	a := rec
	release, ok := b.TryPackageWork()
	if !ok {
		return "available"
	}
	defer release()
	if free, e := tmpFreeSpace(os.TempDir()); e != nil || free < a.Size+config.DefaultFlashFloorBytes {
		return "manual"
	}
	f, e := os.CreateTemp("", "zteplus-market-*.rpkg")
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
	n, e := downloadMarketAssetWithMirrors(dlCtx, dlClient, t.Repo, a, false, f, false, nil)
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
