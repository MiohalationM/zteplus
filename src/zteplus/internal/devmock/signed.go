package devmock

import (
	"context"
	"crypto/ed25519"
	"io"
	"net/http"

	"zteplus/internal/model"
	"zteplus/internal/rpkg"
	"zteplus/internal/rpkghost"
	"zteplus/internal/timeline"
)

// SignedRouter wires a real rpkghost.Manager onto the devmock Backend for local testing.
type SignedRouter struct {
	*Backend
	Host   *rpkghost.Manager
	Events timeline.Log
}

func (b *SignedRouter) Status() model.Status {
	s := b.Backend.Status()
	s.Plugins = b.Host.Summary()
	return s
}

func (b *SignedRouter) TimelinePage(limit int, cursor string) (timeline.Page, error) {
	return b.Events.Page(limit, cursor)
}

func (b *SignedRouter) TimelineExport() timeline.Archive { return b.Events.Export() }
func (b *SignedRouter) RPKGMCP() []rpkghost.MCPStatus    { return b.Host.MCPStatus() }
func (b *SignedRouter) RPKGConfigFiles(id string) (map[string]string, error) {
	return b.Host.ConfigFiles(id)
}
func (b *SignedRouter) RPKGConfigBundle(id string) (rpkghost.ConfigBundle, error) {
	return b.Host.ConfigBundle(id)
}
func (b *SignedRouter) RPKGList() rpkghost.Inventory { return b.Host.List() }
func (b *SignedRouter) RPKGInspect(ctx context.Context, r io.ReaderAt, n int64, k ed25519.PublicKey) (*rpkg.Report, error) {
	return rpkg.Inspect(ctx, r, n, k)
}
func (b *SignedRouter) RPKGInstall(ctx context.Context, r io.ReaderAt, n int64, k ed25519.PublicKey, repo string, asset int64) (rpkghost.Item, error) {
	item, err := b.Host.InstallWithOptions(ctx, r, n, k, repo, asset, rpkghost.InstallOptions{CheckDeps: true})
	if err == nil {
		b.Events.Append("plugin.install", "success")
	}
	return item, err
}
func (b *SignedRouter) RPKGInstallWithOptions(ctx context.Context, r io.ReaderAt, n int64, k ed25519.PublicKey, repo string, asset int64, opts rpkghost.InstallOptions) (rpkghost.Item, error) {
	opts.CheckDeps = true
	item, err := b.Host.InstallWithOptions(ctx, r, n, k, repo, asset, opts)
	if err == nil {
		b.Events.Append("plugin.install", "success")
	}
	return item, err
}
func (b *SignedRouter) RPKGInstallScript(ctx context.Context, spec rpkghost.ScriptSpec) (rpkghost.Item, error) {
	item, err := b.Host.InstallScript(ctx, spec)
	if err == nil {
		b.Events.Append("plugin.install", "success")
	}
	return item, err
}
func (b *SignedRouter) RPKGConfigure(ctx context.Context, id string, patch rpkghost.ConfigPatch) (rpkghost.Item, error) {
	return b.Host.Configure(ctx, id, patch)
}
func (b *SignedRouter) RPKGStart(ctx context.Context, id string) (rpkghost.Item, error) {
	return b.Host.Start(ctx, id)
}
func (b *SignedRouter) RPKGStop(ctx context.Context, id string) (rpkghost.Item, error) {
	return b.Host.Stop(ctx, id, false)
}
func (b *SignedRouter) RPKGRestart(ctx context.Context, id string) (rpkghost.Item, error) {
	return b.Host.Restart(ctx, id)
}
func (b *SignedRouter) RPKGRollback(ctx context.Context, id string) (rpkghost.Item, error) {
	return b.Host.Rollback(ctx, id)
}
func (b *SignedRouter) RPKGClearRollback(id string) (int64, rpkghost.Item, error) {
	return b.Host.ClearRollback(id)
}
func (b *SignedRouter) RPKGRemove(ctx context.Context, id string) error {
	err := b.Host.Remove(ctx, id)
	if err == nil {
		b.Events.Append("plugin.uninstall", "success")
	}
	return err
}
func (b *SignedRouter) RPKGLogs(id string) (string, error) { return b.Host.Logs(id) }
func (b *SignedRouter) RPKGRedactedLogTail(id string, maxLines, maxBytes int) (string, error) {
	return b.Host.RedactedLogTail(id, maxLines, maxBytes)
}
func (b *SignedRouter) RPKGRunAction(ctx context.Context, id, action string) (rpkghost.ActionResult, error) {
	return b.Host.RunAction(ctx, id, action)
}
func (b *SignedRouter) RPKGServeUI(w http.ResponseWriter, r *http.Request, id, rest string) {
	b.Host.ServeUI(w, r, id, rest)
}
func (b *SignedRouter) RPKGIcon(id string) ([]byte, string, error) {
	return b.Host.Icon(id)
}
func (b *SignedRouter) RPKGSetIcon(id, filename string, raw []byte) (rpkghost.Item, error) {
	return b.Host.SetIcon(id, filename, raw)
}
func (b *SignedRouter) RPKGClearIcon(id string) (rpkghost.Item, error) {
	return b.Host.ClearIcon(id)
}
func (b *SignedRouter) RPKGPlacements() []rpkghost.Placement { return b.Host.Placements() }
