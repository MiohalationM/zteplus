package dataplane

import (
	"context"
	"fmt"
	"strings"
)

// Backend abstracts the kernel packet-filter command backend.
// The shipped implementation targets legacy iptables/ip6tables v1.4.x while
// leaving a clean seam for a future nftables backend without modifying
// callers in internal/app.
type Backend interface {
	Name() string
	VerifyVersion(ctx context.Context) error
	HasIPv6(ctx context.Context) bool
	ExecTable(ctx context.Context, table string, args ...string) (string, error)
	ExecFamily(ctx context.Context, family string, args ...string) (string, error)
	ExecIP(ctx context.Context, args ...string) (string, error)
}

type iptablesBackend struct {
	r Runner
}

func newIPTablesBackend(r Runner) Backend {
	if r == nil {
		r = ExecRunner{}
	}
	return iptablesBackend{r: r}
}

func (iptablesBackend) Name() string { return "iptables" }

func (b iptablesBackend) VerifyVersion(ctx context.Context) error {
	out, err := run(b.r, ctx, "iptables", "--version")
	if err != nil {
		return err
	}
	if !strings.Contains(out, "v1.4") {
		return fmt.Errorf("dataplane: unsupported iptables %q (4B8 requires 1.4.x)", out)
	}
	return nil
}

func (b iptablesBackend) HasIPv6(ctx context.Context) bool {
	_, _, err := b.r.Run(ctx, "ip6tables", "--version")
	return err == nil
}

func (b iptablesBackend) ExecTable(ctx context.Context, table string, args ...string) (string, error) {
	full := make([]string, 0, len(args)+2)
	full = append(full, "-t", table)
	full = append(full, args...)
	return run(b.r, ctx, "iptables", full...)
}

func (b iptablesBackend) ExecFamily(ctx context.Context, family string, args ...string) (string, error) {
	return run(b.r, ctx, family, args...)
}

func (b iptablesBackend) ExecIP(ctx context.Context, args ...string) (string, error) {
	return run(b.r, ctx, "ip", args...)
}
