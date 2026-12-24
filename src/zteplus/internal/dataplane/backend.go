package dataplane

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"regexp"
	"strings"
)

var legacyVersion = regexp.MustCompile(`^v1\.([46]\.[0-9]+( \(legacy\))?|8\.[0-9]+ \(legacy\))$`)

func (b iptablesBackend) verifyFamily(ctx context.Context, family string) error {
	out, err := run(b.r, ctx, family, "--version")
	if err != nil {
		return err
	}
	version, ok := strings.CutPrefix(out, family+" ")
	if !ok || !legacyVersion.MatchString(version) {
		return fmt.Errorf("dataplane: unsupported %s %q (requires legacy 1.4/1.6/1.8)", family, out)
	}
	return nil
}

// Backend abstracts the kernel packet-filter command backend.
// The shipped implementation targets legacy iptables/ip6tables while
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
	if err := b.verifyFamily(ctx, "iptables"); err != nil {
		return err
	}
	err := b.verifyFamily(ctx, "ip6tables")
	if errors.Is(err, exec.ErrNotFound) {
		return nil
	}
	return err
}

func (b iptablesBackend) HasIPv6(ctx context.Context) bool {
	return b.verifyFamily(ctx, "ip6tables") == nil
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
