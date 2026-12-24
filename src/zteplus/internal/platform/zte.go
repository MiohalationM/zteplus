package platform

import (
	"context"

	"zteplus/internal/hwprofile"
)

// ZTEAdapter implements Adapter for stock ZTE router firmware (e.g. BE3600 Pro,
// BE5100, BE7200 Pro+).
type ZTEAdapter struct{}

func init() {
	Register(PriorityZTE, func() Adapter { return ZTEAdapter{} })
}

func (ZTEAdapter) Name() string              { return "zte" }
func (ZTEAdapter) DisplayName() string       { return "ZTE Stock" }
func (ZTEAdapter) SupportsStockTuning() bool { return true }
func (ZTEAdapter) DefaultDataDir() string    { return "/Plugin/zteplus" }
func (ZTEAdapter) DefaultLANBridge() string  { return "br0" }

func (ZTEAdapter) Detect(_ context.Context, fs hwprofile.FSReader) bool {
	if fs == nil {
		fs = hwprofile.OSReader{}
	}
	_, err := fs.Stat("/proc/capability/boardtype")
	return err == nil
}

func (ZTEAdapter) ProbeHardware(ctx context.Context, fs hwprofile.FSReader, cmd hwprofile.CmdRunner) hwprofile.Profile {
	return hwprofile.Probe(ctx, fs, cmd)
}
