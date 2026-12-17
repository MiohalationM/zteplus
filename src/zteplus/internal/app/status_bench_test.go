package app

import (
	"fmt"
	"testing"

	"zteplus/internal/config"
)

func BenchmarkStatus(b *testing.B) {
	a := newTestApp(b)
	if err := a.Store().Update(func(cfg *config.Config) error {
		for i := 0; i < 32; i++ {
			cfg.Devices[fmt.Sprintf("02:00:00:00:00:%02x", i)] = config.DeviceOverride{Role: "smart"}
		}
		return nil
	}); err != nil {
		b.Fatal(err)
	}
	for range 120 {
		a.mon.Tick()
	}
	b.ReportAllocs()
	for b.Loop() {
		_ = a.Status()
	}
}
