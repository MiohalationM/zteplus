package stewards

import (
	"fmt"
	"io"
	"os"
	"strings"
	"testing"
	"time"

	"zteplus/internal/model"
)

type benchmarkProc struct{ *fakeProc }

func (p benchmarkProc) Open(path string) (io.ReadCloser, error) {
	data, ok := p.files[path]
	if !ok {
		return nil, os.ErrNotExist
	}
	return io.NopCloser(strings.NewReader(data)), nil
}

// The stock router has a 20,000-entry limit. Exercise both a typical busy
// table and the limit, with a full day of history and 32 source addresses.
func BenchmarkMonitor(b *testing.B) {
	for _, count := range []int{1200, 20000} {
		var table strings.Builder
		for i := 0; i < count; i++ {
			fmt.Fprintf(&table, "ipv4 2 tcp 6 300 ESTABLISHED src=192.0.2.%d dst=203.0.113.1 sport=%d dport=443 src=203.0.113.1 dst=198.51.100.1 sport=443 dport=%d [ASSURED] mark=0 use=1\n", 1+i%32, 1024+i, 1024+i)
		}
		now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
		proc := &fakeProc{files: map[string]string{
			"/proc/net/dev": netdevLine(1<<20, 1<<18),
			"/proc/meminfo": "MemTotal: 422640 kB\nMemAvailable: 250000 kB\n",
			"/proc/stat":    "cpu 100 0 50 800 50 0 0 0 0 0\n",
			"/proc/sys/net/netfilter/nf_conntrack_count": fmt.Sprint(count),
			"/proc/net/nf_conntrack":                     table.String(),
		}}
		m := NewMonitor(proc, "ppp0", func() time.Time { return now }, nil)
		for i := 1440; i > 0; i-- {
			m.buckets.Add(model.TrafficBucket{Time: now.Add(-time.Duration(i) * time.Minute), RxBytes: 100, TxBytes: 10})
		}
		b.Run(fmt.Sprintf("Tick/%d", count), func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				if m.Tick().Conntrack != count {
					b.Fatal("incorrect connection count")
				}
			}
		})
		data := []byte(table.String())
		b.Run(fmt.Sprintf("Detail/%d", count), func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				n, sources := ParseConntrack(data)
				if n != count || len(sources) != 32 {
					b.Fatal("incorrect source distribution")
				}
			}
		})
		// Simulate monitorLoop's 30 ticks and 12 device estimates per minute.
		// Measure the sampler, excluding device discovery and external commands.
		b.Run(fmt.Sprintf("Minute/%d", count), func(b *testing.B) {
			devices := make([]model.Device, 32)
			for i := range devices {
				devices[i].IP = fmt.Sprintf("192.0.2.%d", i+1)
				devices[i].MAC = fmt.Sprintf("02:00:00:00:00:%02x", i)
			}
			clock := now
			mon := NewMonitor(benchmarkProc{proc}, "ppp0", func() time.Time { return clock }, nil)
			for i := 1440; i > 0; i-- {
				mon.buckets.Add(model.TrafficBucket{Time: clock.Add(-time.Duration(i) * time.Minute)})
			}
			b.ReportAllocs()
			for b.Loop() {
				for tick := 1; tick <= 30; tick++ {
					clock = clock.Add(2 * time.Second)
					mon.Tick()
					if tick%10 == 0 || tick%3 == 0 {
						if mon.EstimateDevices(devices)[0].ConnCount == 0 {
							b.Fatal("missing device estimate")
						}
					}
				}
			}
		})
	}
}
