package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"zteplus/internal/dnsguard"
)

func TestMemoryBench(t *testing.T) {
	results := runMemoryBench(10 * time.Millisecond)
	if len(results) != 3 {
		t.Fatalf("len(results) = %d, want 3", len(results))
	}
	wantLabels := []string{"L1D", "L2", "DRAM"}
	wantSizes := []int{32 * 1024, 256 * 1024, 8 * 1024 * 1024}
	for i, r := range results {
		if r.Label != wantLabels[i] || r.SizeBytes != wantSizes[i] {
			t.Fatalf("tier %d = (%s, %d), want (%s, %d)", i, r.Label, r.SizeBytes, wantLabels[i], wantSizes[i])
		}
		if r.Iterations <= 0 || r.CopyGiBs <= 0 || r.ElapsedMS < 5 {
			t.Fatalf("tier %s invalid metrics: %+v", r.Label, r)
		}
		if r.RWGiBs <= r.CopyGiBs {
			t.Fatalf("tier %s RWGiBs (%f) should exceed CopyGiBs (%f)", r.Label, r.RWGiBs, r.CopyGiBs)
		}
	}
}

func TestTLSBench(t *testing.T) {
	origProcs := runtime.GOMAXPROCS(0)
	maxThreads := min(origProcs, 2)
	results, err := runTLSBench(10*time.Millisecond, maxThreads)
	if err != nil {
		t.Fatalf("runTLSBench failed: %v", err)
	}
	if got := runtime.GOMAXPROCS(0); got != origProcs {
		t.Fatalf("GOMAXPROCS not restored: got %d want %d", got, origProcs)
	}
	wantPerCipher := 1
	if maxThreads > 1 {
		wantPerCipher = 2
	}
	if len(results) != 3*wantPerCipher {
		t.Fatalf("len(results) = %d, want %d", len(results), 3*wantPerCipher)
	}
	seenCiphers := map[string]int{}
	for _, r := range results {
		seenCiphers[r.CipherSuite]++
		if r.Bytes <= 0 || r.Mbps <= 0 || r.ElapsedMS <= 0 {
			t.Fatalf("invalid TLS result: %+v", r)
		}
	}
	for _, spec := range tlsBenchCiphers {
		if seenCiphers[spec.name] != wantPerCipher {
			t.Fatalf("cipher %s count = %d, want %d", spec.name, seenCiphers[spec.name], wantPerCipher)
		}
	}
}

func TestDNSGuardSweepAndRestoreMemLimit(t *testing.T) {
	beforeLimit := debug.SetMemoryLimit(-1)

	rows, err := runDNSGuardSweep([]int{1500, 3000}, 128, 1000)
	if err != nil {
		t.Fatalf("runDNSGuardSweep failed: %v", err)
	}
	if afterLimit := debug.SetMemoryLimit(-1); afterLimit != beforeLimit {
		t.Fatalf("GOMEMLIMIT not restored: got %d want %d", afterLimit, beforeLimit)
	}

	if len(rows) != 2 {
		t.Fatalf("len(rows) = %d, want 2", len(rows))
	}
	for i, wantRules := range []int{1500, 3000} {
		r := rows[i]
		if r.Rules != wantRules || r.LoadedRules != wantRules {
			t.Fatalf("row %d rules = (%d/%d), want %d", i, r.Rules, r.LoadedRules, wantRules)
		}
		if r.MemLimitMB != 128 {
			t.Fatalf("row %d memlimit_mb = %d, want 128", i, r.MemLimitMB)
		}
		if r.CompactBytes <= 0 || r.BytesPerRule <= 0 {
			t.Fatalf("row %d compact bytes invalid: %+v", i, r)
		}
		if r.ColdLoadMS <= 0 || r.HotReloadMS <= 0 {
			t.Fatalf("row %d durations invalid: %+v", i, r)
		}
		if r.RSSBytes == 0 || r.PeakRSSBytes < r.RSSBytes || r.RSSSource == "" {
			t.Fatalf("row %d RSS invalid: %+v", i, r)
		}
		if r.LookupQueries != 1000 || r.LookupHits != 500 {
			t.Fatalf("row %d lookups = (%d hits / %d total), want 500/1000", i, r.LookupHits, r.LookupQueries)
		}
		if r.LookupP50US < 0 || r.LookupP99US < r.LookupP50US {
			t.Fatalf("row %d lookup percentiles invalid: p50=%f p99=%f", i, r.LookupP50US, r.LookupP99US)
		}
		if r.GCMaxPauseUS < 0 || r.GCCount < 0 {
			t.Fatalf("row %d GC stats invalid: %+v", i, r)
		}
	}
	if rows[1].CompactBytes <= rows[0].CompactBytes {
		t.Fatalf("expected 3000 rules (%d B) > 1500 rules (%d B)", rows[1].CompactBytes, rows[0].CompactBytes)
	}
}

func TestSyntheticReadersConsistency(t *testing.T) {
	const n = 257
	rawImp, err := dnsguard.ParseImportReaderLimit(newSyntheticRawReader(n), n)
	if err != nil {
		t.Fatalf("ParseImportReaderLimit failed: %v", err)
	}
	revImp, err := dnsguard.MergeNormalizedReaders([]io.Reader{newSyntheticRevReader(n)}, n, rawImp.DataBytes())
	if err != nil {
		t.Fatalf("MergeNormalizedReaders failed: %v", err)
	}
	if rawImp.BlockLen() != n || revImp.BlockLen() != n {
		t.Fatalf("lens = (%d, %d), want %d", rawImp.BlockLen(), revImp.BlockLen(), n)
	}
	if rawImp.DataBytes() != revImp.DataBytes() {
		t.Fatalf("DataBytes mismatch: raw=%d rev=%d", rawImp.DataBytes(), revImp.DataBytes())
	}
	width := synthDigitWidth(n)
	for i := 0; i < n; i++ {
		d := synthDomainString(i, width)
		if !rawImp.Block.Has(d) || !revImp.Block.Has(d) {
			t.Fatalf("domain %q missing after import", d)
		}
		nm := synthNearMissString(i, width)
		if rawImp.Block.Has(nm) || revImp.Block.Has(nm) {
			t.Fatalf("near-miss %q unexpectedly matched", nm)
		}
	}
}

func TestDiffGCStats(t *testing.T) {
	before := debug.GCStats{
		NumGC:      10,
		PauseTotal: 1000 * time.Microsecond,
		Pause:      []time.Duration{999 * time.Microsecond, 800 * time.Microsecond},
	}
	after := debug.GCStats{
		NumGC:      13,
		PauseTotal: 1650 * time.Microsecond,
		// Most recent 3 pauses belong to the delta; index 3 is older and must be ignored.
		Pause: []time.Duration{
			120 * time.Microsecond,
			410 * time.Microsecond,
			120 * time.Microsecond,
			9999 * time.Microsecond,
		},
	}
	delta, maxP, totalP := diffGCStats(before, after)
	if delta != 3 || maxP != 410*time.Microsecond || totalP != 650*time.Microsecond {
		t.Fatalf("diffGCStats = (%d, %v, %v), want (3, 410µs, 650µs)", delta, maxP, totalP)
	}

	d0, m0, t0 := diffGCStats(before, before)
	if d0 != 0 || m0 != 0 || t0 != 0 {
		t.Fatalf("zero delta = (%d, %v, %v), want all zero", d0, m0, t0)
	}
}

func TestBuildDNSQueryAAndLiveUDPBench(t *testing.T) {
	pkt, err := buildDNSQueryA(0x4242, "router.lan")
	if err != nil {
		t.Fatalf("buildDNSQueryA failed: %v", err)
	}
	q, err := dnsguard.ParseQuery(pkt)
	if err != nil {
		t.Fatalf("dnsguard.ParseQuery rejected packet: %v", err)
	}
	if q.ID != 0x4242 || q.Name != "router.lan" || q.QType != 1 || q.QClass != 1 || !q.RD {
		t.Fatalf("parsed query mismatch: %+v", q)
	}

	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen mock UDP DNS: %v", err)
	}
	defer pc.Close()

	var served atomic.Int64
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 512)
		for {
			n, addr, rerr := pc.ReadFrom(buf)
			if rerr != nil {
				return
			}
			pq, perr := dnsguard.ParseQuery(buf[:n])
			if perr != nil {
				continue
			}
			served.Add(1)
			resp := dnsguard.BuildAnswer(pq, 1, []byte{192, 168, 5, 1}, 60)
			_, _ = pc.WriteTo(resp, addr)
		}
	}()

	res, err := runDNSBench(pc.LocalAddr().String(), "router.lan", 4, 40*time.Millisecond)
	_ = pc.Close()
	<-done
	if err != nil {
		t.Fatalf("runDNSBench failed: %v", err)
	}
	if res.SuccessQueries == 0 || res.Errors != 0 || res.QPS <= 0 {
		t.Fatalf("unexpected DNS bench result: %+v (served=%d)", res, served.Load())
	}
	if res.TotalQueries != res.SuccessQueries {
		t.Fatalf("total=%d != success=%d", res.TotalQueries, res.SuccessQueries)
	}
	if res.P50MS < 0 || res.P99MS < res.P50MS {
		t.Fatalf("invalid DNS latency percentiles: p50=%f p99=%f", res.P50MS, res.P99MS)
	}
}

func TestLiveHTTPBench(t *testing.T) {
	var reqCount atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := reqCount.Add(1)
		if n%10 == 0 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()

	res, err := runHTTPBench(srv.URL+"/api/v1/auth/state", 4, 40*time.Millisecond)
	if err != nil {
		t.Fatalf("runHTTPBench failed: %v", err)
	}
	if res.TotalRequests == 0 || res.SuccessRequests == 0 || res.QPS <= 0 {
		t.Fatalf("unexpected HTTP bench result: %+v", res)
	}
	if res.TotalRequests >= 10 && res.Errors == 0 {
		t.Fatalf("expected injected 503 responses to count as errors: %+v", res)
	}
	if res.TotalRequests != res.SuccessRequests+res.Errors {
		t.Fatalf("totals inconsistent: %+v", res)
	}
	if res.P50MS < 0 || res.P99MS < res.P50MS {
		t.Fatalf("invalid HTTP latency percentiles: p50=%f p99=%f", res.P50MS, res.P99MS)
	}
}

func TestThermalAndProcParsers(t *testing.T) {
	cases := []struct {
		name     string
		input    string
		wantOK   bool
		wantTemp float64
		wantVolt int
	}{
		{
			name:     "zte_multiline",
			input:    "power:on\nvoltage:882 (mV)\ntemper value: 43\n",
			wantOK:   true,
			wantTemp: 43,
			wantVolt: 882,
		},
		{
			name:     "zte_inline_volt",
			input:    "temp: 51 C  volt: 865 mV\n",
			wantOK:   true,
			wantTemp: 51,
			wantVolt: 865,
		},
		{
			name:     "zte_inline_vol",
			input:    "temp: 56 C  vol: 883 mV\n",
			wantOK:   true,
			wantTemp: 56,
			wantVolt: 883,
		},
		{
			name:     "bare_number",
			input:    "52\n",
			wantOK:   true,
			wantTemp: 52,
			wantVolt: 0,
		},
		{
			name:   "empty",
			input:  "",
			wantOK: false,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := parseProcTempSensor([]byte(tc.input))
			if ok != tc.wantOK {
				t.Fatalf("ok = %v, want %v (got=%+v)", ok, tc.wantOK, got)
			}
			if ok && (got.TempC != tc.wantTemp || got.VoltageMV != tc.wantVolt) {
				t.Fatalf("got = (%v C, %d mV), want (%v C, %d mV)", got.TempC, got.VoltageMV, tc.wantTemp, tc.wantVolt)
			}
		})
	}

	tmp := t.TempDir()
	procPath := filepath.Join(tmp, "tempsensor")
	if err := os.WriteFile(procPath, []byte("power:on\nvoltage:877 (mV)\ntemper value: 46\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	thermalDir := filepath.Join(tmp, "thermal")
	zone0 := filepath.Join(thermalDir, "thermal_zone0")
	if err := os.MkdirAll(zone0, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(zone0, "temp"), []byte("52500\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(zone0, "type"), []byte("soc-thermal\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	snap := readThermalSnapshotFrom(procPath, thermalDir)
	if len(snap.Sensors) != 2 {
		t.Fatalf("len(sensors) = %d, want 2: %+v", len(snap.Sensors), snap.Sensors)
	}
	if snap.Sensors[0].Name != "soc" || snap.Sensors[0].TempC != 46 || snap.Sensors[0].VoltageMV != 877 {
		t.Fatalf("sensor[0] = %+v", snap.Sensors[0])
	}
	if snap.Sensors[1].Name != "thermal_zone0 (soc-thermal)" || snap.Sensors[1].TempC != 52.5 {
		t.Fatalf("sensor[1] = %+v", snap.Sensors[1])
	}

	// Missing files must be ignored cleanly without error.
	empty := readThermalSnapshotFrom(filepath.Join(tmp, "missing-tempsensor"), filepath.Join(tmp, "missing-thermal"))
	if empty.Sensors == nil || len(empty.Sensors) != 0 {
		t.Fatalf("expected non-nil empty sensors slice for missing paths, got %+v", empty.Sensors)
	}

	// /proc/self/status VmRSS parser.
	statusSample := "Name:\thwbench\nVmSize:\t  120000 kB\nVmRSS:\t   58672 kB\nThreads:\t8\n"
	rss, ok := parseProcStatusVmRSS([]byte(statusSample))
	if !ok || rss != 58672*1024 {
		t.Fatalf("parseProcStatusVmRSS = (%d, %v), want (%d, true)", rss, ok, 58672*1024)
	}
	if _, ok := parseProcStatusVmRSS([]byte("Name:\thwbench\n")); ok {
		t.Fatal("expected false when VmRSS line is absent")
	}

	// BoardType metadata parser.
	boardPath := filepath.Join(tmp, "boardtype")
	if err := os.WriteFile(boardPath, []byte("type : SR7310\ncpuname : ZX279133\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	host := readHostInfo(boardPath)
	if host.BoardType != "SR7310" || host.CPUName != "ZX279133" {
		t.Fatalf("readHostInfo = %+v", host)
	}
}

func TestCLIEndToEndJSONAndMarkdown(t *testing.T) {
	// Start local loopback mock DNS and HTTP servers to exercise all suites end-to-end.
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	dnsDone := make(chan struct{})
	go func() {
		defer close(dnsDone)
		buf := make([]byte, 512)
		for {
			n, addr, rerr := pc.ReadFrom(buf)
			if rerr != nil {
				return
			}
			if pq, perr := dnsguard.ParseQuery(buf[:n]); perr == nil {
				_, _ = pc.WriteTo(dnsguard.BuildAnswer(pq, 1, []byte{127, 0, 0, 1}, 60), addr)
			}
		}
	}()
	defer func() {
		_ = pc.Close()
		<-dnsDone
	}()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()

	// 1. JSON mode with all suites enabled in quick mode.
	var jsonOut, errOut bytes.Buffer
	args := []string{
		"-json",
		"-quick",
		"-mem-dur", "5ms",
		"-tls-dur", "10ms",
		"-tls-threads", "2",
		"-rules", "1000,2000",
		"-memlimit-mb", "128",
		"-dnsguard-lookups", "500",
		"-dns", pc.LocalAddr().String(),
		"-dns-conc", "4",
		"-dns-dur", "25ms",
		"-http", srv.URL,
		"-http-conc", "4",
		"-http-dur", "25ms",
	}
	if err := run(args, &jsonOut, &errOut); err != nil {
		t.Fatalf("run(-json) failed: %v (stderr=%s)", err, errOut.String())
	}
	var rep Report
	if err := json.Unmarshal(jsonOut.Bytes(), &rep); err != nil {
		t.Fatalf("invalid JSON output: %v\n%s", err, jsonOut.String())
	}
	if len(rep.Memory) != 3 || len(rep.TLS) != 6 || len(rep.DNSGuard) != 2 || rep.DNS == nil || rep.HTTP == nil {
		t.Fatalf("incomplete JSON report: mem=%d tls=%d dg=%d dns=%v http=%v",
			len(rep.Memory), len(rep.TLS), len(rep.DNSGuard), rep.DNS != nil, rep.HTTP != nil)
	}

	// 2. Markdown mode with skip flags (only dnsguard enabled).
	var mdOut bytes.Buffer
	mdArgs := []string{
		"-quick",
		"-skip-mem",
		"-skip-tls",
		"-rules", "1000",
		"-memlimit-mb", "0",
		"-dnsguard-lookups", "400",
	}
	if err := run(mdArgs, &mdOut, &errOut); err != nil {
		t.Fatalf("run(markdown) failed: %v", err)
	}
	md := mdOut.String()
	for _, want := range []string{
		"## ZTEPlus Hardware & `dnsguard` Benchmark (`hwbench`)",
		"### SoC Thermal Snapshot",
		"### Production `dnsguard` Rule Sweep",
		"`1,000`",
		"`off`",
	} {
		if !strings.Contains(md, want) {
			t.Fatalf("markdown output missing %q:\n%s", want, md)
		}
	}
	if strings.Contains(md, "### Memory Copy Bandwidth") || strings.Contains(md, "### Go Stdlib TLS 1.2 Loopback Crypto") {
		t.Fatalf("skipped suites should not appear in markdown:\n%s", md)
	}

	// 3. Invalid flag validation.
	for _, bad := range [][]string{
		{"-rules", "0"},
		{"-rules", "abc"},
		{"-dns", "not-a-host-port"},
		{"-http", "ftp://127.0.0.1/test"},
		{"unexpected-arg"},
	} {
		if err := run(bad, &mdOut, &errOut); err == nil {
			t.Fatalf("expected error for args %v", bad)
		}
	}
}
