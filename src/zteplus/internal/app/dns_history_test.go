package app

import (
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"

	"zteplus/internal/config"
	"zteplus/internal/dnsguard"
)

func TestPromoteAdRefreshRollsBackPartialRuntimeBatch(t *testing.T) {
	dir := t.TempDir()
	path := func(i int) string { return filepath.Join(dir, adSlotFileName(i)) }
	write := func(name, value string) {
		t.Helper()
		if err := os.WriteFile(name, []byte(value), 0600); err != nil {
			t.Fatal(err)
		}
	}
	check := func(i int, want string) {
		t.Helper()
		got, err := os.ReadFile(path(i))
		if err != nil || string(got) != want {
			t.Fatalf("slot %d = %q, %v", i, got, err)
		}
	}
	write(path(0), "old-a")
	write(path(2), "old-c")
	staged := map[int]string{0: path(0) + ".tmp", 1: path(1) + ".tmp", 2: path(2) + ".tmp"}
	write(staged[0], "new-a")
	write(staged[1], "new-b")
	// The last staged file disappeared after the candidate merge.
	if err := promoteAdRefresh(dir, staged); err == nil {
		t.Fatal("partial batch accepted")
	}
	check(0, "old-a")
	check(2, "old-c")
	if _, err := os.Lstat(path(1)); !os.IsNotExist(err) {
		t.Fatal("new runtime slot survived rollback")
	}
	write(staged[0], "new-a")
	write(staged[1], "new-b")
	write(staged[2], "new-c")
	if err := promoteAdRefresh(dir, staged); err != nil {
		t.Fatal(err)
	}
	check(0, "new-a")
	check(1, "new-b")
	check(2, "new-c")
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 3 {
		t.Fatal("stale transaction files", entries, err)
	}
}

func TestDNSHistoryFollowsOnlySuccessfulListActivations(t *testing.T) {
	free := &atomic.Int64{}
	free.Store(1 << 30)
	a := newFeatureApp(t, free, nil)
	a.dns.SetFiltering(true)
	if err := a.commitAd(2, &snapshot{Text: "||ads.example^\n"}, true, false); err != nil {
		t.Fatal(err)
	}
	query := func() dnsguard.ImportVersion {
		t.Helper()
		a.dns.Process(buildAQueryForTest("ads.example"), "192.0.2.1", "udp")
		p := a.AdblockLogs(1)[0].Policy()
		if p.Reason != "imported list" || p.List == nil {
			t.Fatal("expected historical list decision", p)
		}
		return *p.List
	}
	first := query()
	if first.Slot != 3 || first.Sources != 1 || first.Updated == "" || first.Updated != a.ads.Lists[2].Status.Updated {
		t.Fatal("wrong original activation", first)
	}
	free.Store(config.DefaultFlashFloorBytes)
	if err := a.commitAd(2, &snapshot{Text: "||other.example^\n"}, true, false); err == nil {
		t.Fatal("unsafe update was accepted")
	}
	if afterFailure := query(); afterFailure != first {
		t.Fatal("failed update changed source", afterFailure)
	}
	free.Store(1 << 30)
	if err := a.commitAd(4, &snapshot{Text: "||other.example^\n"}, true, false); err != nil {
		t.Fatal(err)
	}
	if second := query(); second.Generation != first.Generation+1 || second.Slot != 0 || second.Sources != 2 {
		t.Fatal("merged history must not claim a slot", second)
	}
	if old := a.AdblockLogs(3)[0].Policy(); old.List == nil || *old.List != first {
		t.Fatal("activation rewrote previous history", old)
	}
}
