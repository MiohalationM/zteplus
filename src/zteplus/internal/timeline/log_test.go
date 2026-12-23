package timeline

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"zteplus/internal/clock"
)

func readPage(t *testing.T, l *Log, n int, cursor string) Page {
	t.Helper()
	p, err := l.Page(n, cursor)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestTimelineAdmissionAndParent(t *testing.T) {
	var l, other Log
	empty := readPage(t, &l, 0, "")
	if empty.Events == nil || len(empty.Events) != 0 || empty.NewestSeq != 0 || empty.OldestSeq != 0 || empty.NextCursor != "" || empty.Gap || len(empty.Epoch) != 32 {
		t.Fatal(empty)
	}
	if err := Verify(l.Export()); err != nil {
		t.Fatal(err)
	}
	l.Start(time.Unix(0, 0)) // cannot reset an established epoch
	for _, bad := range []string{"", "clock.corrected", "plugin.install\n", "plugin.synthetic.invalid", "192.0.2.1", "authorization: synthetic"} {
		if l.Append(bad, "success").Sequence() != 0 || l.Append("dns.update", bad).Sequence() != 0 {
			t.Fatal("untrusted input accepted")
		}
	}
	root := l.Append("plugin.trial", "pending")
	if root.Sequence() != 1 || other.Follow(root, "plugin.confirm", "success").Sequence() != 0 {
		t.Fatal("unexpected seq or cross-run reference")
	}
	child := l.Follow(root, "plugin.confirm", "failed")
	l.Follow(child, "plugin.discard", "rolled_back")
	p := readPage(t, &l, MaxLimit, "")
	if p.Epoch != empty.Epoch || p.NewestSeq != 3 || len(p.Events) != 3 || p.Events[0].ParentSeq != 2 || p.Events[1].ParentSeq != 1 || p.Events[2].ParentSeq != 0 {
		t.Fatal(p)
	}
	for i, e := range p.Events {
		if e.Actor != "system" || e.Origin != "host" || e.Subject != "plugin" || e.OperationID != "1" || e.ParentUnavailable {
			t.Fatal(e)
		}
		if i > 0 && e.Digest != p.Events[i-1].PrevDigest {
			t.Fatal("detached digest")
		}
	}
	p.Events[0].Kind = "synthetic.invalid"
	if readPage(t, &l, 1, "").Events[0].Kind != "plugin.discard" {
		t.Fatal("mutable view")
	}
	if err := Verify(l.Export()); err != nil {
		t.Fatal(err)
	}
}

func TestTimelineClock(t *testing.T) {
	now := time.Unix(0, 0)
	l := Log{now: func() time.Time { return now }}
	l.Start(clock.BuildEpoch())
	l.Append("system.start", "success")
	now = clock.BuildEpoch().Add(time.Hour)
	l.Append("ota.preview", "success")
	now = now.Add(-time.Minute)
	l.Append("ota.apply", "pending")
	now = now.Add(time.Hour)
	l.Append("ota.confirm", "success")
	p := readPage(t, &l, 10, "")
	if len(p.Events) != 6 {
		t.Fatal(p)
	}
	for i, want := range []string{"wall", "wall", "regressed", "wall", "wall", "unset"} {
		e := p.Events[i]
		if e.ClockState != want || (want == "wall") != (e.WallTime != "") || (i == 1 || i == 4) != (e.Kind == "clock.corrected") {
			t.Fatal(e)
		}
		if i > 0 && e.ElapsedMS > p.Events[i-1].ElapsedMS {
			t.Fatal("monotonic sequence regressed")
		}
	}
	if err := Verify(l.Export()); err != nil {
		t.Fatal(err)
	}
}

func TestTimelinePaginationAndRetention(t *testing.T) {
	var l Log
	root := l.Append("plugin.trial", "pending")
	for range 35 {
		l.Append("dns.switch", "skipped")
	}
	first := readPage(t, &l, 10, "")
	if first.Events[0].Seq != 36 || first.Events[9].Seq != 27 || first.NextCursor == "" {
		t.Fatal(first)
	}
	l.Append("ota.apply", "success")
	second := readPage(t, &l, MaxLimit, first.NextCursor)
	if second.Events[0].Seq != 26 || second.Events[25].Seq != 1 || second.NextCursor != "" || second.Gap {
		t.Fatal(second)
	}
	var restarted Log
	next := readPage(t, &restarted, 1, first.NextCursor)
	if !next.Gap || next.GapReason != "epoch_changed" || len(next.Events) != 0 || next.Epoch == first.Epoch {
		t.Fatal(next)
	}
	for _, cursor := range []string{"x", strings.Repeat("!", 32), encodeCursor(first.Epoch, 0), encodeCursor(first.Epoch, 38)} {
		if _, err := l.Page(1, cursor); !errors.Is(err, ErrQuery) {
			t.Fatal("bad cursor accepted")
		}
	}
	for _, limit := range []int{-1, MaxLimit + 1} {
		if _, err := l.Page(limit, ""); !errors.Is(err, ErrQuery) {
			t.Fatal("bad limit accepted")
		}
	}
	for range MaxEvents {
		l.Append("snapshot.create", "success")
	}
	l.Follow(root, "plugin.rollback", "success")
	latest := readPage(t, &l, 0, first.NextCursor)
	if !latest.Gap || latest.GapReason != "cursor_expired" || latest.Dropped%segmentSize != 0 || latest.OldestSeq != latest.Dropped+1 ||
		latest.NewestSeq-latest.Dropped > MaxEvents || l.bytes > MaxBytes || !latest.Events[0].ParentUnavailable || len(latest.Events) != DefaultLimit {
		t.Fatal(latest.Range)
	}
	if p := readPage(t, &l, 1, ""); p.Gap || p.Dropped != latest.Dropped {
		t.Fatal(p)
	}
	want := latest.NewestSeq
	for p := latest; ; p = readPage(t, &l, 17, p.NextCursor) {
		for _, e := range p.Events {
			if e.Seq != want {
				t.Fatal("skipped sequence")
			}
			want--
		}
		if p.NextCursor == "" {
			break
		}
	}
	if want != latest.Dropped {
		t.Fatal("missed retained events")
	}
	a := l.Export()
	if !a.Gap || a.GapReason != "retention" || a.InitialDigest == (digest{}).text() || Verify(a) != nil {
		t.Fatal(a.Range)
	}
}

func TestTimelineArchiveAndCheckpoints(t *testing.T) {
	var l Log
	l.Append("plugin.authorize", "success")
	first, err := VerifyAfter(l.Export(), Checkpoint{})
	if err != nil {
		t.Fatal(err)
	}
	l.Append("plugin.start", "failed")
	l.Append("plugin.revoke", "success")
	raw, err := json.Marshal(l.Export())
	if err != nil {
		t.Fatal(err)
	}
	var a Archive
	if err := json.Unmarshal(raw, &a); err != nil {
		t.Fatal(err)
	}
	seen, err := VerifyAfter(a, first)
	if err != nil || seen.Seq != 3 {
		t.Fatal(err, seen)
	}
	if duplicate, err := VerifyAfter(a, seen); err != nil || duplicate != seen {
		t.Fatal("duplicate should be idempotent")
	}
	conflict := first
	conflict.Digest = seen.Digest
	if _, err := VerifyAfter(a, conflict); !errors.Is(err, ErrIntegrity) {
		t.Fatal("conflict not detected")
	}
	var other Log
	if _, err := VerifyAfter(other.Export(), seen); !errors.Is(err, ErrEpoch) {
		t.Fatal("restart not detected")
	}
	for _, edit := range []func(*Archive){
		func(a *Archive) { a.Entries[0].Raw[1] ^= 1 },
		func(a *Archive) { a.Entries[1].Raw = append(a.Entries[1].Raw, ' ') },
		func(a *Archive) { a.Entries[1], a.Entries[0] = a.Entries[0], a.Entries[1] },
		func(a *Archive) { a.Entries = a.Entries[:1] },
		func(a *Archive) { a.Entries[0].Digest = a.LatestDigest },
		func(a *Archive) { a.LatestDigest = a.InitialDigest },
		func(a *Archive) { a.InitialDigest = a.LatestDigest },
		func(a *Archive) { a.Dropped = 1 },
		func(a *Archive) { a.NewestSeq = 2 },
		func(a *Archive) { a.Epoch = "invalid" },
	} {
		copy := l.Export()
		edit(&copy)
		if !errors.Is(Verify(copy), ErrIntegrity) {
			t.Fatal("damaged archive accepted")
		}
	}
	intact, _ := json.Marshal(l.Export())
	if !bytes.Equal(intact, raw) {
		t.Fatal("export aliased log memory")
	}
	for range MaxEvents {
		l.Append("plugin.stop", "success")
	}
	if _, err := VerifyAfter(l.Export(), seen); !errors.Is(err, ErrGap) {
		t.Fatal("missing interval not detected")
	}
}

func TestTimelineConcurrentReaders(t *testing.T) {
	var l Log
	var group sync.WaitGroup
	for range 4 {
		group.Go(func() {
			for i := range 160 {
				l.Append("plugin.disable_all", "success")
				if i%40 == 0 {
					if err := Verify(l.Export()); err != nil {
						t.Error(err)
					}
					if _, err := l.Page(3, ""); err != nil {
						t.Error(err)
					}
				}
			}
		})
	}
	group.Wait()
	a := l.Export()
	if a.NewestSeq != 640 || a.Count > MaxEvents || Verify(a) != nil {
		t.Fatal(a.Range)
	}
}
