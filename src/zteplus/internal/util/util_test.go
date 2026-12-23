package util

import (
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"testing/iotest"
	"time"
)

func TestNormalizeMAC(t *testing.T) {
	cases := map[string]string{
		"AA:BB:CC:DD:EE:FF":   "aa:bb:cc:dd:ee:ff",
		"aa-bb-cc-dd-ee-ff":   "aa:bb:cc:dd:ee:ff",
		"aabbccddeeff":        "aa:bb:cc:dd:ee:ff",
		"aabb.ccdd.eeff":      "aa:bb:cc:dd:ee:ff",
		" aa:bb:cc:dd:ee:ff ": "aa:bb:cc:dd:ee:ff",
	}
	for in, want := range cases {
		got, err := NormalizeMAC(in)
		if err != nil || got != want {
			t.Fatalf("NormalizeMAC(%q)=%q,%v want %q", in, got, err, want)
		}
	}
	for _, bad := range []string{"", "aa:bb", "zz:bb:cc:dd:ee:ff", "00:00:00:00:00:00", "01:00:5e:00:00:01", "aa:bb:cc:dd:ee:fg"} {
		if _, err := NormalizeMAC(bad); err == nil {
			t.Fatalf("accepted %q", bad)
		}
	}
}

func TestAtomicWriteFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "sub", "file.json")
	if err := AtomicWriteFile(path, []byte("one"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := AtomicWriteFile(path, []byte("two"), 0o600); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(path)
	if err != nil || string(b) != "two" {
		t.Fatalf("read=%q err=%v", b, err)
	}
	entries, err := os.ReadDir(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 {
		t.Fatalf("temporary files left behind: %v", entries)
	}
	st, _ := os.Stat(path)
	if runtime.GOOS != "windows" && st.Mode().Perm()&0o022 != 0 {
		t.Fatalf("permissions=%v (must not be group/world writable)", st.Mode())
	}
}

func TestSHA256AndTokens(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "f")
	_ = os.WriteFile(p, []byte("abc"), 0o600)
	got, err := SHA256File(p)
	if err != nil {
		t.Fatal(err)
	}
	if got != "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad" {
		t.Fatalf("sha=%s", got)
	}
	if SHA256Hex([]byte("abc")) != got {
		t.Fatal("SHA256Hex disagrees with SHA256File")
	}
	a, err := RandomToken(16)
	if err != nil || len(a) < 20 {
		t.Fatalf("token=%q err=%v", a, err)
	}
	b, _ := RandomToken(16)
	if a == b {
		t.Fatal("tokens are not random")
	}
	if _, err := RandomToken(0); err == nil {
		t.Fatal("zero-length token accepted")
	}
}

func TestAtomicCopyRejectsPartialUpdates(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "sub.yaml")
	if err := AtomicCopy(path, strings.NewReader("good"), 4, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := AtomicCopy(path, strings.NewReader("extra"), 4, 0o600); err != ErrTooLarge {
		t.Fatalf("unexpected oversize error %v", err)
	}
	broken := io.MultiReader(strings.NewReader("part"), iotest.ErrReader(io.ErrUnexpectedEOF))
	if err := AtomicCopy(path, broken, 4, 0o600); err != io.ErrUnexpectedEOF {
		t.Fatalf("unexpected stream error %v", err)
	}
	if b, err := os.ReadFile(path); err != nil || string(b) != "good" {
		t.Fatalf("lost original %q, %v", b, err)
	}
	if files, err := os.ReadDir(dir); err != nil || len(files) != 1 {
		t.Fatal("temporary file leaked")
	}
}

func TestRingWrap(t *testing.T) {
	r := NewRing[int](4)
	for i := 1; i <= 10; i++ {
		r.Add(i)
		var visited []int
		r.ForEach(func(n int) { visited = append(visited, n) })
		want := make([]int, 0, 4)
		for n := max(1, i-3); n <= i; n++ {
			want = append(want, n)
		}
		if !slices.Equal(visited, want) || !slices.Equal(r.Tail(3), want[max(0, len(want)-3):]) {
			t.Fatalf("visited=%v tail=%v want=%v", visited, r.Tail(3), want)
		}
	}
}

func TestRing(t *testing.T) {
	r := NewRing[int](3)
	if r.Len() != 0 || len(r.Snapshot()) != 0 {
		t.Fatal("new ring not empty")
	}
	for i := 1; i <= 5; i++ {
		r.Add(i)
	}
	got := r.Snapshot()
	if len(got) != 3 || got[0] != 3 || got[2] != 5 {
		t.Fatalf("snapshot=%v", got)
	}
	if tail := r.Tail(2); len(tail) != 2 || tail[0] != 4 {
		t.Fatalf("tail=%v", tail)
	}
	if all := r.Tail(100); len(all) != 3 {
		t.Fatalf("tail(100)=%v", all)
	}
	r.Reset()
	if r.Len() != 0 {
		t.Fatal("reset failed")
	}
}

func TestRingConcurrent(t *testing.T) {
	r := NewRing[int](64)
	done := make(chan struct{})
	for i := 0; i < 4; i++ {
		go func(base int) {
			for j := 0; j < 200; j++ {
				r.Add(base*1000 + j)
				_ = r.Snapshot()
			}
			done <- struct{}{}
		}(i)
	}
	for i := 0; i < 4; i++ {
		<-done
	}
	if r.Len() != 64 {
		t.Fatalf("len=%d", r.Len())
	}
}

func TestHumanBytesAndClampRatio(t *testing.T) {
	if got := HumanBytes(1023); got != "1023 B" {
		t.Fatalf("got %q", got)
	}
	if got := HumanBytes(1536); got != "1.5 KiB" {
		t.Fatalf("got %q", got)
	}
	if got := HumanBytes(5 << 20); got != "5.0 MiB" {
		t.Fatalf("got %q", got)
	}
	if ClampRatio(5, 0) != 0 {
		t.Fatal("division by zero not clamped")
	}
	if ClampRatio(5, 10) != 0.5 {
		t.Fatal("ratio wrong")
	}
}

func TestDayAndMinuteFloor(t *testing.T) {
	loc := time.FixedZone("UTC+8", 8*3600)
	ts := time.Date(2026, 12, 13, 15, 47, 33, 123, loc)
	if got := MinuteFloor(ts); !got.Equal(time.Date(2026, 12, 13, 15, 47, 0, 0, loc)) {
		t.Fatalf("minute=%v", got)
	}
	if got := DayFloor(ts); !got.Equal(time.Date(2026, 12, 13, 0, 0, 0, 0, loc)) {
		t.Fatalf("day=%v", got)
	}
}

func TestLimitString(t *testing.T) {
	if got := LimitString("hello", 10); got != "hello" {
		t.Fatalf("got %q", got)
	}
	got := LimitString("abcdefghij", 4)
	if !strings.HasPrefix(got, "abcd") || !strings.HasSuffix(got, "…") {
		t.Fatalf("got %q", got)
	}
}

func TestEncodeJSONNoHTMLEscaping(t *testing.T) {
	b, err := EncodeJSON(map[string]string{"x": "<a&b>"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), "<a&b>") {
		t.Fatalf("got %s", b)
	}
	if strings.HasSuffix(string(b), "\n") {
		t.Fatal("unexpected trailing newline")
	}
}

func TestFreeSpace(t *testing.T) {
	dir := t.TempDir()
	n, err := FreeSpace(dir)
	if err != nil {
		t.Skipf("free space unavailable on this platform: %v", err)
	}
	if n <= 0 {
		t.Fatalf("free=%d", n)
	}
	total, err := TotalSpace(dir)
	if err != nil {
		t.Fatalf("total space: %v", err)
	}
	if total <= 0 || total < n {
		t.Fatalf("total=%d free=%d", total, n)
	}
}
