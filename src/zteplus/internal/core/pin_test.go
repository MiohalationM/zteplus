package core

import (
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"

	"zteplus/internal/util"
)

func TestUnlockAllCPUs(t *testing.T) {
	if err := UnlockAllCPUs(); err != nil {
		t.Fatalf("UnlockAllCPUs() failed: %v", err)
	}
	if n := OnlineCPUs(); n < 1 {
		t.Fatalf("OnlineCPUs() = %d, want >= 1", n)
	}
}

func TestPinCPUGuards(t *testing.T) {
	for _, tc := range []struct {
		pid, cpu int
	}{
		{0, 0},
		{-1, 1},
		{1, -1},
		{1, 1024},
	} {
		if err := PinCPU(tc.pid, tc.cpu); err != nil {
			t.Fatalf("PinCPU(%d, %d) = %v, want nil", tc.pid, tc.cpu, err)
		}
	}
}

func TestStartPinnedBasic(t *testing.T) {
	called := false
	if err := startPinned(-1, func() error { called = true; return nil }); err != nil || !called {
		t.Fatalf("startPinned(-1): called=%v err=%v", called, err)
	}
	wantErr := errors.New("boom")
	if err := startPinned(0, func() error { return wantErr }); !errors.Is(err, wantErr) {
		t.Fatalf("startPinned(0) err = %v, want %v", err, wantErr)
	}
}

func TestParseCPUOnlineList(t *testing.T) {
	cases := []struct {
		raw  string
		want int
	}{
		{"0\n", 1},
		{"0-1\n", 2},
		{"0-3\n", 4},
		{"0,2-3\n", 3},
		{"0-1,1-2\n", 3},
		{" 0 , 2 - 4 ", 4},
		{"0-2000", 1024},
		{"1024-2048", 0},
		{"", 0},
		{"   \n", 0},
		{",", 0},
		{"-1", 0},
		{"3-1", 0},
		{"0-", 0},
		{"0-1-2", 0},
		{"abc", 0},
	}
	for _, tc := range cases {
		if got := util.ParseCPUOnlineList(tc.raw); got != tc.want {
			t.Errorf("ParseCPUOnlineList(%q) = %d, want %d", tc.raw, got, tc.want)
		}
	}
}

func TestParseProcCPUInfoCount(t *testing.T) {
	cases := []struct {
		name string
		raw  string
		want int
	}{
		{"empty", "", 0},
		{"single_core", "processor\t: 0\nBogoMIPS\t: 48.00\n", 1},
		{"dual_core_arm64", "processor\t: 0\nFeatures\t: fp asimd\n\nprocessor\t: 1\nFeatures\t: fp asimd\n", 2},
		{
			"armv7_header_not_double_counted",
			"Processor\t: ARMv7 Processor rev 4 (v7l)\n" +
				"processor\t: 0\nBogoMIPS\t: 48.00\n\n" +
				"processor\t: 1\nBogoMIPS\t: 48.00\n\n" +
				"processor\t: 2\nBogoMIPS\t: 48.00\n\n" +
				"processor\t: 3\nBogoMIPS\t: 48.00\n",
			4,
		},
		{"unrelated_keys_ignored", "cpu_processor : 0\nno colon line\nmodel name : ARM\n", 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := util.ParseProcCPUInfoCount(tc.raw); got != tc.want {
				t.Fatalf("ParseProcCPUInfoCount() = %d, want %d", got, tc.want)
			}
		})
	}
}

func TestParseTaskTID(t *testing.T) {
	cases := []struct {
		name   string
		wantID int
		wantOK bool
	}{
		{"1", 1, true},
		{"12345", 12345, true},
		{"0", 0, false},
		{"-5", 0, false},
		{"abc", 0, false},
		{"", 0, false},
		{" 42", 0, false},
		{"42 ", 0, false},
	}
	for _, tc := range cases {
		gotID, gotOK := parseTaskTID(tc.name)
		if gotID != tc.wantID || gotOK != tc.wantOK {
			t.Errorf("parseTaskTID(%q) = (%d, %v), want (%d, %v)", tc.name, gotID, gotOK, tc.wantID, tc.wantOK)
		}
	}
}

func TestCountAffinityMaskBits(t *testing.T) {
	var zero [16]uint64
	if got := countAffinityMaskBits(zero); got != 0 {
		t.Fatalf("zero mask bits = %d, want 0", got)
	}
	var m [16]uint64
	m[0] = (1 << 0) | (1 << 63)
	m[1] = 1 << 0
	m[15] = 1 << 63
	if got := countAffinityMaskBits(m); got != 4 {
		t.Fatalf("4-bit mask = %d, want 4", got)
	}
	if got := countAffinityMaskBits(allCPUMask()); got != 1024 {
		t.Fatalf("allCPUMask bits = %d, want 1024", got)
	}
}

func TestRunWithPinnedAffinity(t *testing.T) {
	t.Run("negative_cpu_skips_pinning", func(t *testing.T) {
		locked := false
		ran := false
		err := runWithPinnedAffinity(
			-1,
			func() { locked = true },
			func() {},
			func() ([16]uint64, error) { t.Fatal("getMask should not be called"); return [16]uint64{}, nil },
			func(*[16]uint64) error { t.Fatal("setMask should not be called"); return nil },
			nil,
			func() error { ran = true; return nil },
		)
		if err != nil || !ran || locked {
			t.Fatalf("negative cpu: err=%v ran=%v locked=%v", err, ran, locked)
		}
	})

	t.Run("cpu_out_of_range_logs_and_starts", func(t *testing.T) {
		var logs []string
		ran := false
		err := runWithPinnedAffinity(
			1024,
			func() { t.Fatal("lockThread should not be called") },
			func() {},
			func() ([16]uint64, error) { return [16]uint64{}, nil },
			func(*[16]uint64) error { return nil },
			func(format string, args ...any) { logs = append(logs, fmt.Sprintf(format, args...)) },
			func() error { ran = true; return nil },
		)
		if err != nil || !ran || len(logs) != 1 {
			t.Fatalf("out-of-range cpu: err=%v ran=%v logs=%v", err, ran, logs)
		}
	})

	t.Run("pins_runs_and_restores_before_unlock", func(t *testing.T) {
		var events []string
		saved := [16]uint64{0b11}
		cur := saved
		err := runWithPinnedAffinity(
			1,
			func() { events = append(events, "lock") },
			func() { events = append(events, "unlock") },
			func() ([16]uint64, error) { events = append(events, "get"); return cur, nil },
			func(m *[16]uint64) error {
				cur = *m
				events = append(events, fmt.Sprintf("set:%b", m[0]))
				return nil
			},
			func(format string, args ...any) { t.Errorf("unexpected log: "+format, args...) },
			func() error {
				if cur[0] != 0b10 {
					t.Fatalf("mask during start() = %b, want 10 (CPU1)", cur[0])
				}
				events = append(events, "start")
				return nil
			},
		)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		want := []string{"lock", "get", "set:10", "start", "set:11", "unlock"}
		if !slices.Equal(events, want) {
			t.Fatalf("events = %v, want %v", events, want)
		}
		if cur != saved {
			t.Fatalf("restored mask = %v, want %v", cur, saved)
		}
	})

	t.Run("start_error_still_restores_before_unlock", func(t *testing.T) {
		var events []string
		saved := [16]uint64{0b1111}
		wantErr := errors.New("exec failed")
		err := runWithPinnedAffinity(
			1,
			func() { events = append(events, "lock") },
			func() { events = append(events, "unlock") },
			func() ([16]uint64, error) { return saved, nil },
			func(m *[16]uint64) error { events = append(events, fmt.Sprintf("set:%b", m[0])); return nil },
			nil,
			func() error { events = append(events, "start"); return wantErr },
		)
		if !errors.Is(err, wantErr) {
			t.Fatalf("err = %v, want %v", err, wantErr)
		}
		want := []string{"lock", "set:10", "start", "set:1111", "unlock"}
		if !slices.Equal(events, want) {
			t.Fatalf("events = %v, want %v", events, want)
		}
	})

	t.Run("getMask_failure_restores_allCPUMask", func(t *testing.T) {
		var restored [16]uint64
		calls := 0
		err := runWithPinnedAffinity(
			1,
			func() {},
			func() {},
			func() ([16]uint64, error) { return [16]uint64{}, errors.New("getaffinity denied") },
			func(m *[16]uint64) error {
				calls++
				if calls == 2 {
					restored = *m
				}
				return nil
			},
			nil,
			func() error { return nil },
		)
		if err != nil {
			t.Fatalf("unexpected err: %v", err)
		}
		if restored != allCPUMask() {
			t.Fatalf("fallback restore mask was not allCPUMask()")
		}
	})

	t.Run("setMask_EINVAL_logs_nonfatal_and_still_starts", func(t *testing.T) {
		var events []string
		var logs []string
		ran := false
		err := runWithPinnedAffinity(
			7,
			func() { events = append(events, "lock") },
			func() { events = append(events, "unlock") },
			func() ([16]uint64, error) { return [16]uint64{0b11}, nil },
			func(*[16]uint64) error { events = append(events, "set_fail"); return errors.New("invalid argument") },
			func(format string, args ...any) { logs = append(logs, fmt.Sprintf(format, args...)) },
			func() error { ran = true; events = append(events, "start"); return nil },
		)
		if err != nil || !ran {
			t.Fatalf("expected non-fatal start on EINVAL: err=%v ran=%v", err, ran)
		}
		if len(logs) != 1 || !strings.Contains(logs[0], "invalid argument") {
			t.Fatalf("expected non-fatal warning log, got %v", logs)
		}
		want := []string{"lock", "set_fail", "start", "unlock"}
		if !slices.Equal(events, want) {
			t.Fatalf("events = %v, want %v", events, want)
		}
	})

	t.Run("start_panic_still_restores_before_unlock", func(t *testing.T) {
		var events []string
		func() {
			defer func() {
				if r := recover(); r == nil {
					t.Fatal("expected panic")
				}
			}()
			_ = runWithPinnedAffinity(
				1,
				func() { events = append(events, "lock") },
				func() { events = append(events, "unlock") },
				func() ([16]uint64, error) { return [16]uint64{0b11}, nil },
				func(m *[16]uint64) error { events = append(events, fmt.Sprintf("set:%b", m[0])); return nil },
				nil,
				func() error { panic("boom") },
			)
		}()
		want := []string{"lock", "set:10", "set:11", "unlock"}
		if !slices.Equal(events, want) {
			t.Fatalf("events on panic = %v, want %v", events, want)
		}
	})
}

func TestConvergeTaskAffinity(t *testing.T) {
	t.Run("readdir_error_returned_when_firstErr_nil", func(t *testing.T) {
		readErr := errors.New("proc unmounted")
		_, err := convergeTaskAffinity(
			func() ([]string, error) { return nil, readErr },
			func(int) error { return nil },
			func(error) bool { return false },
			nil,
			3,
			nil,
			false,
		)
		if !errors.Is(err, readErr) {
			t.Fatalf("err = %v, want %v", err, readErr)
		}
	})

	t.Run("readdir_error_preserves_existing_firstErr", func(t *testing.T) {
		first := errors.New("self setaffinity failed")
		_, err := convergeTaskAffinity(
			func() ([]string, error) { return nil, errors.New("proc unmounted") },
			func(int) error { return nil },
			func(error) bool { return false },
			nil,
			3,
			first,
			false,
		)
		if !errors.Is(err, first) {
			t.Fatalf("err = %v, want %v", err, first)
		}
	})

	t.Run("ignore_not_exist_for_exiting_target_pid", func(t *testing.T) {
		_, err := convergeTaskAffinity(
			func() ([]string, error) { return nil, os.ErrNotExist },
			func(int) error { return nil },
			func(error) bool { return false },
			[]int{100},
			3,
			nil,
			true,
		)
		if err != nil {
			t.Fatalf("err = %v, want nil when target process exited", err)
		}
	})

	t.Run("early_exit_when_no_new_tids", func(t *testing.T) {
		reads := 0
		var applied []int
		_, err := convergeTaskAffinity(
			func() ([]string, error) {
				reads++
				return []string{"10", "11", "bad", "0"}, nil
			},
			func(tid int) error {
				applied = append(applied, tid)
				return nil
			},
			func(error) bool { return false },
			[]int{10},
			3,
			nil,
			false,
		)
		if err != nil {
			t.Fatalf("unexpected err: %v", err)
		}
		if reads != 2 {
			t.Fatalf("reads = %d, want 2 (round 1 applies tid 11, round 2 sees no new TID and exits)", reads)
		}
		if !slices.Equal(applied, []int{11}) {
			t.Fatalf("applied = %v, want [11]", applied)
		}
	})

	t.Run("converges_cloned_threads_up_to_3_rounds_and_ignores_esrch", func(t *testing.T) {
		esrch := errors.New("no such process")
		snapshots := [][]string{
			{"10", "11", "12"},
			{"10", "11", "12", "13"},
			{"10", "11", "12", "13", "14"},
			{"10", "11", "12", "13", "14", "15"}, // beyond maxRounds=3
		}
		reads := 0
		var applied []int
		appliedAny, err := convergeTaskAffinity(
			func() ([]string, error) {
				out := snapshots[reads]
				reads++
				return out, nil
			},
			func(tid int) error {
				applied = append(applied, tid)
				if tid == 12 {
					return esrch
				}
				return nil
			},
			func(err error) bool { return errors.Is(err, esrch) },
			[]int{10},
			3,
			nil,
			false,
		)
		if err != nil || !appliedAny {
			t.Fatalf("appliedAny=%v err=%v", appliedAny, err)
		}
		if reads != 3 {
			t.Fatalf("reads = %d, want 3 (capped at maxRounds)", reads)
		}
		if !slices.Equal(applied, []int{11, 12, 13, 14}) {
			t.Fatalf("applied = %v, want [11 12 13 14]", applied)
		}
	})
}

func TestOnlineCPUsFromProbes(t *testing.T) {
	t.Run("prefers_sched_getaffinity_over_sysfs", func(t *testing.T) {
		n := onlineCPUsFromProbes(
			func() ([16]uint64, error) { return [16]uint64{0b11}, nil },
			func(path string) ([]byte, error) {
				if path == "/sys/devices/system/cpu/online" {
					return []byte("0-7\n"), nil
				}
				return nil, os.ErrNotExist
			},
			func() int { return 1 },
		)
		if n != 2 {
			t.Fatalf("onlineCPUsFromProbes = %d, want 2 from affinity mask", n)
		}
	})

	t.Run("falls_back_to_sysfs_when_affinity_fails_or_empty", func(t *testing.T) {
		n := onlineCPUsFromProbes(
			func() ([16]uint64, error) { return [16]uint64{}, nil },
			func(path string) ([]byte, error) {
				if path == "/sys/devices/system/cpu/online" {
					return []byte("0-3\n"), nil
				}
				return nil, os.ErrNotExist
			},
			func() int { return 1 },
		)
		if n != 4 {
			t.Fatalf("onlineCPUsFromProbes = %d, want 4 from sysfs", n)
		}
	})

	t.Run("falls_back_to_proc_cpuinfo", func(t *testing.T) {
		n := onlineCPUsFromProbes(
			func() ([16]uint64, error) { return [16]uint64{}, errors.New("enosys") },
			func(path string) ([]byte, error) {
				if path == "/proc/cpuinfo" {
					return []byte("processor : 0\nprocessor : 1\n"), nil
				}
				return nil, os.ErrNotExist
			},
			func() int { return 1 },
		)
		if n != 2 {
			t.Fatalf("onlineCPUsFromProbes = %d, want 2 from /proc/cpuinfo", n)
		}
	})

	t.Run("falls_back_to_runtime_numcpu", func(t *testing.T) {
		n := onlineCPUsFromProbes(
			func() ([16]uint64, error) { return [16]uint64{}, errors.New("enosys") },
			func(string) ([]byte, error) { return nil, os.ErrNotExist },
			func() int { return 6 },
		)
		if n != 6 {
			t.Fatalf("onlineCPUsFromProbes = %d, want 6 from fallback", n)
		}
	})
}
