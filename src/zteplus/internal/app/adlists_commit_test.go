package app

import (
	"errors"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// The production feed entry points hold feedMu across staging and commit.
func commitTestAds(a *App, batch bool) error {
	first := &snapshot{Text: "||first.example.org^\n"}
	if batch {
		return a.commitAdBatch(map[int]*snapshot{0: first, 1: {Text: "||second.example.org^\n"}})
	}
	return a.commitAd(0, first, true, false)
}

func TestAdCommitSerializesSpaceAndIndex(t *testing.T) {
	for _, mode := range []string{"single", "batch"} {
		for _, fail := range []bool{false, true} {
			name := mode + "/success"
			if fail {
				name = mode + "/index_failure"
			}
			t.Run(name, func(t *testing.T) {
				a := newFeatureApp(t, nil, nil)
				checkLocked := func(stage string) {
					if a.pluginHost.mu.TryLock() {
						a.pluginHost.mu.Unlock()
						t.Errorf("%s outside shared flash transaction", stage)
					}
				}
				reads, writes := 0, 0
				a.freeFunc = func(string) (int64, error) {
					reads++
					checkLocked("space check")
					return 1 << 30, nil
				}
				write := writeAdIndexFile
				defer func() { writeAdIndexFile = write }()
				writeAdIndexFile = func(path string, data []byte, mode os.FileMode) error {
					writes++
					checkLocked("index commit")
					if fail {
						return errors.New("injected index failure")
					}
					return write(path, data, mode)
				}
				a.feedMu.Lock()
				err := commitTestAds(a, mode == "batch")
				a.feedMu.Unlock()
				if !a.pluginHost.mu.TryLock() {
					t.Fatal("commit retained host lock")
				}
				a.pluginHost.mu.Unlock()
				if (err != nil) != fail || reads != 1 || writes != 1 {
					t.Fatalf("reads=%d writes=%d err=%v", reads, writes, err)
				}
				entries, err := os.ReadDir(a.adDir())
				want := 1
				if mode == "batch" {
					want = 2
				}
				if fail {
					want = 0
				}
				if err != nil || len(entries) != want {
					t.Fatalf("files after transaction: %v, %v", entries, err)
				}
				if _, err := os.Stat(a.feedPath("adblock")); os.IsNotExist(err) != fail {
					t.Fatal("unexpected durable index state", err)
				}
			})
		}
	}
}

func TestAdCommitUsesSpaceAfterCompetingWrite(t *testing.T) {
	for _, mode := range []string{"single", "batch"} {
		t.Run(mode, func(t *testing.T) {
			var free atomic.Int64
			free.Store(1 << 30)
			a := newFeatureApp(t, &free, nil)
			started := make(chan struct{})
			done := make(chan error, 1)
			// A plugin or OTA commit already owns the gate and will consume
			// the remaining space before the waiting feed can commit.
			a.pluginHost.mu.Lock()
			go func() {
				a.feedMu.Lock()
				defer a.feedMu.Unlock()
				close(started)
				done <- commitTestAds(a, mode == "batch")
			}()
			<-started
			free.Store(5 << 20)
			a.pluginHost.mu.Unlock()
			if err := <-done; err == nil || !strings.Contains(err.Error(), "闪存空间不足") {
				t.Fatal("stale capacity accepted", err)
			}
			if _, err := os.Stat(a.feedPath("adblock")); !os.IsNotExist(err) {
				t.Fatal("low space published an index", err)
			}
			if !a.pluginHost.mu.TryLock() {
				t.Fatal("space failure retained host lock")
			}
			a.pluginHost.mu.Unlock()
		})
	}
}

func TestAdCommitReleasesBeforePublication(t *testing.T) {
	for _, mode := range []string{"single", "batch"} {
		t.Run(mode, func(t *testing.T) {
			a := newFeatureApp(t, nil, nil)
			write := writeAdIndexFile
			defer func() { writeAdIndexFile = write }()
			committed := make(chan struct{})
			done := make(chan error, 1)
			writeAdIndexFile = func(path string, data []byte, mode os.FileMode) error {
				if err := write(path, data, mode); err != nil {
					return err
				}
				// Pause metadata publication after the index has committed.
				a.adsMetaMu.Lock()
				close(committed)
				return nil
			}
			go func() {
				a.feedMu.Lock()
				defer a.feedMu.Unlock()
				done <- commitTestAds(a, mode == "batch")
			}()
			select {
			case <-committed:
			case err := <-done:
				t.Fatal("missing index commit", err)
			}
			acquired := make(chan struct{})
			go func() {
				a.pluginHost.mu.Lock()
				a.pluginHost.mu.Unlock()
				close(acquired)
			}()
			select {
			case <-acquired:
			case <-time.After(5 * time.Second):
				t.Error("publication blocked host operations")
			}
			a.adsMetaMu.Unlock()
			if err := <-done; err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestAdCommitMemoryRefreshSkipsFlashGate(t *testing.T) {
	a := newFeatureApp(t, nil, nil)
	done := make(chan error, 1)
	a.pluginHost.mu.Lock()
	go func() {
		a.feedMu.Lock()
		defer a.feedMu.Unlock()
		done <- a.commitAd(0, &snapshot{Text: "||refresh.example.org^\n"}, false, false)
	}()
	select {
	case err := <-done:
		a.pluginHost.mu.Unlock()
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		a.pluginHost.mu.Unlock()
		t.Fatal("memory refresh waited for flash gate", <-done)
	}
	if _, err := os.Stat(a.feedPath("adblock")); !os.IsNotExist(err) || a.ads.Lists[0].runtimeFile == "" {
		t.Fatal("refresh did not stay in runtime storage")
	}
}
