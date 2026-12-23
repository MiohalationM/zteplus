package app

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"zteplus/internal/config"
	"zteplus/internal/server"
)

func buildLargeAdListText(prefix string, count int) string {
	var b strings.Builder
	b.Grow(count * 44)
	fmt.Fprintf(&b, "||%s-000001.ad-tracker.example.net^\n", prefix)
	var x uint64 = 0x9e3779b97f4a7c15
	for i := 1; i < count; i++ {
		x = x*6364136223846793005 + 1442695040888963407
		fmt.Fprintf(&b, "||%s-%012x-%05d.ad.example.net^\n", prefix, x>>16, i)
	}
	return b.String()
}

func TestAdlistRemoveNearFlashFloorUsesZeroCopyLinkAndRespectsPeak(t *testing.T) {
	free := &atomic.Int64{}
	free.Store(1 << 30)
	a := newFeatureApp(t, free, nil)

	// Install a sizeable list (~200+ KiB compressed) into slot 0.
	text := buildLargeAdListText("remove-slot", 25000)
	if err := a.commitAd(0, &snapshot{Text: text}, true, false); err != nil {
		t.Fatalf("install slot 0: %v", err)
	}
	slot0File := a.ads.Lists[0].File
	if slot0File != "slot-0.gz" {
		t.Fatalf("initial slot file = %q, want slot-0.gz", slot0File)
	}
	slot0Path := a.adSlotPath(slot0File)
	slot0Info, err := os.Lstat(slot0Path)
	if err != nil {
		t.Fatalf("lstat slot0: %v", err)
	}
	slot0Size := slot0Info.Size()
	if slot0Size < 128<<10 {
		t.Fatalf("expected compressed slot >= 128 KiB to test floor margin cleanly, got %d", slot0Size)
	}

	// 1. Below floor + 64 KiB metadata margin: even zero-copy remove MUST be rejected!
	free.Store(config.DefaultFlashFloorBytes + 32<<10)
	if err := a.commitAd(0, &snapshot{}, true, false); err == nil || !strings.Contains(err.Error(), "闪存空间不足") {
		t.Fatalf("remove below 2.5MiB + 64KiB margin = %v, want flash error", err)
	}
	if _, err := os.Stat(slot0Path); err != nil {
		t.Fatalf("failed remove damaged slot0: %v", err)
	}

	// 2. Hardlink fallback (cross-device / unsupported os.Link) with free = 2.5 MiB + 100 KiB
	//    (< 2.5 MiB + slot0Size + 64 KiB): MUST reject before copying undo.gz!
	origLink := linkFile
	linkFile = func(string, string) error { return errors.ErrUnsupported }
	free.Store(config.DefaultFlashFloorBytes + 100<<10)
	if err := a.commitAd(0, &snapshot{}, true, false); err == nil || !strings.Contains(err.Error(), "闪存空间不足") {
		linkFile = origLink
		t.Fatalf("remove copy-fallback breaching 2.5MiB floor = %v, want flash error", err)
	}
	linkFile = origLink
	if _, err := os.Stat(slot0Path); err != nil {
		t.Fatalf("rejected fallback remove damaged slot0: %v", err)
	}
	if _, err := os.Stat(filepath.Join(a.adDir(), adUndoFileName)); !os.IsNotExist(err) {
		t.Fatalf("rejected fallback remove left undo.gz behind: %v", err)
	}

	// 3. Same-filesystem zero-copy hardlink with free = 2.5 MiB + 100 KiB
	//    (smaller than 2.5 MiB + slot0Size, but >= 2.5 MiB + index + 64 KiB):
	//    MUST succeed via hardlink (0 extra JFFS2 data blocks) preserving the inode in undo.gz!
	free.Store(config.DefaultFlashFloorBytes + 100<<10)
	if err := a.commitAd(0, &snapshot{}, true, false); err != nil {
		t.Fatalf("zero-copy hardlink remove near 2.5 MiB floor failed: %v", err)
	}
	undoPath := filepath.Join(a.adDir(), adUndoFileName)
	undoInfo, err := os.Lstat(undoPath)
	if err != nil {
		t.Fatalf("undo.gz missing after remove: %v", err)
	}
	if !os.SameFile(slot0Info, undoInfo) {
		t.Fatal("expected undo.gz to preserve slot-0.gz inode via zero-copy hardlink")
	}
	if _, err := os.Stat(slot0Path); !os.IsNotExist(err) {
		t.Fatalf("old slot-0.gz was not unlinked after index commit: %v", err)
	}

	// 4. Undo restores slot 0 cleanly once flash has headroom above 5 MiB add floor.
	free.Store(1 << 30)
	if _, err := a.Feed(t.Context(), "adblock", server.FeedRequest{Action: "undo"}); err != nil {
		t.Fatalf("undo after zero-copy remove failed: %v", err)
	}
	if dec, err := a.lookupAd("remove-slot-000001.ad-tracker.example.net"); err != nil || dec.Decision != "blocked" {
		t.Fatalf("restored domain not blocked after undo: dec=%+v err=%v", dec, err)
	}
}

func TestAdlistCrossDeviceRuntimeFileRemoveBudgetsUndoCopy(t *testing.T) {
	free := &atomic.Int64{}
	free.Store(1 << 30)
	a := newFeatureApp(t, free, nil)

	text := buildLargeAdListText("rt-refreshed", 25000)
	if err := a.commitAd(0, &snapshot{Text: text}, true, false); err != nil {
		t.Fatalf("install slot 0: %v", err)
	}
	// Simulate a tmpfs background refresh (save=false) so previous.runtimeFile points to tmpfs.
	refreshedText := buildLargeAdListText("rt-refreshed-v2", 25000)
	if err := a.commitAd(0, &snapshot{Text: refreshedText}, false, false); err != nil {
		t.Fatalf("runtime refresh slot 0: %v", err)
	}
	rtPath := a.ads.Lists[0].runtimeFile
	if rtPath == "" {
		t.Fatal("expected runtimeFile to be set after save=false refresh")
	}
	rtStat, err := os.Stat(rtPath)
	if err != nil {
		t.Fatalf("stat runtimeFile: %v", err)
	}

	// Because runtimeFile lives in tmpfs (cross-device vs flash), undo.gz MUST be copied,
	// so free = 2.5 MiB + rtSize/2 must be rejected upfront!
	free.Store(config.DefaultFlashFloorBytes + rtStat.Size()/2)
	if err := a.commitAd(0, &snapshot{}, true, false); err == nil || !strings.Contains(err.Error(), "闪存空间不足") {
		t.Fatalf("cross-device remove should budget undo copy upfront, got err=%v", err)
	}

	// With free = 2.5 MiB + rtSize + 128 KiB, remove succeeds and copies runtimeFile to undo.gz.
	free.Store(config.DefaultFlashFloorBytes + rtStat.Size() + 128<<10)
	if err := a.commitAd(0, &snapshot{}, true, false); err != nil {
		t.Fatalf("cross-device remove with adequate peak space failed: %v", err)
	}
}

func TestAdlistReplaceTruePeakBudgetAndAtomicSlotCommitOnIndexFailure(t *testing.T) {
	free := &atomic.Int64{}
	free.Store(1 << 30)
	a := newFeatureApp(t, free, nil)

	// 1. Seed slot 0 with v1 and slot 0 replaced with v2 to also create a prior undo.gz.
	v1Text := buildLargeAdListText("v1-domain", 20000)
	if err := a.commitAd(0, &snapshot{Text: v1Text}, true, false); err != nil {
		t.Fatalf("install v1: %v", err)
	}
	v2Text := buildLargeAdListText("v2-domain", 20000)
	if err := a.commitAd(0, &snapshot{Text: v2Text}, true, false); err != nil {
		t.Fatalf("replace v1->v2: %v", err)
	}
	v2File := a.ads.Lists[0].File
	if v2File == "slot-0.gz" || !strings.HasPrefix(v2File, "slot-0-g") {
		t.Fatalf("expected versioned generation filename on replacement, got %q", v2File)
	}
	if _, err := os.Stat(filepath.Join(a.adDir(), "slot-0.gz")); !os.IsNotExist(err) {
		t.Fatalf("superseded slot-0.gz was not cleaned up after commit: %v", err)
	}

	v2Path := a.adSlotPath(v2File)
	v2RawBefore, err := os.ReadFile(v2Path)
	if err != nil {
		t.Fatalf("read v2 slot: %v", err)
	}
	undoPath := filepath.Join(a.adDir(), adUndoFileName)
	undoRawBefore, err := os.ReadFile(undoPath)
	if err != nil {
		t.Fatalf("read prior undo.gz: %v", err)
	}
	idxRawBefore, err := os.ReadFile(a.feedPath("adblock"))
	if err != nil {
		t.Fatalf("read prior index: %v", err)
	}

	// 2. Replacing with same-sized v3 (steady-state delta == 0!) MUST STILL enforce
	//    TRUE PEAK flash budget >= 5 MiB floor!
	v3Text := buildLargeAdListText("v3-domain", 20000)
	free.Store((5 << 20) + int64(len(v2RawBefore))/2) // enough if delta==0, NOT enough for true peak!
	if err := a.commitAd(0, &snapshot{Text: v3Text}, true, false); err == nil || !strings.Contains(err.Error(), "闪存空间不足") {
		t.Fatalf("same-size replacement must check true peak flash budget (not delta=0), got err=%v", err)
	}

	// 3. Inject an index commit failure during v2 -> v3 replacement!
	//    Old index MUST still point to untouched v2 slot AND prior undo.gz MUST be restored!
	free.Store(1 << 30)
	origWriteIdx := writeAdIndexFile
	writeAdIndexFile = func(string, []byte, os.FileMode) error {
		return errors.New("injected ENOSPC on index commit")
	}
	err = a.commitAd(0, &snapshot{Text: v3Text}, true, false)
	writeAdIndexFile = origWriteIdx
	if err == nil {
		t.Fatal("expected commitAd to fail when index commit fails")
	}

	// Verify old index, old slot file contents, and prior undo.gz are 100% untouched!
	if gotIdx, rerr := os.ReadFile(a.feedPath("adblock")); rerr != nil || !bytes.Equal(gotIdx, idxRawBefore) {
		t.Fatalf("index changed on failed commit: err=%v", rerr)
	}
	if gotV2, rerr := os.ReadFile(v2Path); rerr != nil || !bytes.Equal(gotV2, v2RawBefore) {
		t.Fatalf("old slot file corrupted on failed index commit: err=%v", rerr)
	}
	if gotUndo, rerr := os.ReadFile(undoPath); rerr != nil || !bytes.Equal(gotUndo, undoRawBefore) {
		t.Fatalf("prior undo.gz corrupted on failed index commit: err=%v", rerr)
	}
	// Verify no orphaned v3 slot file or .undo-bak-* file remains in adDir.
	entries, err := os.ReadDir(a.adDir())
	if err != nil {
		t.Fatal(err)
	}
	var idx adStore
	if err := json.Unmarshal(idxRawBefore, &idx); err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		name := e.Name()
		if name != idx.Lists[0].File && name != adUndoFileName {
			t.Fatalf("orphaned file left in adDir after failed index commit: %s", name)
		}
	}

	// Reload from flash via restoreAds() and verify v2 rules are intact and v3 never leaked.
	a.dns.SetImport(nil)
	a.restoreAds()
	if dec, err := a.lookupAd("v2-domain-000001.ad-tracker.example.net"); err != nil || dec.Decision != "blocked" {
		t.Fatalf("v2 rule lost after failed v3 index commit: dec=%+v err=%v", dec, err)
	}
	if dec, err := a.lookupAd("v3-domain-000001.ad-tracker.example.net"); err != nil || dec.Decision != "allowed" {
		t.Fatalf("uncommitted v3 rule leaked after failed index commit: dec=%+v err=%v", dec, err)
	}
}
