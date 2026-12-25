package app

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"zteplus/internal/config"
	"zteplus/internal/dnsguard"
	"zteplus/internal/flashguard"
	"zteplus/internal/server"
	"zteplus/internal/util"
)

const (
	// adFeedLimit bounds one raw adblock filter download or upload (8 MiB).
	adFeedLimit int64 = 8 << 20
	// adFlashBudget bounds total compressed adblock storage on /Plugin (8 MiB).
	adFlashBudget int64 = 8 << 20
	// adDecompressedLimit guards against corrupt gzip bombs during streaming reads.
	adDecompressedLimit int64 = 64 << 20
	// adDownloadTimeout gives large 5-8 MiB filter lists ample fetch headroom.
	adDownloadTimeout = 30 * time.Second
	// adFlashMetaMargin reserves 64 KiB JFFS2 metadata/GC headroom during atomic commits.
	adFlashMetaMargin int64 = 64 << 10
)

// writeAdIndexFile is a package-internal hook for testing atomic index commit failures.
var writeAdIndexFile = util.AtomicWriteFile

// adStore is the compact v2 metadata index persisted in adblock-feed.json.
// Normalized per-slot gzip payloads live independently under <configDir>/adblock/slot-<i>.gz
// and are NEVER held resident in RAM as Packed []byte.
type adStore struct {
	Version int
	Lists   []snapshot
	Slot    int
	Undo    *snapshot
}

func (a *App) adblockMaxRules() int {
	if n := a.hwLimits.AdblockMaxRules; n > 0 {
		return n
	}
	return dnsguard.MaxImportDomains
}

func (a *App) adblockFlashBudget() int64 {
	if n := a.hwLimits.AdblockFlashBudget; n > 0 {
		return n
	}
	return adFlashBudget
}

func normalizeAdLists(lists []snapshot) []snapshot {
	out := make([]snapshot, server.MaxAdLists)
	copy(out, lists)
	return out
}

func (a *App) ensureAdLists() {
	a.adsMetaMu.Lock()
	if len(a.ads.Lists) != server.MaxAdLists {
		a.ads.Lists = normalizeAdLists(a.ads.Lists)
	}
	a.adsMetaMu.Unlock()
}

func (a *App) adDir() string {
	if a == nil || a.store == nil || a.store.Path() == "" {
		return ""
	}
	return filepath.Join(filepath.Dir(a.store.Path()), "adblock")
}

func (a *App) adRuntimeDir() string {
	if a == nil || a.store == nil {
		return ""
	}
	rt := a.store.Get().RuntimeDir
	if rt == "" {
		return ""
	}
	return filepath.Join(rt, "adblock")
}

func adSlotFileName(i int) string {
	return fmt.Sprintf("slot-%d.gz", i)
}

// adNextSlotFileName chooses a generation filename when replacing an existing
// flash slot file so the old slot stays intact until the v2 index commits.
func adNextSlotFileName(i int, oldFile string) string {
	oldFile = strings.TrimSpace(oldFile)
	base := adSlotFileName(i)
	if oldFile == "" {
		return base
	}
	oldFile = filepath.Base(oldFile)
	if oldFile == "" || oldFile == "." {
		return base
	}
	if oldFile == base {
		return fmt.Sprintf("slot-%d-g1.gz", i)
	}
	prefix := fmt.Sprintf("slot-%d-g", i)
	if strings.HasPrefix(oldFile, prefix) && strings.HasSuffix(oldFile, ".gz") {
		numStr := strings.TrimSuffix(strings.TrimPrefix(oldFile, prefix), ".gz")
		if n, err := strconv.Atoi(numStr); err == nil && n >= 0 {
			return fmt.Sprintf("slot-%d-g%d.gz", i, n+1)
		}
	}
	return fmt.Sprintf("slot-%d-g%d.gz", i, time.Now().UnixNano())
}

const adUndoFileName = "undo.gz"

func (a *App) adSlotPath(name string) string {
	dir := a.adDir()
	if dir == "" || name == "" {
		return ""
	}
	return filepath.Join(dir, filepath.Base(name))
}

// adSnapshotHasContent reports whether a slot holds an installed or disabled
// list rather than an empty unused slot.
func adSnapshotHasContent(s snapshot) bool {
	return s.URL != "" || s.File != "" || s.runtimeFile != "" || len(s.Packed) > 0 || s.Text != "" || s.rules != nil ||
		s.Status.Count > 0 || s.Status.Exceptions > 0 || s.Status.Disabled
}

func adSnapshotHasPayload(s snapshot) bool {
	return s.File != "" || s.runtimeFile != "" || len(s.Packed) > 0 || s.Text != "" || s.rules != nil
}

type guardedGzipWriter struct{ file *os.File }

func (w guardedGzipWriter) Write(p []byte) (int, error) {
	if err := flashguard.Check(w.file.Name(), int64(len(p))); err != nil {
		return 0, err
	}
	return w.file.Write(p)
}

// writeImportGzip streams imp.WriteRules through gzip level 1 (BestSpeed)
// atomically to dstPath without buffering the entire compressed payload in Go heap.
func writeImportGzip(dstPath string, imp *dnsguard.Import) (int64, error) {
	release, err := flashguard.Guard(dstPath, 0)
	if err != nil {
		return 0, err
	}
	defer release()
	dir := filepath.Dir(dstPath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return 0, err
	}
	tmp, err := os.CreateTemp(dir, ".ad-*.tmp")
	if err != nil {
		return 0, err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	bw := bufio.NewWriterSize(guardedGzipWriter{tmp}, 64<<10)
	gw, err := gzip.NewWriterLevel(bw, gzip.BestSpeed)
	if err != nil {
		_ = tmp.Close()
		return 0, err
	}
	gbw := bufio.NewWriterSize(gw, 64<<10)
	if err := imp.WriteRules(gbw); err != nil {
		_ = gw.Close()
		_ = tmp.Close()
		return 0, err
	}
	if err := gbw.Flush(); err != nil {
		_ = gw.Close()
		_ = tmp.Close()
		return 0, err
	}
	if err := gw.Close(); err != nil {
		_ = tmp.Close()
		return 0, err
	}
	if err := bw.Flush(); err != nil {
		_ = tmp.Close()
		return 0, err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return 0, err
	}
	st, err := tmp.Stat()
	if err != nil {
		_ = tmp.Close()
		return 0, err
	}
	size := st.Size()
	if err := tmp.Close(); err != nil {
		return 0, err
	}
	if err := os.Chmod(tmpName, 0o600); err != nil {
		return 0, err
	}
	if err := os.Rename(tmpName, dstPath); err != nil {
		return 0, err
	}
	cleanup = false
	return size, nil
}

// atomicCopyFile copies srcPath to dstPath atomically within dstPath's directory.
func atomicCopyFile(srcPath, dstPath string, maxBytes int64) (int64, error) {
	if srcPath == dstPath {
		st, err := os.Stat(dstPath)
		if err != nil {
			return 0, err
		}
		return st.Size(), nil
	}
	in, err := os.Open(srcPath)
	if err != nil {
		return 0, err
	}
	defer in.Close()
	if err := os.MkdirAll(filepath.Dir(dstPath), 0o700); err != nil {
		return 0, err
	}
	if err := util.AtomicCopy(dstPath, in, maxBytes, 0o600); err != nil {
		return 0, err
	}
	st, err := os.Stat(dstPath)
	if err != nil {
		return 0, err
	}
	return st.Size(), nil
}

// openAdSnapshotReader opens the raw compressed gzip byte stream for s,
// preferring an active runtime refresh file over flash, falling back to legacy
// inline Packed bytes.
func (a *App) openAdSnapshotReader(s snapshot) (io.ReadCloser, error) {
	if s.runtimeFile != "" {
		f, err := os.Open(s.runtimeFile)
		if err == nil {
			return f, nil
		}
	}
	if s.File != "" {
		if p := a.adSlotPath(s.File); p != "" {
			f, err := os.Open(p)
			if err != nil {
				return nil, err
			}
			return f, nil
		}
	}
	if len(s.Packed) > 0 {
		return io.NopCloser(bytes.NewReader(s.Packed)), nil
	}
	return nil, nil
}

// stageAdSnapshot materializes a candidate snapshot into a sorted reversed-domain
// gzip file at dstPath and clears transient Text/Packed/rules from s.
func (a *App) stageAdSnapshot(s *snapshot, dstPath string) (int64, error) {
	if s.rules != nil {
		size, err := writeImportGzip(dstPath, s.rules)
		if err != nil {
			return 0, err
		}
		if s.Status.Count == 0 && s.Status.Exceptions == 0 {
			s.Status.Count = s.rules.BlockLen()
			s.Status.Exceptions = s.rules.AllowLen()
			s.Status.Skipped = s.rules.Skipped
		}
		s.Normalized = true
		s.SortedRev = true
		s.Bytes = size
		s.Text = ""
		s.Packed = nil
		s.rules = nil
		return size, nil
	}
	if s.Text != "" {
		if int64(len(s.Text)) > adFeedLimit {
			return 0, errors.New("列表过大")
		}
		rules, err := dnsguard.ParseImportReaderLimit(strings.NewReader(s.Text), a.adblockMaxRules())
		if err != nil {
			return 0, err
		}
		s.rules = rules
		return a.stageAdSnapshot(s, dstPath)
	}
	if s.runtimeFile != "" {
		size, err := atomicCopyFile(s.runtimeFile, dstPath, a.adblockFlashBudget())
		if err != nil {
			return 0, err
		}
		s.Bytes = size
		s.Packed = nil
		return size, nil
	}
	if s.File != "" {
		srcPath := a.adSlotPath(s.File)
		if srcPath == "" {
			return 0, errors.New("过滤缓存路径无效")
		}
		size, err := atomicCopyFile(srcPath, dstPath, a.adblockFlashBudget())
		if err != nil {
			return 0, err
		}
		s.Bytes = size
		s.Packed = nil
		return size, nil
	}
	if len(s.Packed) > 0 {
		if s.Normalized && s.SortedRev {
			if err := os.MkdirAll(filepath.Dir(dstPath), 0o700); err != nil {
				return 0, err
			}
			if err := util.AtomicWriteFile(dstPath, s.Packed, 0o600); err != nil {
				return 0, err
			}
			s.Bytes = int64(len(s.Packed))
			s.Packed = nil
			return s.Bytes, nil
		}
		// Upgrade legacy unsorted Packed payload to sorted reversed-domain v2 format.
		gz, err := gzip.NewReader(bytes.NewReader(s.Packed))
		if err != nil {
			return 0, err
		}
		b := dnsguard.NewImportBuilder(a.adblockMaxRules())
		if s.Normalized {
			err = b.AddNormalized(io.LimitReader(gz, adDecompressedLimit))
		} else {
			_, _, _, err = b.AddRaw(io.LimitReader(gz, adFeedLimit+1))
		}
		_ = gz.Close()
		if err != nil {
			return 0, err
		}
		imp, err := b.Build()
		if err != nil {
			return 0, err
		}
		s.rules = imp
		s.Packed = nil
		return a.stageAdSnapshot(s, dstPath)
	}
	return 0, nil
}

func packAdWithLimit(s *snapshot, maxRules int) error {
	if int64(len(s.Text)) > adFeedLimit {
		return errors.New("列表过大")
	}
	if s.Text == "" && s.rules == nil {
		return nil
	}
	rules := s.rules
	if rules == nil {
		var err error
		rules, err = dnsguard.ParseImportReaderLimit(strings.NewReader(s.Text), maxRules)
		if err != nil {
			return err
		}
	}
	var buf bytes.Buffer
	w, err := gzip.NewWriterLevel(&buf, gzip.BestSpeed)
	if err != nil {
		return err
	}
	bw := bufio.NewWriterSize(w, 64<<10)
	if err := rules.WriteRules(bw); err != nil {
		_ = w.Close()
		return err
	}
	if err := bw.Flush(); err != nil {
		_ = w.Close()
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	s.Normalized = true
	s.SortedRev = true
	s.Packed = buf.Bytes()
	s.Bytes = int64(len(s.Packed))
	s.Text = ""
	s.rules = nil
	return nil
}

func (a *App) lookupAd(raw string) (server.FeedStatus, error) {
	name, err := dnsguard.NormalizeDomain(raw)
	if err != nil {
		return server.FeedStatus{}, errors.New("请输入有效域名")
	}
	action, reason, matches := a.dns.Lookup(name)
	if len(matches) == 0 && (reason == "imported list" || reason == "list exception") {
		matches = a.findAdSlotMatches(name, reason == "list exception")
	}
	return server.FeedStatus{Decision: action, Reason: reason, Matches: matches}, nil
}

type adSlotSource struct {
	slot        int
	file        string
	runtimeFile string
	packed      []byte
}

func (a *App) findAdSlotMatches(normalizedDomain string, wantAllow bool) []int {
	a.adsMetaMu.RLock()
	sources := make([]adSlotSource, 0, len(a.ads.Lists))
	for i, s := range a.ads.Lists {
		if s.Status.Disabled || !adSnapshotHasPayload(s) {
			continue
		}
		sources = append(sources, adSlotSource{
			slot:        i + 1,
			file:        s.File,
			runtimeFile: s.runtimeFile,
			packed:      s.Packed,
		})
	}
	a.adsMetaMu.RUnlock()

	var matches []int
	for _, src := range sources {
		rc, err := a.openAdSnapshotReader(snapshot{
			File:        src.file,
			runtimeFile: src.runtimeFile,
			Packed:      src.packed,
		})
		if err != nil || rc == nil {
			continue
		}
		gz, err := gzip.NewReader(rc)
		if err != nil {
			_ = rc.Close()
			continue
		}
		blocked, allowed, err := dnsguard.MatchNormalizedRules(io.LimitReader(gz, adDecompressedLimit), normalizedDomain)
		_ = gz.Close()
		_ = rc.Close()
		if err != nil {
			continue
		}
		if wantAllow {
			if allowed {
				matches = append(matches, src.slot)
			}
		} else if blocked {
			matches = append(matches, src.slot)
		}
	}
	return matches
}

func (a *App) mergeAds(slot int, candidate *snapshot) (*dnsguard.Import, error) {
	if slot < 0 || candidate == nil {
		return a.mergeAdsMulti(nil)
	}
	return a.mergeAdsMulti(map[int]*snapshot{slot: candidate})
}

func (a *App) adMergeCapHint(estBytes int64) int {
	capHint := 0
	a.adsMetaMu.RLock()
	prevData := a.lastAdDataBytes
	a.adsMetaMu.RUnlock()
	if prevData > 0 {
		capHint = prevData
	} else if estBytes > 0 {
		maxHint := min(max(int64(16<<20), a.adblockFlashBudget()*2), int64(32<<20))
		capHint = int(min(estBytes*2, maxHint))
	}
	if a.compactTier() && capHint > 4<<20 {
		capHint = 4 << 20
	}
	return capHint
}

func (a *App) mergeAdsMulti(overrides map[int]*snapshot) (*dnsguard.Import, error) {
	lists := a.ads.Lists
	if len(lists) < server.MaxAdLists {
		lists = normalizeAdLists(lists)
	}
	var slots []snapshot
	allNormalizedStreams := true
	var estBytes int64
	for i := 0; i < server.MaxAdLists; i++ {
		s := lists[i]
		if ov, ok := overrides[i]; ok && ov != nil {
			s = *ov
		}
		if s.Status.Disabled || !adSnapshotHasPayload(s) {
			continue
		}
		slots = append(slots, s)
		if s.Bytes > 0 {
			estBytes += s.Bytes
		} else if len(s.Packed) > 0 {
			estBytes += int64(len(s.Packed))
		}
		if s.rules != nil || s.Text != "" || !s.Normalized {
			allNormalizedStreams = false
		}
	}

	capHint := a.adMergeCapHint(estBytes)

	maxRules := a.adblockMaxRules()
	if len(slots) == 0 {
		return dnsguard.NewImportBuilder(maxRules).Build()
	}
	a.reclaimCompactMemory()

	// Fast zero-intermediate-copy single-pass K-way merge when all enabled slots
	// are pre-normalized gzip streams.
	if allNormalizedStreams {
		var closers []io.Closer
		defer func() {
			for _, c := range closers {
				_ = c.Close()
			}
		}()
		readers := make([]io.Reader, 0, len(slots))
		for _, s := range slots {
			rc, err := a.openAdSnapshotReader(s)
			if err != nil {
				return nil, err
			}
			if rc == nil {
				continue
			}
			closers = append(closers, rc)
			gz, err := gzip.NewReader(rc)
			if err != nil {
				return nil, err
			}
			closers = append(closers, gz)
			readers = append(readers, io.LimitReader(gz, adDecompressedLimit))
		}
		return dnsguard.MergeNormalizedReaders(readers, maxRules, capHint)
	}

	b := dnsguard.NewImportBuilder(maxRules)
	if capHint > 0 {
		b.WithCapHint(capHint)
	}
	for _, s := range slots {
		if s.rules != nil {
			if err := b.AddImport(s.rules); err != nil {
				return nil, err
			}
			continue
		}
		if s.Text != "" {
			if int64(len(s.Text)) > adFeedLimit {
				return nil, errors.New("列表过大")
			}
			if _, _, _, err := b.AddRaw(strings.NewReader(s.Text)); err != nil {
				return nil, err
			}
			continue
		}
		rc, err := a.openAdSnapshotReader(s)
		if err != nil {
			return nil, err
		}
		if rc == nil {
			continue
		}
		gz, err := gzip.NewReader(rc)
		if err != nil {
			_ = rc.Close()
			return nil, err
		}
		if s.Normalized {
			err = b.AddNormalized(io.LimitReader(gz, adDecompressedLimit))
		} else {
			_, _, _, err = b.AddRaw(io.LimitReader(gz, adFeedLimit+1))
		}
		_ = gz.Close()
		_ = rc.Close()
		if err != nil {
			return nil, err
		}
	}
	return b.Build()
}

func (a *App) adFlashUsedBytesLocked() int64 {
	var total int64
	if st, err := os.Stat(a.feedPath("adblock")); err == nil {
		total += st.Size()
	}
	var seen []os.FileInfo
	addStat := func(st os.FileInfo) {
		for _, prev := range seen {
			if os.SameFile(prev, st) {
				return
			}
		}
		seen = append(seen, st)
		total += st.Size()
	}
	for _, s := range a.ads.Lists {
		if s.File != "" {
			if st, err := os.Stat(a.adSlotPath(s.File)); err == nil {
				addStat(st)
			} else if s.Bytes > 0 {
				total += s.Bytes
			}
		} else if len(s.Packed) > 0 {
			total += int64(len(s.Packed))
		}
	}
	if a.ads.Undo != nil && a.ads.Undo.File != "" {
		if st, err := os.Stat(a.adSlotPath(a.ads.Undo.File)); err == nil {
			addStat(st)
		} else if a.ads.Undo.Bytes > 0 {
			total += a.ads.Undo.Bytes
		}
	}
	return total
}

func (a *App) cleanupOrphanAdFiles(store adStore) {
	dir := a.adDir()
	if dir == "" {
		return
	}
	keep := map[string]bool{}
	for _, s := range store.Lists {
		if s.File != "" {
			keep[filepath.Base(s.File)] = true
		}
	}
	if store.Undo != nil && store.Undo.File != "" {
		keep[filepath.Base(store.Undo.File)] = true
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		if strings.HasSuffix(name, ".gz") && !keep[name] {
			_ = os.Remove(filepath.Join(dir, name))
		}
	}
}

func (a *App) migrateAdsToV2(saved *adStore) bool {
	adDir := a.adDir()
	if adDir == "" {
		return false
	}
	cfg := a.store.Get()
	floor := max(5<<20, cfg.Plugins.FlashFloorBytes)
	free, err := a.flashFree(filepath.Dir(a.feedPath("adblock")))
	if err != nil || free < floor {
		return false
	}
	if err := os.MkdirAll(adDir, 0o700); err != nil {
		return false
	}
	migrated := adStore{
		Version: 2,
		Lists:   normalizeAdLists(saved.Lists),
		Slot:    saved.Slot,
	}
	for i := range migrated.Lists {
		s := &migrated.Lists[i]
		if !adSnapshotHasContent(*s) {
			*s = snapshot{}
			continue
		}
		if adSnapshotHasPayload(*s) {
			name := adSlotFileName(i)
			dst := filepath.Join(adDir, name)
			size, err := a.stageAdSnapshot(s, dst)
			if err != nil {
				return false
			}
			s.File = name
			s.Bytes = size
			s.Packed = nil
			s.Text = ""
			s.rules = nil
		}
	}
	if saved.Undo != nil && adSnapshotHasContent(*saved.Undo) {
		u := *saved.Undo
		if adSnapshotHasPayload(u) {
			dst := filepath.Join(adDir, adUndoFileName)
			size, err := a.stageAdSnapshot(&u, dst)
			if err != nil {
				return false
			}
			u.File = adUndoFileName
			u.Bytes = size
		}
		u.Packed = nil
		u.Text = ""
		u.rules = nil
		migrated.Undo = &u
	}
	data, err := json.Marshal(migrated)
	if err != nil {
		return false
	}
	if err := util.AtomicWriteFile(a.feedPath("adblock"), data, 0o600); err != nil {
		return false
	}
	a.cleanupOrphanAdFiles(migrated)
	*saved = migrated
	return true
}

func (a *App) restoreAds() {
	data, err := os.ReadFile(a.feedPath("adblock"))
	if os.IsNotExist(err) {
		a.adsMetaMu.Lock()
		a.ads = adStore{Version: 2, Lists: normalizeAdLists(nil)}
		a.lastAdBlock = 0
		a.lastAdAllow = 0
		a.lastAdDataBytes = 0
		a.adsMetaMu.Unlock()
		return
	}
	var saved adStore
	if err == nil {
		err = json.Unmarshal(data, &saved)
	}
	if err == nil && saved.Version == 0 {
		var single snapshot
		if err = json.Unmarshal(data, &single); err == nil {
			saved.Lists = normalizeAdLists([]snapshot{single})
			saved.Version = 1
		}
	}
	if err == nil {
		saved.Lists = normalizeAdLists(saved.Lists)
		if saved.Slot < 0 || saved.Slot >= server.MaxAdLists {
			saved.Slot = 0
			saved.Undo = nil
		}
		// Sanitize stale empty Undo snapshots persisted by older versions so
		// routers never offer an undo button that wipes lists back to empty.
		if saved.Undo != nil && !adSnapshotHasContent(*saved.Undo) {
			saved.Undo = nil
		}
		needsMigrate := saved.Version < 2
		if !needsMigrate {
			for _, s := range saved.Lists {
				if len(s.Packed) > 0 || s.Text != "" {
					needsMigrate = true
					break
				}
			}
			if saved.Undo != nil && (len(saved.Undo.Packed) > 0 || saved.Undo.Text != "") {
				needsMigrate = true
			}
		}
		if needsMigrate {
			_ = a.migrateAdsToV2(&saved)
		} else {
			// Verify v2 slot file sizes and sanitize dangling undo.gz.
			for i := range saved.Lists {
				s := &saved.Lists[i]
				if s.File != "" {
					if st, serr := os.Stat(a.adSlotPath(s.File)); serr == nil {
						s.Bytes = st.Size()
					}
				}
			}
			if saved.Undo != nil && saved.Undo.File != "" {
				if st, serr := os.Stat(a.adSlotPath(saved.Undo.File)); serr != nil {
					saved.Undo = nil
				} else {
					saved.Undo.Bytes = st.Size()
				}
			}
		}
		a.adsMetaMu.Lock()
		a.ads = saved
		a.adsMetaMu.Unlock()
		if rules, e := a.mergeAds(-1, nil); e == nil {
			a.activateAds(rules, -1)
			return
		}
	}
	a.adsMetaMu.Lock()
	a.ads = adStore{Version: 2, Lists: normalizeAdLists(nil)}
	a.lastAdBlock = 0
	a.lastAdAllow = 0
	a.lastAdDataBytes = 0
	a.adsMetaMu.Unlock()
	f := &a.feeds[1]
	f.statusMu.Lock()
	defer f.statusMu.Unlock()
	f.status.Error = "无法读取过滤缓存，请重新导入"
	f.failureStage = "restore"
}

func adNextRefreshFor(s snapshot, autoRefresh bool, hours int, now time.Time) time.Time {
	if !autoRefresh || s.URL == "" || s.Status.Disabled || !adSnapshotHasPayload(s) || s.Status.Count < 1 || s.Status.Error != "" {
		return time.Time{}
	}
	if hours < 1 || hours > 168 {
		hours = config.DefaultAdblockRefreshHours
	}
	updated, err := time.Parse(time.RFC3339, s.Status.Updated)
	if err != nil || updated.After(now) {
		return time.Time{}
	}
	return updated.Add(time.Duration(hours) * time.Hour)
}

func (a *App) activateAds(rules *dnsguard.Import, changed int) {
	if changed < 0 {
		a.activateAdsSet(rules, nil)
		return
	}
	a.activateAdsSet(rules, map[int]bool{changed: true})
}

// Compact imports retain no per-domain source masks. A historical match can
// name one slot only when it was the sole enabled input. The latest successful
// update refers to the set, not to an inferred matching slot.
func adImportVersion(lists []snapshot) dnsguard.ImportVersion {
	var v dnsguard.ImportVersion
	var latest time.Time
	for i, s := range lists {
		if s.Status.Disabled || !adSnapshotHasPayload(s) {
			continue
		}
		v.Sources++
		if v.Sources == 1 {
			v.Slot = i + 1
		} else {
			v.Slot = 0
		}
		if updated, err := time.Parse(time.RFC3339, s.Status.Updated); err == nil && updated.After(latest) {
			latest = updated
			v.Updated = updated.UTC().Format(time.RFC3339)
		}
	}
	return v
}

// activateAdsSet swaps the merged import into dnsguard and refreshes per-slot
// feed status. When changed is non-nil, only slots in changed reset their
// status/error/next-refresh fields; untouched slots preserve any existing
// error/backoff state while still updating Merged/Undo counts.
func (a *App) activateAdsSet(rules *dnsguard.Import, changed map[int]bool) {
	a.ensureAdLists()
	a.dns.SetImportVersion(rules, adImportVersion(a.ads.Lists))
	cfg := a.store.Get()
	autoRefresh := cfg.Adblock.AutoRefreshEnabled()
	refreshHours := cfg.Adblock.EffectiveRefreshHours()
	mergedBlock := rules.BlockLen()
	mergedAllow := rules.AllowLen()
	dataBytes := rules.DataBytes()
	a.adsMetaMu.Lock()
	a.lastAdBlock = mergedBlock
	a.lastAdAllow = mergedAllow
	a.lastAdDataBytes = dataBytes
	hasUndo := a.ads.Undo != nil
	a.adsMetaMu.Unlock()

	now := time.Now()
	for i := 0; i < server.MaxAdLists; i++ {
		s := a.ads.Lists[i]
		f := a.feedByKind(server.AdKinds[i])
		f.statusMu.Lock()
		if changed != nil && !changed[i] {
			f.status.Merged = mergedBlock
			f.status.Undo = hasUndo
			f.pending = nil
			f.statusMu.Unlock()
			continue
		}
		f.status = s.Status
		f.url = s.URL
		f.status.Online = s.URL != ""
		f.status.Bytes = s.Bytes
		if s.URL != "" {
			f.status.Hours = refreshHours
		} else {
			f.status.Hours = 0
		}
		f.status.Preset = server.AdPresetID(s.URL)
		f.status.Merged = mergedBlock
		f.status.Undo = hasUndo
		f.pending = nil
		f.failureStage = ""
		f.delay = taskRetry{}
		f.next = adNextRefreshFor(s, autoRefresh, refreshHours, now)
		f.statusMu.Unlock()
	}
}

func (a *App) adStageDir() string {
	if rt := a.adRuntimeDir(); rt != "" {
		return rt
	}
	return a.adDir()
}

// commitAd writes a single adblock slot change (save=true persists v2 slot .gz +
// index to flash; save=false writes refreshed .gz to tmpfs with zero flash wear).
func (a *App) commitAd(i int, candidate *snapshot, save, undo bool) error {
	a.ensureAdLists()
	s := *candidate
	s.Status.Preview = ""
	s.Status.Added = 0
	s.Status.Removed = 0
	s.Status.Merged = 0
	isRemove := !adSnapshotHasContent(s)
	if !undo && !isRemove && (s.rules != nil || s.Text != "" || candidate.Status.Preview != "") {
		s.Status.Updated = time.Now().UTC().Format(time.RFC3339)
	}
	if s.URL != "" {
		s.Status.Online = true
		s.Status.Hours = a.store.Get().Adblock.EffectiveRefreshHours()
	} else {
		s.Status.Online = false
		s.Status.Hours = 0
	}

	// Stage payload into tmpfs (or adDir if no tmpfs) BEFORE touching flash or merging.
	var stagedPath string
	var cleanupStage bool
	removeStage := func() {
		if cleanupStage && stagedPath != "" {
			_ = os.Remove(stagedPath)
			cleanupStage = false
		}
	}
	defer removeStage()
	if !isRemove && adSnapshotHasPayload(s) {
		if save {
			stageDir := a.adStageDir()
			if stageDir == "" {
				if err := packAdWithLimit(&s, a.adblockMaxRules()); err != nil {
					return err
				}
			} else {
				stagedPath = filepath.Join(stageDir, fmt.Sprintf(".stage-slot-%d-%d.gz", i, time.Now().UnixNano()))
				cleanupStage = true
				size, err := a.stageAdSnapshot(&s, stagedPath)
				if err != nil {
					return err
				}
				s.runtimeFile = stagedPath
				s.Bytes = size
			}
		} else {
			// Background/manual refresh (save=false): stage to a temp file on tmpfs
			// and only promote to slot-<i>.gz after mergeAds succeeds so a failed merge
			// never clobbers an existing runtimeFile.
			rtDir := a.adRuntimeDir()
			if rtDir == "" {
				if err := packAdWithLimit(&s, a.adblockMaxRules()); err != nil {
					return err
				}
			} else {
				stagedPath = filepath.Join(rtDir, fmt.Sprintf(".refresh-slot-%d-%d.gz", i, time.Now().UnixNano()))
				cleanupStage = true
				size, err := a.stageAdSnapshot(&s, stagedPath)
				if err != nil {
					return err
				}
				s.runtimeFile = stagedPath
				s.Bytes = size
				// Preserve the persisted flash file name reference so a later save on another slot doesn't lose it.
				s.File = a.ads.Lists[i].File
			}
		}
	}

	// Build candidate adStore metadata for budget/merge checks.
	next := adStore{
		Version: 2,
		Lists:   slices.Clone(a.ads.Lists),
		Slot:    a.ads.Slot,
		Undo:    a.ads.Undo,
	}
	var undoSrcPath string
	var undoSrcPacked []byte
	var undoSize int64
	if undo {
		next.Undo = nil
	} else if save {
		previous := next.Lists[i]
		if adSnapshotHasContent(previous) {
			prevCopy := previous
			prevCopy.Packed = nil
			prevCopy.Text = ""
			prevCopy.rules = nil
			prevCopy.runtimeFile = ""
			if previous.runtimeFile != "" {
				undoSrcPath = previous.runtimeFile
			} else if previous.File != "" {
				undoSrcPath = a.adSlotPath(previous.File)
			} else if len(previous.Packed) > 0 {
				undoSrcPacked = previous.Packed
			}
			if undoSrcPath != "" {
				if st, err := os.Stat(undoSrcPath); err == nil {
					undoSize = st.Size()
					prevCopy.File = adUndoFileName
					prevCopy.Bytes = undoSize
				}
			} else if len(undoSrcPacked) > 0 {
				undoSize = int64(len(undoSrcPacked))
				prevCopy.File = adUndoFileName
				prevCopy.Bytes = undoSize
			}
			next.Slot = i
			next.Undo = &prevCopy
		} else {
			next.Undo = nil
		}
	}

	oldSlotFile := a.ads.Lists[i].File
	var newSlotFile string
	persistedSlot := s
	if isRemove {
		persistedSlot = snapshot{}
	} else if save {
		if adSnapshotHasPayload(s) {
			newSlotFile = adNextSlotFileName(i, oldSlotFile)
			persistedSlot.File = newSlotFile
		}
		persistedSlot.runtimeFile = ""
		persistedSlot.Packed = nil
		persistedSlot.Text = ""
		persistedSlot.rules = nil
	}
	next.Lists[i] = persistedSlot

	// Validate merge against MaxImportDomains BEFORE any flash or live tmpfs mutation.
	rules, err := a.mergeAds(i, &s)
	if err != nil {
		return err
	}

	if !save && !isRemove && stagedPath != "" {
		if rtDir := a.adRuntimeDir(); rtDir != "" {
			finalPath := filepath.Join(rtDir, adSlotFileName(i))
			if err := os.Rename(stagedPath, finalPath); err != nil {
				return errors.New("过滤列表更新失败")
			}
			cleanupStage = false
			next.Lists[i].runtimeFile = finalPath
		}
	}

	persist := func() error {
		// Marshal tiny v2 metadata index (never includes Packed bytes).
		diskIndex := adStore{
			Version: 2,
			Lists:   make([]snapshot, server.MaxAdLists),
			Slot:    next.Slot,
			Undo:    next.Undo,
		}
		for idx, item := range next.Lists {
			item.Packed = nil
			item.Text = ""
			item.rules = nil
			item.runtimeFile = ""
			diskIndex.Lists[idx] = item
		}
		data, err := json.Marshal(diskIndex)
		if err != nil {
			return err
		}

		// Compute projected total flash footprint across all slots + undo + index.
		var nextFlashTotal int64 = int64(len(data))
		for idx, item := range diskIndex.Lists {
			if idx == i {
				if !isRemove {
					nextFlashTotal += s.Bytes
				}
				continue
			}
			if item.File != "" {
				if st, serr := os.Stat(a.adSlotPath(item.File)); serr == nil {
					nextFlashTotal += st.Size()
				} else {
					nextFlashTotal += item.Bytes
				}
			}
		}
		if diskIndex.Undo != nil {
			if undoSize > 0 {
				nextFlashTotal += undoSize
			} else if diskIndex.Undo.File != "" {
				if st, serr := os.Stat(a.adSlotPath(diskIndex.Undo.File)); serr == nil {
					nextFlashTotal += st.Size()
				} else {
					nextFlashTotal += diskIndex.Undo.Bytes
				}
			}
		}
		flashBudget := a.adblockFlashBudget()
		if !isRemove && nextFlashTotal > flashBudget {
			return fmt.Errorf("过滤缓存与撤销版本合计超过 %d MiB 上限，请精简列表", flashBudget>>20)
		}

		adDir := a.adDir()
		path := a.feedPath("adblock")
		// The caller holds feedMu. Serialize only the final space check,
		// writes and cleanup with plugin and update transactions. Release
		// before publishing the new DNS rules and feed metadata.
		a.pluginHost.mu.Lock()
		defer a.pluginHost.mu.Unlock()
		defer removeStage()
		free, err := a.flashFree(filepath.Dir(path))
		floor := max(5<<20, a.store.Get().Plugins.FlashFloorBytes)
		if isRemove {
			floor = config.DefaultFlashFloorBytes
		}
		var newSlotBytes int64
		if !isRemove && stagedPath != "" {
			if st, serr := os.Stat(stagedPath); serr == nil {
				newSlotBytes = st.Size()
			} else {
				newSlotBytes = s.Bytes
			}
		}
		// Compute TRUE PEAK flash allocation BEFORE writing anything to flash:
		// - newSlotBytes: new versioned slot file written via temp+rename while old slot remains intact
		// - undoCopyBytes: 0 when same-fs hardlink from adDir is attempted first (re-checked before copy fallback),
		//   or undoSize when cross-device (tmpfs runtimeFile) or inline Packed bytes require copying
		// - indexBytes: atomic temp file for adblock-feed.json while old index remains intact
		// - adFlashMetaMargin: 64 KiB JFFS2 metadata/GC margin
		canHardlinkUndo := !undo && next.Undo != nil && undoSrcPath != "" &&
			adDir != "" && filepath.Clean(filepath.Dir(undoSrcPath)) == filepath.Clean(adDir)
		var undoCopyBytes int64
		if !undo && next.Undo != nil && !canHardlinkUndo {
			undoCopyBytes = undoSize
		}
		indexBytes := int64(len(data))
		basePeak := newSlotBytes + undoCopyBytes + indexBytes + adFlashMetaMargin
		if err != nil || free < floor || free-basePeak < floor {
			return errors.New("闪存空间不足")
		}

		if err := os.MkdirAll(adDir, 0o700); err != nil {
			return errors.New("过滤列表保存失败")
		}

		// 1. Preserve previous slot as undo.gz using zero-copy hardlink+rename on
		//    the same filesystem first, falling back to atomicCopyFile only if
		//    hardlink fails and the copy peak still respects the flash floor.
		undoPath := filepath.Join(adDir, adUndoFileName)
		var undoBakPath string
		hadPriorUndo := false
		undoModified := false
		restoreUndo := func() {
			if !undoModified {
				if undoBakPath != "" {
					_ = os.Remove(undoBakPath)
				}
				return
			}
			if undoBakPath != "" {
				_ = os.Rename(undoBakPath, undoPath)
				fsyncDir(adDir)
			} else if !hadPriorUndo {
				_ = os.Remove(undoPath)
			}
		}
		if !undo && next.Undo != nil && (undoSrcPath != "" || len(undoSrcPacked) > 0) {
			if _, serr := os.Lstat(undoPath); serr == nil {
				hadPriorUndo = true
				bakCandidate := filepath.Join(adDir, fmt.Sprintf(".undo-bak-%d.gz", time.Now().UnixNano()))
				if lerr := linkFileAtomic(undoPath, bakCandidate); lerr == nil {
					undoBakPath = bakCandidate
				}
			}
			if undoSrcPath != "" {
				if canHardlinkUndo {
					if lerr := linkFileAtomic(undoSrcPath, undoPath); lerr != nil {
						// Hardlink unavailable: check peak WITH undo copy bytes before copying.
						if free < floor || free-(basePeak+undoSize) < floor {
							restoreUndo()
							return errors.New("闪存空间不足")
						}
						if _, cerr := atomicCopyFile(undoSrcPath, undoPath, flashBudget); cerr != nil {
							restoreUndo()
							return errors.New("过滤列表保存失败")
						}
					}
					undoModified = true
				} else {
					if _, cerr := atomicCopyFile(undoSrcPath, undoPath, flashBudget); cerr != nil {
						restoreUndo()
						return errors.New("过滤列表保存失败")
					}
					undoModified = true
				}
			} else if len(undoSrcPacked) > 0 {
				if werr := util.AtomicWriteFile(undoPath, undoSrcPacked, 0o600); werr != nil {
					restoreUndo()
					return errors.New("过滤列表保存失败")
				}
				undoModified = true
			}
		}

		// 2. Write new slot to a versioned/generation filename so the previous slot
		//    stays untouched until AFTER adblock-feed.json commits atomically.
		var newSlotPath string
		if !isRemove && stagedPath != "" && newSlotFile != "" {
			newSlotPath = filepath.Join(adDir, newSlotFile)
			if filepath.Clean(filepath.Dir(stagedPath)) == filepath.Clean(adDir) {
				if err := os.Chmod(stagedPath, 0o600); err != nil {
					restoreUndo()
					return errors.New("过滤列表保存失败")
				}
				if err := os.Rename(stagedPath, newSlotPath); err != nil {
					restoreUndo()
					return errors.New("过滤列表保存失败")
				}
				fsyncDir(adDir)
				cleanupStage = false
			} else {
				if _, err := atomicCopyFile(stagedPath, newSlotPath, flashBudget); err != nil {
					restoreUndo()
					return errors.New("过滤列表保存失败")
				}
			}
		}

		// 3. Atomically commit v2 index. On failure, clean up the newly written slot
		//    and restore any previous undo.gz so the old index remains intact.
		if err := writeAdIndexFile(path, data, 0o600); err != nil {
			if newSlotPath != "" {
				_ = os.Remove(newSlotPath)
			}
			restoreUndo()
			return errors.New("过滤列表保存失败")
		}

		// 4. Clean up superseded old slot / backup link / consumed undo / stale tmpfs copy
		//    ONLY after index commit succeeds.
		if undoBakPath != "" {
			_ = os.Remove(undoBakPath)
		}
		if oldSlotFile != "" && oldSlotFile != newSlotFile {
			_ = os.Remove(a.adSlotPath(oldSlotFile))
		} else if isRemove {
			_ = os.Remove(filepath.Join(adDir, adSlotFileName(i)))
		}
		if rtDir := a.adRuntimeDir(); rtDir != "" && (isRemove || stagedPath != "") {
			_ = os.Remove(filepath.Join(rtDir, adSlotFileName(i)))
		}
		if next.Undo == nil {
			_ = os.Remove(undoPath)
		}
		return nil
	}
	if save {
		if err := persist(); err != nil {
			return err
		}
	}

	a.adsMetaMu.Lock()
	a.ads = next
	a.adsMetaMu.Unlock()
	a.activateAds(rules, i)
	a.reclaimCompactMemory()
	return nil
}

func (a *App) setAdProgress(msg string) {
	a.adsMetaMu.Lock()
	a.adProgress = msg
	a.adsMetaMu.Unlock()
}

// commitAdBatch atomically persists multiple new adblock slots with a SINGLE
// streaming merge and DNS swap (used by install_batch / one-click bundles).
func (a *App) commitAdBatch(staged map[int]*snapshot) error {
	if len(staged) == 0 {
		return nil
	}
	defer a.setAdProgress("")
	a.ensureAdLists()
	cfg := a.store.Get()
	refreshHours := cfg.Adblock.EffectiveRefreshHours()
	nowStr := time.Now().UTC().Format(time.RFC3339)

	stageDir := a.adStageDir()
	stagedFiles := make(map[int]string, len(staged))
	var ownedFiles []string
	removeStages := func() {
		for _, p := range ownedFiles {
			_ = os.Remove(p)
		}
		ownedFiles = nil
	}
	defer removeStages()

	overrides := make(map[int]*snapshot, len(staged))
	next := adStore{
		Version: 2,
		Lists:   slices.Clone(a.ads.Lists),
		Slot:    0,
		Undo:    nil,
	}

	oldSlotFiles := make(map[int]string, len(staged))
	newSlotFiles := make(map[int]string, len(staged))
	for i, cand := range staged {
		oldSlotFiles[i] = a.ads.Lists[i].File
		s := *cand
		s.Status.Preview = ""
		s.Status.Added = 0
		s.Status.Removed = 0
		s.Status.Merged = 0
		s.Status.Updated = nowStr
		if s.URL != "" {
			s.Status.Online = true
			s.Status.Hours = refreshHours
		}
		// Reuse already-staged sorted-rev .gz files directly instead of copying
		// them a second time before merging and copying to flash.
		reused := false
		if s.runtimeFile != "" && s.Normalized && s.SortedRev && s.rules == nil && s.Text == "" {
			if st, serr := os.Stat(s.runtimeFile); serr == nil && st.Mode().IsRegular() {
				stagedFiles[i] = s.runtimeFile
				s.Bytes = st.Size()
				s.Packed = nil
				reused = true
			}
		}
		if !reused {
			if stageDir != "" {
				p := filepath.Join(stageDir, fmt.Sprintf(".batch-slot-%d-%d.gz", i, time.Now().UnixNano()))
				size, err := a.stageAdSnapshot(&s, p)
				if err != nil {
					return err
				}
				ownedFiles = append(ownedFiles, p)
				stagedFiles[i] = p
				s.runtimeFile = p
				s.Bytes = size
			} else if err := packAdWithLimit(&s, a.adblockMaxRules()); err != nil {
				return err
			}
		}
		overrides[i] = &s

		diskSlot := s
		newName := adNextSlotFileName(i, oldSlotFiles[i])
		newSlotFiles[i] = newName
		diskSlot.File = newName
		diskSlot.runtimeFile = ""
		diskSlot.Packed = nil
		diskSlot.Text = ""
		diskSlot.rules = nil
		next.Lists[i] = diskSlot
	}

	// Single combined merge check BEFORE writing any flash files.
	a.setAdProgress("正在去重合并规则…")
	rules, err := a.mergeAdsMulti(overrides)
	if err != nil {
		return err
	}

	diskIndex := adStore{
		Version: 2,
		Lists:   make([]snapshot, server.MaxAdLists),
		Slot:    0,
		Undo:    nil,
	}
	var nextFlashTotal int64
	var batchNewBytes int64
	for idx, item := range next.Lists {
		item.Packed = nil
		item.Text = ""
		item.rules = nil
		item.runtimeFile = ""
		diskIndex.Lists[idx] = item
		if item.File != "" {
			if _, isNew := staged[idx]; isNew {
				nextFlashTotal += item.Bytes
				batchNewBytes += item.Bytes
			} else if st, serr := os.Stat(a.adSlotPath(item.File)); serr == nil {
				nextFlashTotal += st.Size()
			} else {
				nextFlashTotal += item.Bytes
			}
		}
	}
	data, err := json.Marshal(diskIndex)
	if err != nil {
		return err
	}
	nextFlashTotal += int64(len(data))
	flashBudget := a.adblockFlashBudget()
	if nextFlashTotal > flashBudget {
		return fmt.Errorf("过滤缓存合计超过 %d MiB 上限，请减少所选列表", flashBudget>>20)
	}
	path := a.feedPath("adblock")
	a.setAdProgress("正在写入闪存缓存…")
	persist := func() error {
		// Same feedMu -> pluginHost.mu order as single-slot persistence.
		a.pluginHost.mu.Lock()
		defer a.pluginHost.mu.Unlock()
		defer removeStages()
		free, err := a.flashFree(filepath.Dir(path))
		floor := max(5<<20, cfg.Plugins.FlashFloorBytes)
		peakNeed := batchNewBytes + int64(len(data)) + adFlashMetaMargin
		if err != nil || free < floor || free-peakNeed < floor {
			return errors.New("闪存空间不足")
		}

		adDir := a.adDir()
		if err := os.MkdirAll(adDir, 0o700); err != nil {
			return errors.New("过滤列表保存失败")
		}
		written := make([]string, 0, len(stagedFiles))
		for i, sp := range stagedFiles {
			dst := filepath.Join(adDir, newSlotFiles[i])
			if _, err := atomicCopyFile(sp, dst, flashBudget); err != nil {
				for _, w := range written {
					_ = os.Remove(w)
				}
				return errors.New("过滤列表保存失败")
			}
			written = append(written, dst)
		}
		if err := writeAdIndexFile(path, data, 0o600); err != nil {
			for _, w := range written {
				_ = os.Remove(w)
			}
			return errors.New("过滤列表保存失败")
		}
		for i, oldName := range oldSlotFiles {
			if oldName != "" && oldName != newSlotFiles[i] {
				_ = os.Remove(a.adSlotPath(oldName))
			}
		}
		if rtDir := a.adRuntimeDir(); rtDir != "" {
			for i := range stagedFiles {
				_ = os.Remove(filepath.Join(rtDir, adSlotFileName(i)))
			}
		}
		_ = os.Remove(filepath.Join(adDir, adUndoFileName))
		return nil
	}
	if err := persist(); err != nil {
		return err
	}

	a.adsMetaMu.Lock()
	a.ads = next
	a.adsMetaMu.Unlock()
	a.activateAds(rules, -1)
	a.dns.ClearCache()
	a.reclaimCompactMemory()
	return nil
}

// AdFeedMeta implements server.Backend.
func (a *App) AdFeedMeta() server.AdFeedMeta {
	cfg := a.store.Get()
	autoRefresh := cfg.Adblock.AutoRefreshEnabled()
	refreshHours := cfg.Adblock.EffectiveRefreshHours()

	a.adsMetaMu.RLock()
	mergedBlock := a.lastAdBlock
	mergedAllow := a.lastAdAllow
	flashUsed := a.adFlashUsedBytesLocked()
	progress := a.adProgress
	a.adsMetaMu.RUnlock()

	var earliest time.Time
	if autoRefresh {
		for _, kind := range server.AdKinds {
			f := a.feedByKind(kind)
			if f == nil {
				continue
			}
			f.statusMu.RLock()
			if f.url != "" && !f.status.Disabled && !f.next.IsZero() {
				if earliest.IsZero() || f.next.Before(earliest) {
					earliest = f.next
				}
			}
			f.statusMu.RUnlock()
		}
	}
	nextStr := ""
	if !earliest.IsZero() {
		nextStr = earliest.UTC().Format(time.RFC3339)
	}

	var pluginFree int64
	if free, err := a.flashFree(filepath.Dir(a.store.Path())); err == nil && free > 0 {
		pluginFree = free
	}
	return server.AdFeedMeta{
		AutoRefresh:      autoRefresh,
		RefreshHours:     refreshHours,
		NextRefresh:      nextStr,
		MaxLists:         server.MaxAdLists,
		MaxRules:         a.adblockMaxRules(),
		MaxListBytes:     adFeedLimit,
		MergedRules:      mergedBlock + mergedAllow,
		MergedBlock:      mergedBlock,
		MergedAllow:      mergedAllow,
		FlashUsedBytes:   flashUsed,
		FlashBudgetBytes: a.adblockFlashBudget(),
		PluginFreeBytes:  pluginFree,
		PluginFloorBytes: cfg.Plugins.FlashFloorBytes,
		Busy:             progress != "",
		Progress:         progress,
		Bundles:          server.AdBundlesForBudget(a.adblockMaxRules(), a.compactTier()),
	}
}
