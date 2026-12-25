package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode/utf8"
)

const (
	slotMaxPackage    = 4 << 20  // 4 MiB upload cap for Lite
	slotMaxExpanded   = 8 << 20  // 8 MiB extracted cap for Lite
	slotMaxRunScript  = 32 << 10 // 32 KiB inline run script cap
	slotMaxStopScript = 16 << 10 // 16 KiB inline stop script cap
	slotMaxConfig     = 64 << 10 // 64 KiB plain-text config cap
	slotLogCap        = 16 << 10
	slotPubPrefix     = "rpkg-v1-public "
	slotSignDomain    = "rpkg-v1\n"
)

var (
	slotDirs       = [...]string{"pkg", "pkg.prev", "pkg.next"}
	errSlotFormat  = errors.New("插件包格式、架构或签名校验未通过")
	errSlotSpace   = errors.New("闪存剩余空间不足（需保留 ≥ 2.50 MiB 安全底线）")
	errSlotGuard   = errors.New("单槽宿主已暂停或未就绪")
	errSlotMissing = errors.New("当前单槽未安装插件")
	errSlotStore   = errors.New("配置或单槽记录异常")
)

type slotMeta struct {
	id, name, version, arch, kind, entry, restart string
	stopScript, configFile                        string
	args                                          []string
	memMB                                         int
	sigStatus, publisher, pkgSHA                  string
	prevID, prevVersion                           string
	dir                                           string
	previous                                      *slotMeta
	autostart                                     bool
}

type slotLogRing struct {
	mu  sync.Mutex
	buf []byte
}

func (l *slotLogRing) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	n := len(p)
	if n >= slotLogCap {
		l.buf = append(l.buf[:0], p[n-slotLogCap:]...)
		return n, nil
	}
	if len(l.buf)+n > slotLogCap {
		drop := len(l.buf) + n - slotLogCap
		l.buf = append(l.buf[:0], l.buf[drop:]...)
	}
	l.buf = append(l.buf, p...)
	return n, nil
}

func (l *slotLogRing) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return string(l.buf)
}

type slotProc struct {
	pid     int
	proc    *os.Process
	started time.Time
	done    chan error
	exited  bool
	exitErr error
	mu      sync.Mutex
}

func (p *slotProc) alive() bool {
	if p == nil {
		return false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return !p.exited
}

func (p *slotProc) stop() {
	if p == nil || !p.alive() {
		return
	}
	slotKillGroup(p.pid, syscall.SIGTERM)
	t := time.NewTimer(4 * time.Second)
	defer t.Stop()
	select {
	case <-p.done:
		return
	case <-t.C:
	}
	slotKillGroup(p.pid, syscall.SIGKILL)
	t2 := time.NewTimer(2 * time.Second)
	defer t2.Stop()
	select {
	case <-p.done:
	case <-t2.C:
	}
}

type slotHost struct {
	sync.Mutex
	upload   sync.Mutex
	root     string
	tmp      string
	guard    func() bool
	meta     *slotMeta
	schema   []byte
	values   map[string]jVal
	proc     *slotProc
	logs     slotLogRing
	state    string // stopped | running | backoff | failed
	lastErr  string
	crashes  []time.Time
	retryAt  time.Time
	etag     string
	hostArch string // test override; empty defaults to runtime.GOARCH
	broken   bool
	disabled bool
}

func slotNativeArchFor(goarch string) string {
	if goarch == "" {
		goarch = runtime.GOARCH
	}
	if goarch == "arm64" {
		return "arm64"
	}
	return "armv5"
}

func normalizeSlotArch(raw, goarch string) (string, error) {
	want := slotNativeArchFor(goarch)
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "any", "all", "noarch":
		return "any", nil
	case "arm64", "aarch64", "linux-arm64":
		if want == "arm64" {
			return "arm64", nil
		}
	case "armv5", "arm5", "arm", "linux-armv5-soft":
		if want == "armv5" {
			return "armv5", nil
		}
	}
	return "", errors.New("Lite 单槽仅支持 " + want + " 或 any 插件包")
}

func slotNonce() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

func slotHex(s string, n int) bool {
	if len(s) != n {
		return false
	}
	for _, c := range s {
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func slotValidID(s string) bool {
	if len(s) < 2 || len(s) > 32 {
		return false
	}
	for i, c := range s {
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || (i > 0 && c == '-') {
			continue
		}
		return false
	}
	return true
}

func slotSafePath(p string) (string, bool) {
	if p == "" || strings.ContainsRune(p, 0) || strings.Contains(p, "\\") || strings.HasPrefix(p, "/") {
		return "", false
	}
	clean := filepath.ToSlash(filepath.Clean(p))
	if clean == "." || clean == ".." || strings.HasPrefix(clean, "../") || strings.HasPrefix(clean, "/") {
		return "", false
	}
	return clean, true
}

func normalizeCRLF(s string) string {
	return strings.ReplaceAll(s, "\r\n", "\n")
}

func normalizeShellCRLF(rel string, data []byte) []byte {
	if bytes.HasPrefix(data, []byte("#!")) || strings.HasSuffix(strings.ToLower(rel), ".sh") {
		return bytes.ReplaceAll(data, []byte("\r\n"), []byte("\n"))
	}
	return data
}

func ensureShebang(s string) string {
	if strings.HasPrefix(s, "#!") {
		return s
	}
	return "#!/bin/sh\n" + s
}

func isJSONConfigFile(name string) bool {
	return name == "" || strings.HasSuffix(strings.ToLower(name), ".json")
}

func readEditableScript(path string, maxBytes int) (string, bool) {
	fi, err := os.Stat(path)
	if err != nil || fi.IsDir() || fi.Size() > int64(maxBytes) {
		return "", false
	}
	b, err := os.ReadFile(path)
	if err != nil || len(b) > maxBytes {
		return "", false
	}
	if !bytes.HasPrefix(b, []byte("#!")) || bytes.IndexByte(b, 0) >= 0 || !utf8.Valid(b) {
		return "", false
	}
	return string(b), true
}

func (h *slotHost) cfgFileName() string {
	if h.meta != nil && h.meta.configFile != "" {
		if clean, ok := slotSafePath(h.meta.configFile); ok {
			return clean
		}
	}
	return "main.json"
}

func (h *slotHost) metaPath() string { return filepath.Join(h.root, "slot.json") }
func (h *slotHost) pkgDir() string {
	if h.meta != nil && h.meta.dir != "" {
		return filepath.Join(h.root, h.meta.dir)
	}
	return filepath.Join(h.root, "pkg")
}
func (h *slotHost) prevDir() string {
	if h.meta != nil && h.meta.previous != nil {
		return filepath.Join(h.root, h.meta.previous.dir)
	}
	return filepath.Join(h.root, "pkg.prev")
}
func (h *slotHost) cfgDir() string  { return filepath.Join(h.root, "config") }
func (h *slotHost) dataDir() string { return filepath.Join(h.root, "data") }
func (h *slotHost) valuesPath() string {
	return filepath.Join(h.root, "config", filepath.FromSlash(h.cfgFileName()))
}
func (h *slotHost) runtimeDir() string { return filepath.Join(h.tmp, "run") }

func (h *slotHost) ready() bool {
	return !h.broken && !h.disabled && (h.guard == nil || h.guard())
}

func (a *App) startSlotHost() {
	h := &a.slot
	a.wg.Add(1)
	go func() {
		defer a.wg.Done()
		h.Lock()
		h.root = filepath.Join(a.dataDir, "rpkg-v1")
		h.tmp = filepath.Join(a.runDir, "rpkg-v1")
		h.etag = slotNonce()
		h.state = "stopped"
		h.guard = func() bool {
			_, err := os.Lstat(a.configPath + ".plugins-disabled")
			return os.IsNotExist(err) && !a.isStopping()
		}
		_, err := os.Lstat(a.configPath + ".plugins-disabled")
		h.disabled = !os.IsNotExist(err)
		if err := h.loadLocked(); err != nil {
			h.broken = true
			h.lastErr = "单槽记录读取失败，已保留原件"
		}
		if h.ready() && h.meta != nil && h.meta.autostart {
			_ = h.startLocked()
		}
		h.Unlock()

		tick := time.NewTicker(2 * time.Second)
		defer tick.Stop()
		for {
			select {
			case <-a.stopCh:
				h.Lock()
				h.stopLocked()
				h.Unlock()
				return
			case <-tick.C:
				if h.TryLock() {
					h.tickLocked()
					h.Unlock()
				}
			}
		}
	}()
}

func (h *slotHost) loadLocked() error {
	raw, err := os.ReadFile(h.metaPath())
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	obj, err := parseJSONObject(raw)
	if err != nil {
		return err
	}
	m, err := parseSlotMeta(obj)
	if err != nil {
		return err
	}
	if prev, ok := obj["previous"]; ok {
		m.previous, err = parseSlotMeta(prev.o)
		if err != nil || m.previous.dir == m.dir || m.previous.id != m.prevID || m.previous.version != m.prevVersion {
			return errSlotStore
		}
	}
	h.setMetaLocked(m)
	return nil
}

func parseSlotMeta(obj map[string]jVal) (*slotMeta, error) {
	id, _, _ := jStr(obj, "id")
	if !slotValidID(id) {
		return nil, errSlotFormat
	}
	m := &slotMeta{id: id, configFile: "main.json"}
	dir, present, err := jStr(obj, "package_dir")
	if err != nil {
		return nil, errSlotFormat
	}
	if !present {
		dir = "pkg"
	}
	if !slices.Contains(slotDirs[:], dir) {
		return nil, errSlotFormat
	}
	m.dir = dir
	m.name, _, _ = jStr(obj, "name")
	m.version, _, _ = jStr(obj, "version")
	m.arch, _, _ = jStr(obj, "arch")
	m.kind, _, _ = jStr(obj, "kind")
	entry, _, _ := jStr(obj, "entry")
	clean, ok := slotSafePath(entry)
	if !ok {
		return nil, errSlotFormat
	}
	m.entry = clean
	if st, ok, _ := jStr(obj, "stop"); ok && st != "" {
		cleanStop, ok := slotSafePath(st)
		if !ok {
			return nil, errSlotFormat
		}
		m.stopScript = cleanStop
	}
	if cf, ok, _ := jStr(obj, "config_file"); ok && cf != "" {
		cleanCF, ok := slotSafePath(cf)
		if !ok {
			return nil, errSlotFormat
		}
		m.configFile = cleanCF
	}
	m.restart, m.args, m.memMB = slotRunFields(obj)
	m.sigStatus, _, _ = jStr(obj, "signature_status")
	m.publisher, _, _ = jStr(obj, "publisher")
	m.pkgSHA, _, _ = jStr(obj, "package_sha256")
	m.prevID, _, _ = jStr(obj, "previous_id")
	m.prevVersion, _, _ = jStr(obj, "previous_version")
	m.autostart, _, _ = jBool(obj, "autostart")
	return m, nil
}

func (h *slotHost) setMetaLocked(m *slotMeta) {
	h.values = nil
	h.meta = m
	h.schema, _ = os.ReadFile(filepath.Join(h.pkgDir(), "ui-schema.json"))
	if isJSONConfigFile(m.configFile) {
		if vb, err := os.ReadFile(h.valuesPath()); err == nil {
			h.values, _ = parseJSONObject(vb)
		}
	}
}

func (m *slotMeta) writeJSON(j *jsonW) {
	j.o()
	j.sv("id", m.id)
	j.sv("name", m.name)
	j.sv("version", m.version)
	j.sv("arch", m.arch)
	j.sv("kind", m.kind)
	j.sv("entry", m.entry)
	j.sv("stop", m.stopScript)
	j.sv("config_file", m.configFile)
	j.sv("restart", m.restart)
	j.iv("memory_mb", int64(m.memMB))
	j.sv("signature_status", m.sigStatus)
	j.sv("publisher", m.publisher)
	j.sv("package_sha256", m.pkgSHA)
	j.sv("previous_id", m.prevID)
	j.sv("previous_version", m.prevVersion)
	j.bv("autostart", m.autostart)
	j.sl("args", m.args)
	j.sv("package_dir", m.dir)
	if m.previous != nil {
		j.k("previous")
		m.previous.writeJSON(j)
	}
	j.e()
}

func (h *slotHost) saveLocked() error {
	if h.meta == nil {
		_ = os.Remove(h.metaPath())
		return nil
	}
	return h.writeMetaLocked(h.meta)
}

func (h *slotHost) writeMetaLocked(m *slotMeta) error {
	var j jsonW
	m.writeJSON(&j)
	data := j.b.Bytes()
	if _, err := parseJSONObject(data); err != nil {
		return errSlotStore
	}
	if err := checkFlashFloor(h.root, int64(len(data))+4096); err != nil {
		return errSlotSpace
	}
	return writeFileAtomicChecked(h.metaPath(), ".slot.tmp.", data, func() error {
		if err := checkFlashFloor(h.root, 4096); err != nil {
			return errSlotSpace
		}
		return nil
	})
}

// slot.json selects the active and rollback directories in one rename.
// Prepare the new version under an unused name, leaving both intact until commit.
func (h *slotHost) publishLocked(stage string, next *slotMeta, cfgRaw string, hasCfg bool) error {
	defer os.RemoveAll(stage)
	if h.meta != nil {
		prev := *h.meta
		prev.prevID, prev.prevVersion, prev.previous = "", "", nil
		next.previous = &prev
		next.prevID, next.prevVersion = prev.id, prev.version
	}
	for _, name := range slotDirs {
		path := filepath.Join(h.root, name)
		if h.meta == nil || (path != h.pkgDir() && (h.meta.prevVersion == "" || path != h.prevDir())) {
			next.dir = name
			break
		}
	}
	if next.dir == "" {
		return errSlotStore
	}
	dst := filepath.Join(h.root, next.dir)
	if err := checkFlashFloor(h.root, int64(len(cfgRaw))+8192); err != nil {
		return errSlotSpace
	}
	if err := os.RemoveAll(dst); err != nil {
		return err
	}
	if err := os.Rename(stage, dst); err != nil {
		return err
	}
	defer func() {
		if !h.broken && (h.meta == nil || h.meta.dir != next.dir) {
			_ = os.RemoveAll(dst)
		}
	}()
	if err := os.MkdirAll(h.dataDir(), 0o755); err != nil {
		return err
	}
	h.stopLocked()
	vp := filepath.Join(h.cfgDir(), filepath.FromSlash(next.configFile))
	if _, err := os.Stat(vp); hasCfg || os.IsNotExist(err) {
		if isJSONConfigFile(next.configFile) && strings.TrimSpace(cfgRaw) == "" {
			cfgRaw = "{}\n"
		}
		if err := writeFileAtomicChecked(vp, ".cfg.tmp.", []byte(cfgRaw), func() error {
			return checkFlashFloor(h.root, 4096)
		}); err != nil {
			return err
		}
	}
	return h.activateLocked(next)
}

func (h *slotHost) activateLocked(next *slotMeta) error {
	if err := h.writeMetaLocked(next); err != nil {
		// Directory fsync may fail after rename. Re-read the commit before
		// allowing cleanup to remove any newly selected package.
		if loadErr := h.loadLocked(); loadErr != nil {
			h.broken = true
			return errors.Join(err, loadErr)
		}
		return err
	}
	h.setMetaLocked(next)
	h.crashes = nil
	h.lastErr = ""
	h.etag = slotNonce()
	for _, name := range slotDirs {
		if name != next.dir && (next.previous == nil || name != next.previous.dir) {
			_ = os.RemoveAll(filepath.Join(h.root, name))
		}
	}
	return nil
}

func parseLiteTar(raw []byte) (map[string][]byte, error) {
	data := raw
	if len(data) >= 2 && data[0] == 0x1f && data[1] == 0x8b {
		var err error
		data, err = gunzipBytes(data, slotMaxExpanded)
		if err != nil {
			return nil, errSlotFormat
		}
	}
	files := map[string][]byte{}
	var total int64
	off := 0
	for off+512 <= len(data) {
		hdr := data[off : off+512]
		off += 512
		allZero := true
		for _, b := range hdr {
			if b != 0 {
				allZero = false
				break
			}
		}
		if allZero {
			break
		}
		name := strings.TrimRight(string(hdr[0:100]), "\x00")
		prefix := strings.TrimRight(string(hdr[345:500]), "\x00")
		if prefix != "" {
			name = prefix + "/" + name
		}
		sizeStr := strings.Trim(string(hdr[124:136]), "\x00 ")
		size, err := strconv.ParseInt(sizeStr, 8, 64)
		if err != nil || size < 0 || int64(off)+size > int64(len(data)) {
			return nil, errSlotFormat
		}
		typeflag := hdr[156]
		padded := int((size + 511) &^ 511)
		if typeflag == '0' || typeflag == 0 {
			clean, ok := slotSafePath(name)
			if !ok {
				return nil, errSlotFormat
			}
			total += size
			if total > slotMaxExpanded {
				return nil, errSlotFormat
			}
			cp := make([]byte, size)
			copy(cp, data[off:off+int(size)])
			files[clean] = cp
		}
		off += padded
	}
	if len(files) == 0 {
		return nil, errSlotFormat
	}
	return files, nil
}

func parseLitePubKey(raw string) (ed25519.PublicKey, error) {
	s := strings.TrimSpace(raw)
	if rest, ok := strings.CutPrefix(s, slotPubPrefix); ok {
		s = strings.TrimSpace(rest)
	}
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != ed25519.PublicKeySize {
		return nil, errSlotFormat
	}
	return ed25519.PublicKey(b), nil
}

func decompressLiteXZ(xzPath, outPath string) error {
	dec := findBin("xzcat")
	args := []string{dec, xzPath}
	if !filepath.IsAbs(dec) {
		dec = findBin("xz")
		if !filepath.IsAbs(dec) {
			return errors.New("缺少 xz 解压工具")
		}
		args = []string{dec, "-dc", xzPath}
	}
	dir := filepath.Dir(outPath)
	free, err := statFreeBytesFn(dir)
	limit := min(int64(slotMaxExpanded), free-FlashFloorBytes-64*1024)
	if err != nil || limit <= 0 {
		return errSlotSpace
	}
	pr, pw, err := os.Pipe()
	if err != nil {
		return err
	}
	defer pr.Close()
	defer pw.Close()
	out, err := os.OpenFile(outPath, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0755)
	if err != nil {
		return err
	}
	p, err := os.StartProcess(dec, args, &os.ProcAttr{Files: []*os.File{nil, pw, nil}})
	pw.Close()
	if err != nil {
		out.Close()
		os.Remove(outPath)
		return err
	}
	n, copyErr := io.Copy(out, io.LimitReader(pr, limit+1))
	pr.Close()
	closeErr := out.Close()
	if copyErr != nil || n > limit {
		_ = p.Kill()
	}
	st, err := p.Wait()
	if n > limit || checkFlashFloor(dir, 64*1024) != nil {
		os.Remove(outPath)
		return errSlotSpace
	}
	if copyErr != nil || closeErr != nil || err != nil || !st.Success() {
		os.Remove(outPath)
		return errors.New("xz 解压失败")
	}
	return nil
}

func rejectLiteUnsupportedV11(obj map[string]jVal, kind string) error {
	if kind == "runtime" {
		return errors.New("Lite 单槽宿主不支持共享运行时包 (kind=runtime)")
	}
	if rp, ok := obj["requires_pkg"]; ok && rp.t != 'n' {
		if rp.t != 'o' {
			return errSlotFormat
		}
		optional, _, err := jBool(rp.o, "optional")
		if err != nil {
			return errSlotFormat
		}
		if !optional {
			return errors.New("Lite 单槽宿主不支持必需的共享运行时依赖 (requires_pkg)")
		}
	}
	if sched, ok, err := jStr(obj, "schedule"); err != nil {
		return errSlotFormat
	} else if ok && strings.TrimSpace(sched) != "" {
		return errors.New("Lite 单槽宿主不支持定时调度插件 (schedule)")
	}
	if mode, ok, err := jStr(obj, "entry_mode"); err != nil {
		return errSlotFormat
	} else if ok && strings.TrimSpace(mode) == "xz_runtime" {
		return errors.New("Lite 单槽宿主不支持运行期解压模式 (entry_mode=xz_runtime)")
	}
	if ui, ok := obj["web_ui"]; ok && ui.t != 'n' {
		if ui.t != 'o' {
			return errSlotFormat
		}
		unixSock, _, err1 := jBool(ui.o, "unix_socket")
		autoPort, _, err2 := jBool(ui.o, "auto_port")
		if err1 != nil || err2 != nil {
			return errSlotFormat
		}
		if unixSock || autoPort {
			return errors.New("Lite 单槽宿主不支持 Unix Socket 或动态分配 Web 端口")
		}
	}
	if netObj, ok := obj["network"]; ok && netObj.t != 'n' {
		if netObj.t != 'o' {
			return errSlotFormat
		}
		autoDNS, _, err1 := jBool(netObj.o, "auto_dns_port")
		autoTCP, _, err2 := jBool(netObj.o, "auto_redirect_tcp")
		autoUDP, _, err3 := jBool(netObj.o, "auto_redirect_udp")
		if err1 != nil || err2 != nil || err3 != nil {
			return errSlotFormat
		}
		if autoDNS || autoTCP || autoUDP {
			return errors.New("Lite 单槽宿主不支持自动分配 DNS 或透明转发端口")
		}
	}
	if reqObj, ok := obj["requires"]; ok && reqObj.t != 'n' {
		if reqObj.t != 'o' {
			return errSlotFormat
		}
		storage, _, err := jStr(reqObj.o, "storage")
		if err != nil {
			return errSlotFormat
		}
		if strings.TrimSpace(storage) == "usb_required" {
			return errors.New("Lite 单槽宿主不支持要求外接 USB 存储的插件 (usb_required)")
		}
	}
	return nil
}

func (h *slotHost) installLocked(pkgBytes []byte, pubHeader string) error {
	if !h.ready() {
		return errSlotGuard
	}
	if len(pkgBytes) == 0 || len(pkgBytes) > slotMaxPackage {
		return errSlotFormat
	}
	var pubKey ed25519.PublicKey
	if strings.TrimSpace(pubHeader) != "" {
		k, err := parseLitePubKey(pubHeader)
		if err != nil {
			return err
		}
		pubKey = k
	}
	files, err := parseLiteTar(pkgBytes)
	if err != nil {
		return err
	}
	mRaw, ok := files["manifest.json"]
	if !ok {
		return errSlotFormat
	}
	obj, err := parseJSONObject(mRaw)
	if err != nil {
		return errSlotFormat
	}
	id, _, _ := jStr(obj, "id")
	name, _, _ := jStr(obj, "name")
	ver, _, _ := jStr(obj, "version")
	arch, _, _ := jStr(obj, "arch")
	kind, _, _ := jStr(obj, "kind")
	entry, _, _ := jStr(obj, "entry")
	if kind == "" {
		kind = "service"
	}
	if err := rejectLiteUnsupportedV11(obj, kind); err != nil {
		return err
	}
	if !slotValidID(id) || strings.TrimSpace(name) == "" || strings.TrimSpace(ver) == "" {
		return errSlotFormat
	}
	archLow, err := normalizeSlotArch(arch, h.hostArch)
	if err != nil {
		return err
	}
	cleanEntry, ok := slotSafePath(entry)
	if !ok {
		return errSlotFormat
	}
	_, hasRaw := files[cleanEntry]
	_, hasXZ := files[cleanEntry+".xz"]
	if !hasRaw && !hasXZ {
		return errSlotFormat
	}
	var cleanStop string
	if stopRaw, ok, _ := jStr(obj, "stop"); ok && stopRaw != "" {
		cs, ok := slotSafePath(stopRaw)
		if !ok {
			return errSlotFormat
		}
		if _, exists := files[cs]; !exists {
			return errSlotFormat
		}
		cleanStop = cs
	}
	cfgFile := "main.json"
	if cfRaw, ok, _ := jStr(obj, "config_file"); ok && cfRaw != "" {
		ccf, ok := slotSafePath(cfRaw)
		if !ok {
			return errSlotFormat
		}
		cfgFile = ccf
	}

	if hashes, ok := obj["files"]; ok {
		if hashes.t != 'o' {
			return errSlotFormat
		}
		n := 0
		for path, data := range files {
			if path == "manifest.json" || path == "signature.sig" {
				continue
			}
			sum := sha256.Sum256(data)
			if hashes.o[path].s != hex.EncodeToString(sum[:]) {
				return errSlotFormat
			}
			n++
		}
		if n != len(hashes.o) {
			return errSlotFormat
		}
	}

	// Optional Ed25519 signature check.
	sigStatus := "unsigned"
	publisher, _, _ := jStr(obj, "publisher")
	if sig, hasSig := files["signature.sig"]; hasSig {
		if len(pubKey) == ed25519.PublicKeySize {
			msg := append([]byte(slotSignDomain), mRaw...)
			if len(sig) != ed25519.SignatureSize || !ed25519.Verify(pubKey, msg, sig) {
				return errors.New("Ed25519 签名校验失败")
			}
			sigStatus = "verified"
			sum := sha256.Sum256(pubKey)
			publisher = hex.EncodeToString(sum[:])
		} else {
			sigStatus = "signed_unverified"
		}
	} else if len(pubKey) > 0 {
		return errSlotFormat
	}

	var totalSize int64
	for _, b := range files {
		totalSize += int64(len(b))
	}
	if err := os.MkdirAll(h.root, 0o755); err != nil {
		return err
	}
	if err := checkFlashFloor(h.root, totalSize+64*1024); err != nil {
		return errSlotSpace
	}

	stage := filepath.Join(h.root, ".stage")
	_ = os.RemoveAll(stage)
	if err := os.MkdirAll(stage, 0o755); err != nil {
		return err
	}
	for rel, content := range files {
		dst := filepath.Join(stage, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
			_ = os.RemoveAll(stage)
			return err
		}
		mode := os.FileMode(0o644)
		if rel == cleanEntry || (cleanStop != "" && rel == cleanStop) || strings.HasPrefix(rel, "bin/") || strings.HasPrefix(rel, "scripts/") {
			mode = 0o755
		}
		content = normalizeShellCRLF(rel, content)
		if err := os.WriteFile(dst, content, mode); err != nil {
			_ = os.RemoveAll(stage)
			return err
		}
	}
	if !hasRaw && hasXZ {
		xzPath := filepath.Join(stage, filepath.FromSlash(cleanEntry+".xz"))
		rawPath := filepath.Join(stage, filepath.FromSlash(cleanEntry))
		if err := decompressLiteXZ(xzPath, rawPath); err != nil {
			_ = os.RemoveAll(stage)
			return err
		}
		_ = os.Remove(xzPath)
	}

	sum := sha256.Sum256(pkgBytes)
	restart, args, memMB := slotRunFields(obj)
	next := &slotMeta{
		id: id, name: name, version: ver, arch: archLow, kind: kind, entry: cleanEntry,
		stopScript: cleanStop, configFile: cfgFile,
		restart: restart, args: args, memMB: memMB,
		sigStatus: sigStatus, publisher: publisher, pkgSHA: hex.EncodeToString(sum[:]),
	}
	return h.publishLocked(stage, next, "", false)
}

func (h *slotHost) installScriptLocked(body []byte) error {
	if !h.ready() {
		return errSlotGuard
	}
	obj, err := parseJSONObject(body)
	if err != nil {
		return errors.New("脚本参数 JSON 格式无效")
	}
	id, _, err := jStr(obj, "id")
	if err != nil {
		return err
	}
	id = strings.TrimSpace(id)
	if id == "" {
		id = "custom-script"
	}
	if !slotValidID(id) {
		return errors.New("脚本 ID 仅支持 2-32 位小写字母、数字和连字符")
	}
	name, _, err := jStr(obj, "name")
	if err != nil {
		return err
	}
	name = strings.TrimSpace(name)
	if name == "" {
		name = id
	}
	if len(name) > 128 {
		return errors.New("名称过长")
	}
	cfgFile, _, err := jStr(obj, "config_file")
	if err != nil {
		return err
	}
	cfgFile = strings.TrimSpace(cfgFile)
	if cfgFile == "" {
		cfgFile = "config.conf"
	}
	cleanCF, ok := slotSafePath(cfgFile)
	if !ok {
		return errors.New("配置文件路径无效")
	}
	runRaw, _, err := jStr(obj, "run_script")
	if err != nil {
		return err
	}
	runScript := normalizeCRLF(runRaw)
	if strings.TrimSpace(runScript) == "" {
		return errors.New("启动脚本 run_script 不能为空")
	}
	if strings.ContainsRune(runScript, 0) {
		return errors.New("启动脚本包含非法空字节")
	}
	runScript = ensureShebang(runScript)
	if len(runScript) > slotMaxRunScript {
		return errors.New("启动脚本不能超过 32 KiB")
	}
	stopRaw, _, err := jStr(obj, "stop_script")
	if err != nil {
		return err
	}
	stopScript := normalizeCRLF(stopRaw)
	stopRel := ""
	if strings.TrimSpace(stopScript) != "" {
		if strings.ContainsRune(stopScript, 0) {
			return errors.New("停止脚本包含非法空字节")
		}
		stopScript = ensureShebang(stopScript)
		if len(stopScript) > slotMaxStopScript {
			return errors.New("停止脚本不能超过 16 KiB")
		}
		stopRel = "bin/stop.sh"
	} else {
		stopScript = ""
	}
	cfgRaw, hasCfgRaw, err := jStr(obj, "config_raw")
	if err != nil {
		return err
	}
	if hasCfgRaw {
		cfgRaw = normalizeCRLF(cfgRaw)
		if len(cfgRaw) > slotMaxConfig {
			return errors.New("配置内容不能超过 64 KiB")
		}
		if isJSONConfigFile(cleanCF) && strings.TrimSpace(cfgRaw) != "" {
			if _, jerr := parseJSONObject([]byte(cfgRaw)); jerr != nil {
				return errors.New("config_raw 必须为合法 JSON 对象")
			}
		}
	}
	autostart, _, err := jBool(obj, "autostart")
	if err != nil {
		return err
	}

	version := "1.0.0"
	var mj jsonW
	mj.o()
	mj.iv("format", 1)
	mj.sv("id", id)
	mj.sv("name", name)
	mj.sv("version", version)
	mj.sv("arch", "any")
	mj.sv("kind", "service")
	mj.sv("entry", "bin/run.sh")
	if stopRel != "" {
		mj.sv("stop", stopRel)
	}
	mj.sv("config_file", cleanCF)
	mj.iv("memory_mb", 16)
	mj.e()
	manifestBytes := mj.b.Bytes()

	total := int64(len(manifestBytes) + len(runScript) + len(stopScript))
	if hasCfgRaw {
		total += int64(len(cfgRaw))
	}
	if err := os.MkdirAll(h.root, 0o755); err != nil {
		return err
	}
	if err := checkFlashFloor(h.root, total+64*1024); err != nil {
		return errSlotSpace
	}

	stage := filepath.Join(h.root, ".stage")
	_ = os.RemoveAll(stage)
	if err := os.MkdirAll(filepath.Join(stage, "bin"), 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(stage, "manifest.json"), manifestBytes, 0o644); err != nil {
		_ = os.RemoveAll(stage)
		return err
	}
	if err := os.WriteFile(filepath.Join(stage, "bin", "run.sh"), []byte(runScript), 0o755); err != nil {
		_ = os.RemoveAll(stage)
		return err
	}
	if stopRel != "" {
		if err := os.WriteFile(filepath.Join(stage, "bin", "stop.sh"), []byte(stopScript), 0o755); err != nil {
			_ = os.RemoveAll(stage)
			return err
		}
	}

	hasher := sha256.New()
	_, _ = hasher.Write(manifestBytes)
	_, _ = hasher.Write([]byte{0})
	_, _ = hasher.Write([]byte(runScript))
	_, _ = hasher.Write([]byte{0})
	_, _ = hasher.Write([]byte(stopScript))
	next := &slotMeta{
		id: id, name: name, version: version, arch: "any", kind: "service",
		entry: "bin/run.sh", stopScript: stopRel, configFile: cleanCF,
		restart: "on_failure", memMB: 16,
		sigStatus: "unsigned", pkgSHA: hex.EncodeToString(hasher.Sum(nil)),
		autostart: autostart,
	}
	return h.publishLocked(stage, next, cfgRaw, hasCfgRaw)
}

func (h *slotHost) pluginEnv() ([]string, map[string]string) {
	vars := map[string]string{
		"RPKG_ID":          h.meta.id,
		"RPKG_INSTANCE":    h.meta.id + "-" + slotNonce(),
		"RPKG_VERSION":     h.meta.version,
		"RPKG_PKG_DIR":     h.pkgDir(),
		"RPKG_CONFIG_DIR":  h.cfgDir(),
		"RPKG_DATA_DIR":    h.dataDir(),
		"RPKG_RUNTIME_DIR": h.runtimeDir(),
	}
	pathEnv := os.Getenv("PATH")
	if pathEnv == "" {
		pathEnv = "/usr/sbin:/usr/bin:/sbin:/bin"
	}
	env := []string{"PATH=" + pathEnv, "HOME=" + h.dataDir(), "TMPDIR=" + h.runtimeDir()}
	for k, v := range vars {
		env = append(env, k+"="+v)
	}
	return env, vars
}

func (h *slotHost) runStopHookLocked() {
	if h.meta == nil || h.meta.stopScript == "" {
		return
	}
	cleanStop, ok := slotSafePath(h.meta.stopScript)
	if !ok {
		return
	}
	script := filepath.Join(h.pkgDir(), filepath.FromSlash(cleanStop))
	if st, err := os.Stat(script); err != nil || st.IsDir() {
		return
	}
	_ = os.MkdirAll(h.cfgDir(), 0o755)
	_ = os.MkdirAll(h.dataDir(), 0o755)
	_ = os.MkdirAll(h.runtimeDir(), 0o755)
	env, _ := h.pluginEnv()
	pr, pw, err := os.Pipe()
	if err != nil {
		return
	}
	devNull, err := os.OpenFile(os.DevNull, os.O_RDONLY, 0)
	if err != nil {
		_ = pr.Close()
		_ = pw.Close()
		return
	}
	proc, err := os.StartProcess(script, []string{script}, &os.ProcAttr{
		Dir:   h.dataDir(),
		Env:   env,
		Files: []*os.File{devNull, pw, pw},
		Sys:   slotSysProcAttr(),
	})
	_ = devNull.Close()
	_ = pw.Close()
	if err != nil {
		_ = pr.Close()
		return
	}
	logDone := make(chan struct{})
	go func() {
		defer close(logDone)
		_, _ = io.Copy(&h.logs, pr)
		_ = pr.Close()
	}()
	var killMu sync.Mutex
	reaped := false
	timer := time.AfterFunc(5*time.Second, func() {
		killMu.Lock()
		if !reaped {
			slotKillGroup(proc.Pid, syscall.SIGKILL)
		}
		killMu.Unlock()
	})
	_, _ = proc.Wait()
	killMu.Lock()
	reaped = true
	killMu.Unlock()
	timer.Stop()
	select {
	case <-logDone:
	case <-time.After(200 * time.Millisecond):
		_ = pr.Close()
	}
}

func (h *slotHost) startLocked() error {
	if !h.ready() {
		return errSlotGuard
	}
	if h.meta == nil {
		return errSlotMissing
	}
	if h.proc != nil && h.proc.alive() {
		return nil
	}
	entry := filepath.Join(h.pkgDir(), filepath.FromSlash(h.meta.entry))
	if _, err := os.Stat(entry); err != nil {
		h.state = "failed"
		h.lastErr = "入口程序不存在"
		return errors.New(h.lastErr)
	}
	_ = os.MkdirAll(h.cfgDir(), 0o755)
	_ = os.MkdirAll(h.dataDir(), 0o755)
	_ = os.MkdirAll(h.runtimeDir(), 0o755)

	env, vars := h.pluginEnv()
	argv := []string{entry}
	for _, a := range h.meta.args {
		for k, v := range vars {
			a = strings.ReplaceAll(a, "${"+k+"}", v)
		}
		argv = append(argv, a)
	}
	pr, pw, err := os.Pipe()
	if err != nil {
		return err
	}
	devNull, err := os.OpenFile(os.DevNull, os.O_RDONLY, 0)
	if err != nil {
		_ = pr.Close()
		_ = pw.Close()
		return err
	}
	proc, err := os.StartProcess(entry, argv, &os.ProcAttr{
		Dir:   h.dataDir(),
		Env:   env,
		Files: []*os.File{devNull, pw, pw},
		Sys:   slotSysProcAttr(),
	})
	_ = devNull.Close()
	_ = pw.Close()
	if err != nil {
		_ = pr.Close()
		h.state = "failed"
		h.lastErr = "启动失败: " + err.Error()
		return err
	}
	go func() {
		_, _ = io.Copy(&h.logs, pr)
		_ = pr.Close()
	}()
	sp := &slotProc{pid: proc.Pid, proc: proc, started: time.Now(), done: make(chan error, 1)}
	go func() {
		st, waitErr := proc.Wait()
		if waitErr == nil && !st.Success() {
			waitErr = errors.New("exit " + strconv.Itoa(st.ExitCode()))
		}
		sp.mu.Lock()
		sp.exited = true
		sp.exitErr = waitErr
		sp.mu.Unlock()
		sp.done <- waitErr
		close(sp.done)
	}()
	h.proc = sp
	h.state = "running"
	h.lastErr = ""
	h.etag = slotNonce()
	select {
	case exitErr := <-sp.done:
		h.stopLocked()
		h.state = "failed"
		if exitErr != nil {
			h.lastErr = "进程启动后立即退出: " + exitErr.Error()
		} else {
			h.lastErr = "进程已退出"
		}
		return errors.New(h.lastErr)
	case <-time.After(300 * time.Millisecond):
	}
	return nil
}

func (h *slotHost) stopLocked() {
	if h.proc != nil {
		if !h.proc.alive() {
			slotKillGroup(h.proc.pid, syscall.SIGKILL)
		}
		h.proc.stop()
		h.proc = nil
	}
	h.runStopHookLocked()
	_ = os.RemoveAll(h.runtimeDir())
	h.state = "stopped"
	h.retryAt = time.Time{}
	h.etag = slotNonce()
}

func (h *slotHost) tickLocked() {
	if h.meta == nil {
		return
	}
	now := time.Now()
	if h.state == "running" && h.proc != nil && !h.proc.alive() {
		h.stopLocked()
		recent := h.crashes[:0]
		for _, ts := range h.crashes {
			if now.Sub(ts) <= 5*time.Minute {
				recent = append(recent, ts)
			}
		}
		recent = append(recent, now)
		h.crashes = recent
		if h.meta.restart != "on_failure" || len(h.crashes) >= 5 {
			h.state = "failed"
			h.lastErr = "进程反复异常退出，已触发熔断"
		} else {
			h.state = "backoff"
			h.retryAt = now.Add(time.Duration(1<<min(len(h.crashes), 4)) * time.Second)
		}
		h.etag = slotNonce()
	} else if h.state == "running" && h.proc != nil && h.meta.memMB > 0 {
		// Soft RSS watchdog (kills runaway plugin before OOMing router).
		if rss := slotProcessRSS(h.proc.pid); rss > int64(h.meta.memMB+8)<<20 {
			h.stopLocked()
			h.state = "failed"
			h.lastErr = "内存超出软上限，已保护性停止"
		}
	} else if h.state == "backoff" && !h.retryAt.IsZero() && !now.Before(h.retryAt) && h.ready() {
		h.retryAt = time.Time{}
		_ = h.startLocked()
	}
}

func (h *slotHost) rollbackLocked() error {
	if h.meta == nil {
		return errSlotMissing
	}
	if h.meta.prevVersion == "" {
		return errors.New("没有可回退的旧版本")
	}
	next := h.meta.previous
	if next == nil {
		// Legacy slot.json kept only id/version. A manifest cannot attest
		// to a prior signature check or reconstruct the original archive hash.
		raw, err := os.ReadFile(filepath.Join(h.prevDir(), "manifest.json"))
		if err != nil {
			return err
		}
		obj, err := parseJSONObject(raw)
		if err != nil {
			return err
		}
		next, err = parseSlotMeta(obj)
		if err != nil || next.id != h.meta.prevID || next.version != h.meta.prevVersion {
			return errSlotStore
		}
		next.dir, next.prevID, next.prevVersion = "pkg.prev", "", ""
		next.sigStatus, next.publisher, next.pkgSHA, next.autostart = "unsigned", "", "", false
		if _, err := os.Stat(filepath.Join(h.prevDir(), "signature.sig")); err == nil {
			next.sigStatus = "signed_unverified"
		}
		if next.kind == "" {
			next.kind = "service"
		}
	}
	if _, err := os.Stat(filepath.Join(h.prevDir(), filepath.FromSlash(next.entry))); err != nil {
		return err
	}
	if err := checkFlashFloor(h.root, 4096); err != nil {
		return errSlotSpace
	}
	h.stopLocked()
	return h.activateLocked(next)
}

func (h *slotHost) removeLocked() error {
	h.stopLocked()
	h.meta = nil
	h.schema = nil
	h.values = nil
	h.crashes = nil
	h.lastErr = ""
	h.etag = slotNonce()
	_ = os.RemoveAll(h.root)
	_ = os.RemoveAll(h.tmp)
	return nil
}

func (h *slotHost) statusJSONLocked() []byte {
	var j jsonW
	j.o()
	j.bv("available", h.ready())
	j.sv("arch", slotNativeArchFor(h.hostArch))
	if !h.ready() {
		reason := h.lastErr
		if reason == "" {
			reason = "单槽宿主已暂停或未就绪"
		}
		j.sv("reason", reason)
	}
	if h.meta != nil {
		j.k("item")
		j.o()
		j.sv("id", h.meta.id)
		j.sv("name", h.meta.name)
		j.sv("version", h.meta.version)
		j.sv("arch", h.meta.arch)
		j.sv("signature_status", h.meta.sigStatus)
		j.sv("publisher", h.meta.publisher)
		j.sv("package_sha256", h.meta.pkgSHA)
		j.sv("state", h.state)
		j.bv("running", h.proc != nil && h.proc.alive())
		j.bv("autostart", h.meta.autostart)
		j.sv("last_error", h.lastErr)
		j.sv("etag", h.etag)
		j.iv("memory_mb", int64(h.meta.memMB))
		if h.proc != nil && h.proc.alive() {
			j.iv("rss_bytes", slotProcessRSS(h.proc.pid))
		}
		_, prevErr := os.Stat(h.prevDir())
		j.bv("rollback_available", prevErr == nil && h.meta.prevVersion != "")
		j.sv("previous_version", h.meta.prevVersion)
		cfgName := h.cfgFileName()
		j.sv("config_file", cfgName)
		j.sv("stop", h.meta.stopScript)
		if cfgBytes, err := os.ReadFile(h.valuesPath()); err == nil {
			j.sv("config_raw", string(cfgBytes))
		} else if isJSONConfigFile(cfgName) {
			j.sv("config_raw", "{}")
		} else {
			j.sv("config_raw", "")
		}
		if rs, ok := readEditableScript(filepath.Join(h.pkgDir(), filepath.FromSlash(h.meta.entry)), slotMaxRunScript); ok {
			j.sv("run_script", rs)
			if h.meta.stopScript != "" {
				if ss, ok2 := readEditableScript(filepath.Join(h.pkgDir(), filepath.FromSlash(h.meta.stopScript)), slotMaxStopScript); ok2 {
					j.sv("stop_script", ss)
				}
			}
		}
		j.e()
	}
	j.e()
	return j.b.Bytes()
}

func (a *App) slotHTTP(w io.Writer, req httpReq, _ string) {
	h := &a.slot
	if req.method == "GET" && req.path == "/api/slot" {
		h.Lock()
		out := h.statusJSONLocked()
		h.Unlock()
		writeResponse(w, 200, "OK", "application/json; charset=utf-8", out, "")
		return
	}
	if req.method == "GET" && req.path == "/api/slot/logs" {
		h.Lock()
		logs := h.logs.String()
		h.Unlock()
		var j jsonW
		j.o()
		j.sv("logs", logs)
		j.e()
		writeResponse(w, 200, "OK", "application/json; charset=utf-8", j.b.Bytes(), "")
		return
	}
	if req.method != "POST" {
		badReq(w, "无效操作")
		return
	}
	op := strings.TrimPrefix(req.path, "/api/slot/")
	if req.slotBody != nil {
		if !h.upload.TryLock() {
			writeErrJSON(w, 409, "Conflict", "已有安装包正在上传")
			return
		}
		defer h.upload.Unlock()
		data, err := req.slotBody()
		if err != nil || len(data) != req.slotSize {
			badReq(w, "上传中断或大小不匹配")
			return
		}
		req.body = data
	}

	h.Lock()
	var err error
	switch op {
	case "install":
		err = h.installLocked(req.body, req.headers["x-rpkg-pubkey"])
	case "script":
		err = h.installScriptLocked(req.body)
	case "config":
		if h.meta == nil {
			err = errSlotMissing
		} else if obj, perr := parseJSONObject(req.body); perr != nil {
			err = errors.New("配置 JSON 格式无效")
		} else {
			if rawCfg, ok, serr := jStr(obj, "config_raw"); serr != nil {
				err = serr
			} else if ok {
				cfgName := h.cfgFileName()
				if isJSONConfigFile(cfgName) {
					if _, jerr := parseJSONObject([]byte(rawCfg)); jerr != nil {
						err = errors.New("config_raw 必须为合法 JSON 对象")
					}
				} else {
					rawCfg = normalizeCRLF(rawCfg)
					if len(rawCfg) > slotMaxConfig {
						err = errors.New("config_raw 不能超过 64 KiB")
					}
				}
				if err == nil {
					vp := h.valuesPath()
					_ = os.MkdirAll(filepath.Dir(vp), 0o755)
					err = writeFileAtomicChecked(vp, ".cfg.tmp.", []byte(rawCfg), func() error {
						return checkFlashFloor(h.root, int64(len(rawCfg))+4096)
					})
					if err == nil && isJSONConfigFile(cfgName) {
						h.values, _ = parseJSONObject([]byte(rawCfg))
					}
				}
			}
			if err == nil {
				if auto, ok, berr := jBool(obj, "autostart"); berr != nil {
					err = berr
				} else if ok {
					h.meta.autostart = auto
				}
				if err == nil {
					err = h.saveLocked()
				}
			}
		}
	case "start":
		err = h.startLocked()
	case "stop":
		if h.meta != nil {
			h.meta.autostart = false
			_ = h.saveLocked()
		}
		h.stopLocked()
	case "rollback":
		err = h.rollbackLocked()
	case "remove":
		err = h.removeLocked()
	default:
		err = errors.New("未知操作")
	}
	out := h.statusJSONLocked()
	h.Unlock()

	if err != nil {
		writeErrJSON(w, 409, "Conflict", err.Error())
		return
	}
	writeResponse(w, 200, "OK", "application/json; charset=utf-8", out, "")
}

// Keep unused context import check clean via helper for ctl.
func (h *slotHost) stopWithContext(_ context.Context) {
	h.stopLocked()
}

func slotRunFields(obj map[string]jVal) (string, []string, int) {
	restart, _, _ := jStr(obj, "restart")
	if restart == "" {
		restart = "on_failure"
	}
	memMB, _, _ := jInt(obj, "memory_mb")
	if memMB <= 0 || memMB > 32 {
		memMB = 16
	}
	var args []string
	if av, ok := obj["args"]; ok && av.t == 'a' {
		for _, el := range av.a {
			if el.t == 's' {
				args = append(args, el.s)
			}
		}
	}
	return restart, args, memMB
}
