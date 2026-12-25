package stocktune

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"zteplus/internal/config"
	"zteplus/internal/hwprofile"
	"zteplus/internal/util"
	"zteplus/internal/wifi"
)

// Options configures a stocktune Engine.
type Options struct {
	ConfigDir             string
	FallbackFirmware      string
	AllowFallbackFirmware bool // explicit test/dev-mock opt-in; production MUST leave false
	RouterIP              string
	LanCIDR               string
	Hardware              hwprofile.Profile
	FlashFloorBytes       int64
	FreeSpace             func(string) (int64, error)
	FS                    FS
	Cmd                   CmdRunner
	Now                   func() time.Time
	Timing                *TimingPolicy
	SkipProbe             bool // offline unit tests can set Capabilities explicitly
	Capabilities          *Capabilities
	ReadyProbe            func(ctx context.Context, cardIdx int) bool // optional test hook for Stage 1 readiness
	OnAutoRollback        func(tx PendingTx, reason string)           // optional alert hook when auto-rollback fires
}

type activeTx struct {
	meta            PendingTx
	rollbackOps     []ChangeItem // exact inverse operations to restore pre-tx state
	radioCardIdx    int          // >=0 when Wi-Fi radio reload is needed on rollback
	radioBand       string       // "2.4G" | "5G" when radioCardIdx >= 0
	confirmDeadline time.Time
	stopCh          chan struct{}
	stopOnce        sync.Once
}

func (t *activeTx) stop() {
	t.stopOnce.Do(func() {
		close(t.stopCh)
	})
}

// Engine coordinates Level-1 read-only stock telemetry and Level-3
// readiness-aware auto-rollback tuning transactions.
type Engine struct {
	configDir       string
	fallbackFW      string
	allowFallbackFW bool
	routerIP        string
	lanCIDR         string
	hw              hwprofile.Profile
	flashFloor      int64
	freeFn          func(string) (int64, error)
	fs              FS
	cmd             CmdRunner
	now             func() time.Time
	timing          TimingPolicy
	readyProbe      func(ctx context.Context, cardIdx int) bool
	onAutoRollback  func(tx PendingTx, reason string)
	caps            Capabilities

	// Lock ordering: opMu -> mu (Close acquires only mu before wg.Wait).
	opMu        sync.Mutex
	mu          sync.Mutex
	pending     *activeTx
	lastNetRX   []uint64
	lastNetRXAt time.Time
	wg          sync.WaitGroup
	closed      bool
}

// NewEngine constructs an Engine and probes read-only stock capabilities once.
func NewEngine(opts Options) *Engine {
	fs := opts.FS
	if fs == nil {
		fs = OSFS{}
	}
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	freeFn := opts.FreeSpace
	if freeFn == nil {
		freeFn = util.FreeSpace
	}
	timing := defaultTimingPolicy()
	if opts.Timing != nil {
		if opts.Timing.PollInterval > 0 {
			timing.PollInterval = opts.Timing.PollInterval
			if opts.Timing.PollInterval < time.Second && opts.Timing.WiFiSettleGrace == 0 {
				timing.WiFiSettleGrace = 0
			}
		}
		if opts.Timing.WiFiSettleGrace > 0 {
			timing.WiFiSettleGrace = opts.Timing.WiFiSettleGrace
		}
		if opts.Timing.WiFiReadyGuard > 0 {
			timing.WiFiReadyGuard = opts.Timing.WiFiReadyGuard
		}
		if opts.Timing.WiFiConfirmWindow > 0 {
			timing.WiFiConfirmWindow = opts.Timing.WiFiConfirmWindow
		}
		if opts.Timing.FastConfirmWindow > 0 {
			timing.FastConfirmWindow = opts.Timing.FastConfirmWindow
		}
	}
	floor := opts.FlashFloorBytes
	if floor < config.DefaultFlashFloorBytes {
		floor = config.DefaultFlashFloorBytes
	}

	e := &Engine{
		configDir:       opts.ConfigDir,
		fallbackFW:      opts.FallbackFirmware,
		allowFallbackFW: opts.AllowFallbackFirmware,
		routerIP:        strings.TrimSpace(opts.RouterIP),
		lanCIDR:         strings.TrimSpace(opts.LanCIDR),
		hw:              opts.Hardware,
		flashFloor:      floor,
		freeFn:          freeFn,
		fs:              fs,
		cmd:             opts.Cmd,
		now:             nowFn,
		timing:          timing,
		readyProbe:      opts.ReadyProbe,
		onAutoRollback:  opts.OnAutoRollback,
	}
	if opts.Capabilities != nil {
		e.caps = *opts.Capabilities
		if e.caps.HasIW && e.caps.IWPath == "" {
			e.caps.IWPath = hwprofile.ResolveIW(fs)
			e.caps.HasIW = e.caps.IWPath != ""
		}
	} else if !opts.SkipProbe {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		e.caps = ProbeCapabilities(ctx, fs, opts.Cmd)
		cancel()
	} else {
		e.caps = Capabilities{
			WiFiApplyMode: "unsupported",
			ReadinessMode: "none",
			CSPTables:     map[string]bool{},
		}
	}
	if e.caps.CSPTables == nil {
		e.caps.CSPTables = map[string]bool{}
	}
	return e
}

// Close stops any background readiness/confirm watcher and attempts to roll
// back any unconfirmed pending transaction before returning.
func (e *Engine) Close() {
	e.mu.Lock()
	e.closed = true
	tx := e.pending
	if tx != nil {
		tx.stop()
	}
	e.mu.Unlock()
	e.wg.Wait()

	if tx == nil {
		return
	}
	e.opMu.Lock()
	defer e.opMu.Unlock()
	e.mu.Lock()
	if e.pending != tx {
		e.mu.Unlock()
		return
	}
	e.mu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	warnings, remaining := e.replayRollbackVerified(ctx, tx.rollbackOps, tx.radioCardIdx)
	cancel()
	if len(remaining) == 0 {
		e.mu.Lock()
		if e.pending == tx {
			e.pending = nil
		}
		e.mu.Unlock()
		_ = e.appendJournalLocked(JournalEntry{
			Time:    e.now().UTC().Format(time.RFC3339),
			TxID:    tx.meta.ID,
			Tool:    tx.meta.Tool,
			Domain:  tx.meta.Domain,
			Summary: "关停时自动撤销未确认事务：" + tx.meta.Summary,
			Status:  "auto_rolled_back",
			Changes: tx.meta.Changes,
		}, false)
		return
	}
	e.mu.Lock()
	if e.pending == tx {
		tx.rollbackOps = remaining
		tx.meta.Changes = slices.Clone(remaining)
	}
	e.mu.Unlock()
	if e.onAutoRollback != nil {
		e.onAutoRollback(tx.meta, "关停回滚未完全成功: "+strings.Join(warnings, "; "))
	}
}

// Capabilities returns the probed stock firmware capabilities.
func (e *Engine) Capabilities() Capabilities { return e.caps }

// Attestation validates stock-tuning-attestation.json strictly against live
// firmware (falling back only when AllowFallbackFirmware was explicitly opted in).
func (e *Engine) Attestation() AttestationStatus {
	fb := ""
	if e.allowFallbackFW {
		fb = e.fallbackFW
	}
	return CheckAttestation(e.fs, e.configDir, fb)
}

// Status returns the full Level-3 attestation, pending tx, and journal summary.
func (e *Engine) Status() Status {
	att := e.Attestation()
	j, jErr := loadJournalStrict(e.fs, e.configDir)

	e.mu.Lock()
	var pend *PendingTx
	if e.pending != nil {
		cp := e.pending.meta
		cp.Changes = slices.Clone(e.pending.meta.Changes)
		if cp.ConfirmDeadline != "" {
			if dl, err := time.Parse(time.RFC3339, cp.ConfirmDeadline); err == nil {
				rem := int(dl.Sub(e.now()).Seconds())
				if rem < 0 {
					rem = 0
				}
				cp.RemainingSec = rem
			}
		}
		pend = &cp
	}
	e.mu.Unlock()

	recent := slices.Clone(j.Entries)
	if recent == nil {
		recent = []JournalEntry{}
	} else {
		// Newest first (matching AIStatus.RecentCalls).
		slices.Reverse(recent)
	}
	st := Status{
		Attestation:   att,
		Capabilities:  e.caps,
		Pending:       pend,
		UnfinishedTx:  j.Unfinished,
		BaselineCount: len(j.Baseline),
		RecentEntries: recent,
	}
	if jErr != nil {
		st.JournalError = jErr.Error()
	}
	return st
}

func (e *Engine) requireWriteGate() error {
	e.mu.Lock()
	closed := e.closed
	e.mu.Unlock()
	if closed {
		return errors.New("调优引擎已停止")
	}
	return nil
}

// ---- Pending Transaction Lifecycle (Two-Stage Readiness-Aware Rollback) ----

func (e *Engine) startTransaction(ctx context.Context, tool, domain, summary string, changes []ChangeItem, needsDBSave bool, radioCardIdx int, radioBand string) (ActionResult, error) {
	if len(changes) == 0 {
		return ActionResult{OK: true, Summary: "目标参数与当前值一致，无需改动"}, nil
	}

	e.opMu.Lock()
	defer e.opMu.Unlock()

	e.mu.Lock()
	if e.closed {
		e.mu.Unlock()
		return ActionResult{}, errors.New("调优引擎已停止")
	}
	if e.pending != nil {
		id := e.pending.meta.ID
		e.mu.Unlock()
		return ActionResult{}, fmt.Errorf("已有待确认的原厂调优事务（%s），请先确认保留或撤销后再发起新调优", id)
	}
	e.mu.Unlock()

	// Execute live runtime / in-RAM CSP mutations (NEVER DB save before confirm!).
	applied := make([]ChangeItem, 0, len(changes))
	undoApplied := func() {
		rbCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer cancel()
		for i := len(applied) - 1; i >= 0; i-- {
			_ = e.undoChange(rbCtx, applied[i])
		}
	}
	for _, ch := range changes {
		if err := e.execChange(ctx, ch); err != nil {
			undoApplied()
			return ActionResult{}, fmt.Errorf("应用改动 %s 失败（已回退局部写入）: %w", ch.Key, err)
		}
		applied = append(applied, ch)
	}
	radioReloaded := false
	if radioCardIdx >= 0 && e.caps.HasWlanMgr && e.cmd != nil {
		if _, _, err := e.cmd.Run(ctx, "sendcmd", "1", "wlan_mgr", "wlansetall", strconv.Itoa(radioCardIdx)); err != nil {
			undoApplied()
			return ActionResult{}, fmt.Errorf("触发射频重载失败（已回退）: %w", err)
		}
		radioReloaded = true
	}

	suffix, err := util.RandomToken(6)
	if err != nil {
		suffix = strconv.FormatInt(e.now().UnixNano(), 36)
	}
	txID := "stx-" + suffix
	now := e.now().UTC()
	stage := "waiting_confirm"
	readyAt := now.Format(time.RFC3339)
	deadline := now.Add(e.timing.FastConfirmWindow)
	if radioCardIdx >= 0 {
		stage = "waiting_ready"
		readyAt = ""
		deadline = time.Time{}
	}

	meta := PendingTx{
		ID:           txID,
		Tool:         tool,
		Domain:       domain,
		Summary:      summary,
		Stage:        stage,
		StartedAt:    now.Format(time.RFC3339),
		ReadyAt:      readyAt,
		NeedsDBSave:  needsDBSave,
		RadioCardIdx: radioCardIdx,
		Changes:      slices.Clone(changes),
	}
	if !deadline.IsZero() {
		meta.ConfirmDeadline = deadline.Format(time.RFC3339)
		meta.RemainingSec = int(deadline.Sub(now).Seconds())
	}

	tx := &activeTx{
		meta:            meta,
		rollbackOps:     slices.Clone(changes),
		radioCardIdx:    radioCardIdx,
		radioBand:       radioBand,
		confirmDeadline: deadline,
		stopCh:          make(chan struct{}),
	}

	e.mu.Lock()
	if e.closed {
		e.mu.Unlock()
		undoApplied()
		if radioReloaded && e.cmd != nil {
			rbCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			_, _, _ = e.cmd.Run(rbCtx, "sendcmd", "1", "wlan_mgr", "wlansetall", strconv.Itoa(radioCardIdx))
			cancel()
		}
		return ActionResult{}, errors.New("调优引擎已停止")
	}
	if e.pending != nil {
		id := e.pending.meta.ID
		e.mu.Unlock()
		undoApplied()
		return ActionResult{}, fmt.Errorf("已有待确认的原厂调优事务（%s），请先确认保留或撤销后再发起新调优", id)
	}
	e.pending = tx
	e.wg.Add(1)
	go e.watchPending(tx)
	e.mu.Unlock()

	cp := meta
	return ActionResult{
		OK:            true,
		Applied:       true,
		TransactionID: txID,
		Stage:         stage,
		Summary:       summary,
		Changes:       changes,
		Pending:       &cp,
	}, nil
}

func (e *Engine) watchPending(tx *activeTx) {
	defer e.wg.Done()

	// Stage 1: Hardware/Radio readiness wait (does NOT burn confirm window!).
	if tx.radioCardIdx >= 0 {
		guardTimer := time.NewTimer(e.timing.WiFiReadyGuard)
		// Initial grace lets async wlan_mgr pick up wlansetall (g_bConfigPidIdle 1 -> 0)
		// before readiness polling begins, preventing premature Stage-1 completion.
		if e.timing.WiFiSettleGrace > 0 {
			graceTimer := time.NewTimer(e.timing.WiFiSettleGrace)
			select {
			case <-tx.stopCh:
				graceTimer.Stop()
				guardTimer.Stop()
				return
			case <-guardTimer.C:
				graceTimer.Stop()
				e.autoRollback(tx, "射频就绪护栏超时，自动回滚原厂参数")
				return
			case <-graceTimer.C:
			}
		}
		pollTicker := time.NewTicker(e.timing.PollInterval)
		ready := false
		for !ready {
			select {
			case <-tx.stopCh:
				guardTimer.Stop()
				pollTicker.Stop()
				return
			case <-guardTimer.C:
				pollTicker.Stop()
				e.autoRollback(tx, "射频就绪护栏超时，自动回滚原厂参数")
				return
			case <-pollTicker.C:
				probeCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
				ok := e.isRadioReady(probeCtx, tx.radioCardIdx, tx.radioBand)
				cancel()
				if ok {
					ready = true
				}
			}
		}
		guardTimer.Stop()
		pollTicker.Stop()

		// Transition Stage 1 -> Stage 2 now that radio is UP and broadcasting!
		now := e.now().UTC()
		dl := now.Add(e.timing.WiFiConfirmWindow)
		e.mu.Lock()
		if e.pending == tx {
			tx.meta.Stage = "waiting_confirm"
			tx.meta.ReadyAt = now.Format(time.RFC3339)
			tx.confirmDeadline = dl
			tx.meta.ConfirmDeadline = dl.Format(time.RFC3339)
			tx.meta.RemainingSec = int(e.timing.WiFiConfirmWindow.Seconds())
		}
		e.mu.Unlock()
	}

	// Stage 2: Reconnect & explicit confirm window.
	win := e.timing.FastConfirmWindow
	if tx.radioCardIdx >= 0 {
		win = e.timing.WiFiConfirmWindow
	}
	confirmTimer := time.NewTimer(win)
	defer confirmTimer.Stop()

	select {
	case <-tx.stopCh:
		return
	case <-confirmTimer.C:
		e.autoRollback(tx, "确认窗口到期未收到确认，已自动回滚原厂参数")
	}
}

func (e *Engine) isRadioReady(ctx context.Context, cardIdx int, band string) bool {
	if e.readyProbe != nil {
		return e.readyProbe(ctx, cardIdx)
	}
	// If stock wlan_mgr reports g_bConfigPidIdle = 0, it is actively reloading
	// the radio or executing DFS CAC — never declare ready early.
	if e.caps.HasWlanMgr && e.cmd != nil {
		if raw, _, err := e.cmd.Run(ctx, "sendcmd", "1", "wlan_mgr", "status"); err == nil {
			if isWlanMgrBusy(raw) {
				return false
			}
		}
	}
	wantBand := band
	if wantBand == "" {
		wantBand = "2.4G"
		if cardIdx == 1 {
			wantBand = "5G"
		}
	}
	if e.caps.HasIW && e.cmd != nil {
		raw, _, err := e.cmd.Run(ctx, e.caps.IWPath, "dev")
		if err != nil {
			// Fail closed on transient iw error during radio reload / DFS CAC.
			return false
		}
		radios := wifi.ParseIwDevRadios(raw)
		for _, r := range radios {
			if r.Band == wantBand && r.Channel > 0 {
				return true
			}
		}
		return false
	}
	// Carrier / operstate fallback for devices without iw (fail-closed if unreadable).
	candidates := []string{"wlan0", "ra0", "ath0"}
	if wantBand == "5G" {
		candidates = []string{"wlan4", "wlan1", "rax0", "ath1"}
	}
	if entries, err := e.fs.ReadDir("/sys/class/net"); err == nil {
		var discovered []string
		for _, ent := range entries {
			if wifi.IsWiFiIface(ent.Name()) {
				discovered = append(discovered, ent.Name())
			}
		}
		sort.Strings(discovered)
		for _, name := range discovered {
			if !slices.Contains(candidates, name) {
				candidates = append(candidates, name)
			}
		}
	}
	for _, iface := range candidates {
		if b, err := e.fs.ReadFile(filepath.Join("/sys/class/net", iface, "carrier")); err == nil {
			if strings.TrimSpace(string(b)) == "1" {
				return true
			}
			continue
		}
		if b, err := e.fs.ReadFile(filepath.Join("/sys/class/net", iface, "operstate")); err == nil {
			if strings.TrimSpace(string(b)) == "up" {
				return true
			}
		}
	}
	return false
}

func (e *Engine) autoRollback(tx *activeTx, reason string) {
	e.opMu.Lock()
	e.mu.Lock()
	if e.pending != tx {
		e.mu.Unlock()
		e.opMu.Unlock()
		return
	}
	tx.stop()
	ops := slices.Clone(tx.rollbackOps)
	cardIdx := tx.radioCardIdx
	e.mu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	warnings, remaining := e.replayRollbackVerified(ctx, ops, cardIdx)
	cancel()

	status := "auto_rolled_back"
	summary := reason + "：" + tx.meta.Summary
	e.mu.Lock()
	if len(remaining) == 0 {
		if e.pending == tx {
			e.pending = nil
		}
	} else {
		status = "rollback_partial"
		summary = reason + "（部分恢复失败，待重试）：" + strings.Join(warnings, "; ")
		if e.pending == tx {
			tx.rollbackOps = remaining
			tx.meta.Changes = slices.Clone(remaining)
		}
	}
	e.mu.Unlock()

	_ = e.appendJournalLocked(JournalEntry{
		Time:    e.now().UTC().Format(time.RFC3339),
		TxID:    tx.meta.ID,
		Tool:    tx.meta.Tool,
		Domain:  tx.meta.Domain,
		Summary: summary,
		Status:  status,
		Changes: tx.meta.Changes,
	}, false)
	e.opMu.Unlock()

	if e.onAutoRollback != nil {
		if len(warnings) > 0 {
			reason = reason + "（部分失败: " + strings.Join(warnings, "; ") + "）"
		}
		e.onAutoRollback(tx.meta, reason)
	}
}

// isWlanMgrBusy reports whether `sendcmd 1 wlan_mgr status` indicates an
// active asynchronous radio configuration / DFS reload (g_bConfigPidIdle = 0).
func isWlanMgrBusy(raw []byte) bool {
	for _, line := range strings.Split(string(raw), "\n") {
		low := strings.ToLower(strings.TrimSpace(line))
		if !strings.Contains(low, "g_bconfigpididle") {
			continue
		}
		if _, rhs, ok := strings.Cut(low, "="); ok {
			return strings.TrimSpace(rhs) == "0"
		}
	}
	return false
}

// waitWlanMgrIdle waits briefly for stock wlan_mgr to finish an in-flight
// asynchronous reload before issuing a rollback wlansetall so it isn't dropped.
func (e *Engine) waitWlanMgrIdle(ctx context.Context, maxWait time.Duration) {
	if !e.caps.HasWlanMgr || e.cmd == nil || e.readyProbe != nil || maxWait <= 0 {
		return
	}
	deadline := time.Now().Add(maxWait)
	for {
		raw, _, err := e.cmd.Run(ctx, "sendcmd", "1", "wlan_mgr", "status")
		if err != nil || !isWlanMgrBusy(raw) {
			return
		}
		if time.Now().After(deadline) {
			return
		}
		sleep := e.timing.PollInterval
		if sleep <= 0 || sleep > 2*time.Second {
			sleep = 2 * time.Second
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(sleep):
		}
	}
}

func (e *Engine) replayRollbackVerified(ctx context.Context, ops []ChangeItem, radioCardIdx int) (warnings []string, remaining []ChangeItem) {
	for i := len(ops) - 1; i >= 0; i-- {
		ch := ops[i]
		if err := e.undoChange(ctx, ch); err != nil {
			warnings = append(warnings, fmt.Sprintf("回滚 %s 失败: %v", ch.Key, err))
			remaining = append(remaining, ch)
			continue
		}
		if err := e.verifyReadback(ctx, ch); err != nil {
			warnings = append(warnings, fmt.Sprintf("回滚后读回校验 %s 失败: %v", ch.Key, err))
			remaining = append(remaining, ch)
		}
	}
	// Preserve original forward order for retry.
	slices.Reverse(remaining)
	if radioCardIdx >= 0 && e.caps.HasWlanMgr && e.cmd != nil {
		e.waitWlanMgrIdle(ctx, 15*time.Second)
		if _, _, err := e.cmd.Run(ctx, "sendcmd", "1", "wlan_mgr", "wlansetall", strconv.Itoa(radioCardIdx)); err != nil {
			warnings = append(warnings, fmt.Sprintf("回滚后射频重载失败: %v", err))
		}
	}
	return warnings, remaining
}

func (e *Engine) verifyReadback(ctx context.Context, ch ChangeItem) error {
	switch ch.Kind {
	case "sysctl", "sysfs":
		b, err := e.fs.ReadFile(ch.Path)
		if err != nil {
			return err
		}
		got := strings.TrimSpace(string(b))
		want := strings.TrimSpace(ch.Before)
		if got != want {
			return fmt.Errorf("got %q want %q", got, want)
		}
	case "csp_set":
		if !e.caps.HasSendcmd || e.cmd == nil {
			return nil
		}
		raw, _, err := e.cmd.Run(ctx, "sendcmd", "1", "DB", "p", ch.Table)
		if err != nil {
			// Ignore readback when mock/table doesn't support DB p; write errors already fail above.
			return nil
		}
		rows, parseErr := ParseCSPRows(raw, false)
		if parseErr != nil || len(rows) == 0 {
			return nil
		}
		targetRow := ch.Row
		if isMultiRowCSPTable(ch.Table) && len(ch.RowFields) > 0 {
			if idx := findMatchingCSPRow(rows, ch.Table, ch.RowFields); idx >= 0 {
				targetRow = idx
			}
		}
		for _, r := range rows {
			if r.No == targetRow {
				if got, ok := r.Fields[ch.Field]; ok && strings.TrimSpace(got) != strings.TrimSpace(ch.Before) {
					return fmt.Errorf("got %q want %q", strings.TrimSpace(got), strings.TrimSpace(ch.Before))
				}
				break
			}
		}
	}
	return nil
}

func (e *Engine) replayRollback(ctx context.Context, tx *activeTx) []string {
	warnings, _ := e.replayRollbackVerified(ctx, tx.rollbackOps, tx.radioCardIdx)
	return warnings
}

// Confirm commits the active pending transaction: requires stage == waiting_confirm,
// matching non-empty txID, and non-expired deadline. It persists the recoverable
// journal baseline BEFORE calling `sendcmd 1 DB save`; if journal write fails,
// DB save is NOT invoked and the transaction stays pending/recoverable.
func (e *Engine) Confirm(ctx context.Context, txID string) (ActionResult, error) {
	e.opMu.Lock()
	defer e.opMu.Unlock()

	wantID := strings.TrimSpace(txID)
	e.mu.Lock()
	tx := e.pending
	if tx == nil {
		e.mu.Unlock()
		return ActionResult{}, errors.New("当前没有待确认的原厂调优事务")
	}
	if wantID == "" {
		curID := tx.meta.ID
		e.mu.Unlock()
		return ActionResult{}, fmt.Errorf("确认时必须提供事务 ID（当前为 %s）", curID)
	}
	if wantID != tx.meta.ID {
		curID := tx.meta.ID
		e.mu.Unlock()
		return ActionResult{}, fmt.Errorf("事务 ID 不匹配（当前为 %s）", curID)
	}
	if tx.meta.Stage != "waiting_confirm" {
		stage := tx.meta.Stage
		e.mu.Unlock()
		return ActionResult{}, fmt.Errorf("事务当前处于 %s 阶段（射频或参数尚未就绪），暂不允许确认保留；如需放弃请先撤销", stage)
	}
	if !tx.confirmDeadline.IsZero() && e.now().After(tx.confirmDeadline) {
		e.mu.Unlock()
		return ActionResult{}, errors.New("确认窗口已过期，请等待自动回滚或手动撤销")
	}
	metaCopy := tx.meta
	metaCopy.Changes = slices.Clone(tx.meta.Changes)
	e.mu.Unlock()

	// Step 1: Load journal strictly (fail closed on I/O error or corrupt JSON)
	// and persist recoverable baseline + unfinished marker BEFORE DB save.
	j, err := loadJournalStrict(e.fs, e.configDir)
	if err != nil {
		return ActionResult{}, fmt.Errorf("确认前读取变更日志失败（已阻止落盘）: %w", err)
	}
	now := e.now().UTC()
	j.UpdatedAt = now.Format(time.RFC3339)
	j.Firmware = e.journalFirmware()
	j.Unfinished = &metaCopy
	recordBaselineFirstOnly(&j, metaCopy.Changes, now)
	if err := saveJournal(e.fs, e.configDir, j, e.flashFloor, e.freeFn); err != nil {
		return ActionResult{}, fmt.Errorf("确认前写入可恢复基线失败（已阻止落盘，原事务保持待确认/可回滚）: %w", err)
	}

	// Step 2: Persist CSP DB to flash now that original values are durably saved.
	if tx.meta.NeedsDBSave && e.caps.HasSendcmd && e.cmd != nil {
		if _, _, err := e.cmd.Run(ctx, "sendcmd", "1", "DB", "save"); err != nil {
			return ActionResult{}, fmt.Errorf("确认落盘失败（sendcmd DB save）: %w", err)
		}
	}

	// Step 3: Commit complete — clear pending and finalize journal entry.
	e.mu.Lock()
	if e.pending == tx {
		e.pending = nil
	}
	tx.stop()
	e.mu.Unlock()

	var warnings []string
	j.UpdatedAt = e.now().UTC().Format(time.RFC3339)
	j.Unfinished = nil
	j.Entries = append(j.Entries, JournalEntry{
		Time:    j.UpdatedAt,
		TxID:    metaCopy.ID,
		Tool:    metaCopy.Tool,
		Domain:  metaCopy.Domain,
		Summary: metaCopy.Summary,
		Status:  "committed",
		Changes: metaCopy.Changes,
	})
	if jErr := saveJournal(e.fs, e.configDir, j, e.flashFloor, e.freeFn); jErr != nil {
		warnings = append(warnings, "变更日志状态更新警告（基线已安全落盘）: "+jErr.Error())
	}

	summary := "已确认保留并落盘：" + metaCopy.Summary
	if !metaCopy.NeedsDBSave {
		summary = "已确认保留（仅当前运行态生效，重启后恢复默认）：" + metaCopy.Summary
	}
	return ActionResult{
		OK:            true,
		Committed:     true,
		TransactionID: metaCopy.ID,
		Summary:       summary,
		Changes:       metaCopy.Changes,
		Warnings:      warnings,
	}, nil
}

// Cancel immediately rolls back the active pending transaction and verifies
// readback. On partial failure, failed items stay in e.pending for retry.
func (e *Engine) Cancel(ctx context.Context, txID string) (ActionResult, error) {
	e.opMu.Lock()
	defer e.opMu.Unlock()

	wantID := strings.TrimSpace(txID)
	e.mu.Lock()
	tx := e.pending
	if tx == nil {
		e.mu.Unlock()
		return ActionResult{}, errors.New("当前没有待确认的原厂调优事务")
	}
	if wantID == "" {
		curID := tx.meta.ID
		e.mu.Unlock()
		return ActionResult{}, fmt.Errorf("撤销时必须提供事务 ID（当前为 %s）", curID)
	}
	if wantID != tx.meta.ID {
		curID := tx.meta.ID
		e.mu.Unlock()
		return ActionResult{}, fmt.Errorf("事务 ID 不匹配（当前为 %s）", curID)
	}
	ops := slices.Clone(tx.rollbackOps)
	cardIdx := tx.radioCardIdx
	metaCopy := tx.meta
	e.mu.Unlock()

	warnings, remaining := e.replayRollbackVerified(ctx, ops, cardIdx)
	if len(remaining) > 0 {
		e.mu.Lock()
		if e.pending == tx {
			tx.rollbackOps = remaining
			tx.meta.Changes = slices.Clone(remaining)
		}
		e.mu.Unlock()
		_ = e.appendJournalLocked(JournalEntry{
			Time:    e.now().UTC().Format(time.RFC3339),
			TxID:    metaCopy.ID,
			Tool:    metaCopy.Tool,
			Domain:  metaCopy.Domain,
			Summary: "手动撤销部分失败（待重试）：" + strings.Join(warnings, "; "),
			Status:  "rollback_partial",
			Changes: remaining,
		}, false)
		return ActionResult{
			OK:            false,
			RolledBack:    false,
			TransactionID: metaCopy.ID,
			Summary:       fmt.Sprintf("撤销部分失败（%d 项未恢复，已保留待重试）", len(remaining)),
			Changes:       remaining,
			Warnings:      warnings,
			Pending:       &tx.meta,
		}, fmt.Errorf("撤销原厂调优部分失败（%d 项未恢复）: %s", len(remaining), strings.Join(warnings, "; "))
	}

	e.mu.Lock()
	if e.pending == tx {
		e.pending = nil
	}
	tx.stop()
	e.mu.Unlock()

	_ = e.appendJournalLocked(JournalEntry{
		Time:    e.now().UTC().Format(time.RFC3339),
		TxID:    metaCopy.ID,
		Tool:    metaCopy.Tool,
		Domain:  metaCopy.Domain,
		Summary: "手动撤销：" + metaCopy.Summary,
		Status:  "rolled_back",
		Changes: metaCopy.Changes,
	}, false)

	return ActionResult{
		OK:            true,
		RolledBack:    true,
		TransactionID: metaCopy.ID,
		Summary:       "已立即撤回并恢复原厂值：" + metaCopy.Summary,
		Changes:       metaCopy.Changes,
		Warnings:      warnings,
	}, nil
}

// RollbackAll restores every entry recorded in stock-tuning-journal.json
// Baseline back to its original pre-tuning factory value.
func (e *Engine) RollbackAll(ctx context.Context) (ActionResult, error) {
	e.opMu.Lock()
	defer e.opMu.Unlock()

	var warnings []string
	// Cancel any pending tx first.
	pendingRolled := false
	e.mu.Lock()
	tx := e.pending
	if tx != nil {
		e.pending = nil
		tx.stop()
	}
	e.mu.Unlock()
	if tx != nil {
		pendingRolled = true
		warnings = append(warnings, e.replayRollback(ctx, tx)...)
	}

	j, jErr := loadJournalStrict(e.fs, e.configDir)
	if jErr != nil {
		return ActionResult{OK: false, Warnings: warnings}, jErr
	}
	if len(j.Baseline) == 0 {
		summary := "当前没有需要还原的历史原厂底层调优记录"
		if pendingRolled {
			summary = "已撤销当前待确认调优事务（无其他历史原厂基线记录）"
		}
		return ActionResult{OK: true, RolledBack: true, Summary: summary, Warnings: warnings}, nil
	}

	keys := make([]string, 0, len(j.Baseline))
	for k := range j.Baseline {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	// Partition so csp_set/csp_row_updated run before csp_row_added deletions,
	// then csp_row_deleted restorations (removing conflicts first), then sysctl/sysfs.
	var setKeys, addedKeys, deletedKeys, sysKeys []string
	for _, k := range keys {
		switch j.Baseline[k].Kind {
		case "csp_set", "csp_row_updated":
			setKeys = append(setKeys, k)
		case "csp_row_added":
			addedKeys = append(addedKeys, k)
		case "csp_row_deleted":
			deletedKeys = append(deletedKeys, k)
		case "sysctl", "sysfs":
			sysKeys = append(sysKeys, k)
		}
	}

	var restored []ChangeItem
	var succeededCSPKeys []string
	var succeededSysKeys []string
	needDBSave := false
	wifiReloaded := map[int]bool{}

	for _, k := range setKeys {
		b := j.Baseline[k]
		if !e.caps.HasSendcmd || e.cmd == nil {
			warnings = append(warnings, fmt.Sprintf("跳过 %s：sendcmd 不可用", k))
			continue
		}
		if b.Kind == "csp_row_updated" {
			if err := e.restoreUpdatedCSPRow(ctx, b); err != nil {
				warnings = append(warnings, fmt.Sprintf("恢复 %s 失败: %v", k, err))
				continue
			}
			needDBSave = true
			succeededCSPKeys = append(succeededCSPKeys, k)
			restored = append(restored, ChangeItem{Kind: "csp_row_updated", Key: k, Table: b.Table, Row: b.Row, RowFields: cloneStringMap(b.OrigRow)})
			continue
		}
		targetRow := b.Row
		if isMultiRowCSPTable(b.Table) && len(b.OrigRow) > 0 {
			if raw, _, err := e.cmd.Run(ctx, "sendcmd", "1", "DB", "p", b.Table); err == nil {
				rows, _ := ParseCSPRows(raw, false)
				if idx := findMatchingCSPRow(rows, b.Table, b.OrigRow); idx >= 0 {
					targetRow = idx
				}
			}
		}
		if _, _, err := e.cmd.Run(ctx, "sendcmd", "1", "DB", "set", b.Table, strconv.Itoa(targetRow), b.Field, b.OrigValue); err != nil {
			warnings = append(warnings, fmt.Sprintf("恢复 %s[%d].%s 失败: %v", b.Table, targetRow, b.Field, err))
			continue
		}
		needDBSave = true
		if b.Table == "WLANBase" {
			wifiReloaded[targetRow] = true
		}
		succeededCSPKeys = append(succeededCSPKeys, k)
		restored = append(restored, ChangeItem{Kind: "csp_set", Key: k, Table: b.Table, Row: targetRow, Field: b.Field, After: b.OrigValue})
	}

	for _, k := range addedKeys {
		b := j.Baseline[k]
		if !e.caps.HasSendcmd || e.cmd == nil {
			warnings = append(warnings, fmt.Sprintf("跳过 %s：sendcmd 不可用", k))
			continue
		}
		if err := e.deleteMatchingCSPRow(ctx, b.Table, b.OrigRow); err != nil {
			if errors.Is(err, errCSPRowNotFound) {
				// Row was already removed manually; clear its baseline entry cleanly.
				succeededCSPKeys = append(succeededCSPKeys, k)
				continue
			}
			warnings = append(warnings, fmt.Sprintf("移除新增表行 %s 失败: %v", b.Table, err))
			continue
		}
		needDBSave = true
		succeededCSPKeys = append(succeededCSPKeys, k)
		restored = append(restored, ChangeItem{Kind: "csp_del_row", Key: k, Table: b.Table})
	}

	for _, k := range deletedKeys {
		b := j.Baseline[k]
		if !e.caps.HasSendcmd || e.cmd == nil {
			warnings = append(warnings, fmt.Sprintf("跳过 %s：sendcmd 不可用", k))
			continue
		}
		// Remove any conflicting row with the same primary key before restoring the deleted row.
		_ = e.deleteMatchingCSPRow(ctx, b.Table, b.OrigRow)
		if err := e.addCSPRow(ctx, b.Table, b.OrigRow); err != nil {
			warnings = append(warnings, fmt.Sprintf("恢复已删除表行 %s 失败: %v", b.Table, err))
			continue
		}
		needDBSave = true
		succeededCSPKeys = append(succeededCSPKeys, k)
		restored = append(restored, ChangeItem{Kind: "csp_add_row", Key: k, Table: b.Table, RowFields: cloneStringMap(b.OrigRow)})
	}

	for _, k := range sysKeys {
		b := j.Baseline[k]
		if err := e.fs.WriteFile(b.Path, []byte(b.OrigValue+"\n"), 0o644); err != nil {
			warnings = append(warnings, fmt.Sprintf("恢复 %s 失败: %v", b.Path, err))
			continue
		}
		succeededSysKeys = append(succeededSysKeys, k)
		restored = append(restored, ChangeItem{Kind: b.Kind, Key: k, Path: b.Path, After: b.OrigValue})
	}

	reloadCards := make([]int, 0, len(wifiReloaded))
	for cardIdx := range wifiReloaded {
		reloadCards = append(reloadCards, cardIdx)
	}
	sort.Ints(reloadCards)
	for _, cardIdx := range reloadCards {
		if e.caps.HasWlanMgr && e.cmd != nil {
			e.waitWlanMgrIdle(ctx, 15*time.Second)
			if _, _, err := e.cmd.Run(ctx, "sendcmd", "1", "wlan_mgr", "wlansetall", strconv.Itoa(cardIdx)); err != nil {
				warnings = append(warnings, fmt.Sprintf("重载射频 %d 失败: %v", cardIdx, err))
			}
		}
	}

	dbSaveOK := true
	if needDBSave && e.caps.HasSendcmd && e.cmd != nil {
		if _, _, err := e.cmd.Run(ctx, "sendcmd", "1", "DB", "save"); err != nil {
			dbSaveOK = false
			warnings = append(warnings, "DB save 失败: "+err.Error())
		}
	}

	// Only clear keys whose restoration (and flash persistence for CSP) actually succeeded.
	for _, k := range succeededSysKeys {
		delete(j.Baseline, k)
	}
	if dbSaveOK {
		for _, k := range succeededCSPKeys {
			delete(j.Baseline, k)
		}
	}

	j.UpdatedAt = e.now().UTC().Format(time.RFC3339)
	j.Firmware = e.journalFirmware()
	if len(j.Baseline) == 0 {
		j.Unfinished = nil
	}
	j.Entries = append(j.Entries, JournalEntry{
		Time:    j.UpdatedAt,
		TxID:    "rollback-all",
		Tool:    "stock_tuning_control",
		Domain:  "rollback",
		Summary: fmt.Sprintf("一键还原全部 %d 项原厂底层基线", len(restored)),
		Status:  "rolled_back",
		Changes: restored,
	})
	if err := saveJournal(e.fs, e.configDir, j, e.flashFloor, e.freeFn); err != nil {
		warnings = append(warnings, "变更日志保存警告: "+err.Error())
	}

	return ActionResult{
		OK:         true,
		RolledBack: true,
		Summary:    fmt.Sprintf("已还原 %d 项原厂底层调优基线", len(restored)),
		Changes:    restored,
		Warnings:   warnings,
	}, nil
}

func (e *Engine) journalFirmware() string {
	if e.allowFallbackFW {
		return ReadCurrentFirmware(e.fs, e.fallbackFW)
	}
	return ReadLiveFirmware(e.fs)
}

// appendJournalLocked must only be called while holding e.opMu.
func (e *Engine) appendJournalLocked(entry JournalEntry, recordBaseline bool) error {
	j, err := loadJournalStrict(e.fs, e.configDir)
	if err != nil {
		return err
	}
	j.UpdatedAt = e.now().UTC().Format(time.RFC3339)
	j.Firmware = e.journalFirmware()
	if recordBaseline {
		recordBaselineFirstOnly(&j, entry.Changes, e.now())
	}
	j.Entries = append(j.Entries, entry)
	return saveJournal(e.fs, e.configDir, j, e.flashFloor, e.freeFn)
}

// ---- Low-Level Mutation Helpers ----

func (e *Engine) execChange(ctx context.Context, ch ChangeItem) error {
	switch ch.Kind {
	case "sysctl", "sysfs":
		return e.fs.WriteFile(ch.Path, []byte(ch.After+"\n"), 0o644)
	case "csp_set":
		if e.cmd == nil {
			return errors.New("sendcmd runner unavailable")
		}
		_, _, err := e.cmd.Run(ctx, "sendcmd", "1", "DB", "set", ch.Table, strconv.Itoa(ch.Row), ch.Field, ch.After)
		return err
	case "csp_add_row":
		return e.addCSPRow(ctx, ch.Table, ch.RowFields)
	case "csp_del_row":
		if e.cmd == nil {
			return errors.New("sendcmd runner unavailable")
		}
		targetRow := ch.Row
		if isMultiRowCSPTable(ch.Table) && len(ch.RowFields) > 0 {
			if raw, _, err := e.cmd.Run(ctx, "sendcmd", "1", "DB", "p", ch.Table); err == nil {
				rows, _ := ParseCSPRows(raw, false)
				if idx := findMatchingCSPRow(rows, ch.Table, ch.RowFields); idx >= 0 {
					targetRow = idx
				}
			}
		}
		_, _, err := e.cmd.Run(ctx, "sendcmd", "1", "DB", "delr", ch.Table, strconv.Itoa(targetRow))
		return err
	default:
		return fmt.Errorf("unknown change kind %q", ch.Kind)
	}
}

func (e *Engine) undoChange(ctx context.Context, ch ChangeItem) error {
	switch ch.Kind {
	case "sysctl", "sysfs":
		return e.fs.WriteFile(ch.Path, []byte(ch.Before+"\n"), 0o644)
	case "csp_set":
		if e.cmd == nil {
			return errors.New("sendcmd runner unavailable")
		}
		targetRow := ch.Row
		if isMultiRowCSPTable(ch.Table) && len(ch.RowFields) > 0 {
			if raw, _, err := e.cmd.Run(ctx, "sendcmd", "1", "DB", "p", ch.Table); err == nil {
				rows, _ := ParseCSPRows(raw, false)
				if idx := findMatchingCSPRow(rows, ch.Table, ch.RowFields); idx >= 0 {
					targetRow = idx
				}
			}
		}
		_, _, err := e.cmd.Run(ctx, "sendcmd", "1", "DB", "set", ch.Table, strconv.Itoa(targetRow), ch.Field, ch.Before)
		return err
	case "csp_add_row":
		return e.deleteMatchingCSPRow(ctx, ch.Table, ch.RowFields)
	case "csp_del_row":
		// Remove any conflicting row with the same primary key before re-adding.
		_ = e.deleteMatchingCSPRow(ctx, ch.Table, ch.RowFields)
		return e.addCSPRow(ctx, ch.Table, ch.RowFields)
	default:
		return nil
	}
}

func (e *Engine) restoreUpdatedCSPRow(ctx context.Context, b BaselineEntry) error {
	if e.cmd == nil {
		return errors.New("sendcmd runner unavailable")
	}
	if len(b.OrigRow) == 0 {
		return errors.New("基线行数据为空")
	}
	raw, _, err := e.cmd.Run(ctx, "sendcmd", "1", "DB", "p", b.Table)
	if err != nil {
		return err
	}
	rows, _ := ParseCSPRows(raw, false)
	targetRow := findMatchingCSPRow(rows, b.Table, b.OrigRow)
	if targetRow < 0 {
		// Row was subsequently deleted after update; recreate it from OrigRow.
		return e.addCSPRow(ctx, b.Table, b.OrigRow)
	}
	fKeys := make([]string, 0, len(b.OrigRow))
	for k := range b.OrigRow {
		fKeys = append(fKeys, k)
	}
	sort.Strings(fKeys)
	for _, k := range fKeys {
		if k == "ViewName" || b.OrigRow[k] == "" {
			continue
		}
		if _, _, err := e.cmd.Run(ctx, "sendcmd", "1", "DB", "set", b.Table, strconv.Itoa(targetRow), k, b.OrigRow[k]); err != nil {
			return err
		}
	}
	return nil
}

func (e *Engine) addCSPRow(ctx context.Context, table string, fields map[string]string) error {
	if e.cmd == nil {
		return errors.New("sendcmd runner unavailable")
	}
	beforeRaw, _, err := e.cmd.Run(ctx, "sendcmd", "1", "DB", "p", table)
	if err != nil {
		return err
	}
	beforeRows, _ := ParseCSPRows(beforeRaw, false)
	beforeSet := make(map[int]bool, len(beforeRows))
	maxBefore := -1
	for _, r := range beforeRows {
		beforeSet[r.No] = true
		if r.No > maxBefore {
			maxBefore = r.No
		}
	}
	if _, _, err := e.cmd.Run(ctx, "sendcmd", "1", "DB", "addr", table); err != nil {
		return err
	}
	newRow := maxBefore + 1
	// Confirm actual newly allocated row number via diff against pre-addr snapshot.
	if afterRaw, _, err := e.cmd.Run(ctx, "sendcmd", "1", "DB", "p", table); err == nil {
		if afterRows, _ := ParseCSPRows(afterRaw, false); len(afterRows) > 0 {
			foundNew := false
			for _, r := range afterRows {
				if !beforeSet[r.No] {
					newRow = r.No
					foundNew = true
					break
				}
			}
			if !foundNew {
				newRow = afterRows[len(afterRows)-1].No
			}
		}
	}
	keys := make([]string, 0, len(fields))
	for k := range fields {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if fields[k] == "" || (k == "ViewName" && table != "NatPtMapping") {
			continue
		}
		if _, _, err := e.cmd.Run(ctx, "sendcmd", "1", "DB", "set", table, strconv.Itoa(newRow), k, fields[k]); err != nil {
			// Roll back the partially populated row so it never leaks.
			_, _, _ = e.cmd.Run(ctx, "sendcmd", "1", "DB", "delr", table, strconv.Itoa(newRow))
			return err
		}
	}
	return nil
}

// findMatchingCSPRow resolves the live row number using primary keys for
// DHCP4sStaticAddr (Chaddr), FWPM (Name, MinExtPort tiebreak), and
// NatPtMapping (Alias, ExternPort tiebreak), or full field equality otherwise.
func findMatchingCSPRow(rows []CSPRow, table string, match map[string]string) int {
	if len(match) == 0 {
		return -1
	}
	switch table {
	case "DHCP4sStaticAddr":
		wantMAC := strings.TrimSpace(match["Chaddr"])
		if wantMAC != "" {
			for i := len(rows) - 1; i >= 0; i-- {
				if strings.EqualFold(strings.TrimSpace(rows[i].Fields["Chaddr"]), wantMAC) {
					return rows[i].No
				}
			}
			return -1
		}
	case "FWPM":
		wantName := strings.TrimSpace(match["Name"])
		wantExt := strings.TrimSpace(match["MinExtPort"])
		if wantName != "" {
			fallback := -1
			for i := len(rows) - 1; i >= 0; i-- {
				if strings.EqualFold(strings.TrimSpace(rows[i].Fields["Name"]), wantName) {
					if wantExt == "" || strings.TrimSpace(rows[i].Fields["MinExtPort"]) == wantExt {
						return rows[i].No
					}
					if fallback < 0 {
						fallback = rows[i].No
					}
				}
			}
			return fallback
		}
		if wantExt != "" {
			wantHost := strings.TrimSpace(match["InternalHost"])
			for i := len(rows) - 1; i >= 0; i-- {
				if strings.TrimSpace(rows[i].Fields["MinExtPort"]) == wantExt &&
					(wantHost == "" || strings.TrimSpace(rows[i].Fields["InternalHost"]) == wantHost) {
					return rows[i].No
				}
			}
			return -1
		}
	case "NatPtMapping":
		wantAlias := strings.TrimSpace(match["Alias"])
		wantExt := strings.TrimSpace(match["ExternPort"])
		if wantAlias != "" {
			fallback := -1
			for i := len(rows) - 1; i >= 0; i-- {
				if strings.EqualFold(strings.TrimSpace(rows[i].Fields["Alias"]), wantAlias) {
					if wantExt == "" || strings.TrimSpace(rows[i].Fields["ExternPort"]) == wantExt {
						return rows[i].No
					}
					if fallback < 0 {
						fallback = rows[i].No
					}
				}
			}
			return fallback
		}
		if wantExt != "" {
			wantHost := strings.TrimSpace(match["InternalClient"])
			for i := len(rows) - 1; i >= 0; i-- {
				if strings.TrimSpace(rows[i].Fields["ExternPort"]) == wantExt &&
					(wantHost == "" || strings.TrimSpace(rows[i].Fields["InternalClient"]) == wantHost) {
					return rows[i].No
				}
			}
			return -1
		}
	}
	for i := len(rows) - 1; i >= 0; i-- {
		r := rows[i]
		matched := true
		for k, v := range match {
			if k == "ViewName" || v == "" {
				continue
			}
			if !strings.EqualFold(strings.TrimSpace(r.Fields[k]), strings.TrimSpace(v)) {
				matched = false
				break
			}
		}
		if matched {
			return r.No
		}
	}
	return -1
}

var errCSPRowNotFound = errors.New("未找到匹配的目标表行")

func (e *Engine) deleteMatchingCSPRow(ctx context.Context, table string, match map[string]string) error {
	if e.cmd == nil {
		return errors.New("sendcmd runner unavailable")
	}
	raw, _, err := e.cmd.Run(ctx, "sendcmd", "1", "DB", "p", table)
	if err != nil {
		return err
	}
	rows, _ := ParseCSPRows(raw, false)
	targetRow := findMatchingCSPRow(rows, table, match)
	if targetRow < 0 {
		return fmt.Errorf("%w: %s", errCSPRowNotFound, table)
	}
	_, _, err = e.cmd.Run(ctx, "sendcmd", "1", "DB", "delr", table, strconv.Itoa(targetRow))
	return err
}

// ---- Level 3 Domain Executors ----

var allowedRPSIface = map[string]bool{
	"br0":  true,
	"eth0": true, "eth1": true, "eth2": true, "eth3": true, "eth4": true,
	"wlan0": true, "wlan1": true, "wlan2": true, "wlan3": true,
	"wlan4": true, "wlan5": true, "wlan6": true, "wlan7": true,
}

func (e *Engine) conntrackBounds() (int, int) {
	switch e.hw.Tier {
	case hwprofile.TierCompact:
		return 8192, 16384
	case hwprofile.TierUltra:
		return 16384, 120000
	case hwprofile.TierPro:
		return 16384, 90000
	default:
		return 16384, 40000
	}
}

// RuntimeTune adjusts memory-only procfs/sysfs kernel tuning knobs (never
// writes flash; auto-resets on reboot).
func (e *Engine) RuntimeTune(ctx context.Context, req RuntimeTuneRequest) (ActionResult, error) {
	if !req.DryRun {
		if err := e.requireWriteGate(); err != nil {
			return ActionResult{}, err
		}
	}

	if req.Reset {
		if req.DryRun {
			j := loadJournal(e.fs, e.configDir)
			var changes []ChangeItem
			for k, b := range j.Baseline {
				if b.Kind != "sysctl" && b.Kind != "sysfs" {
					continue
				}
				cur := ""
				if raw, err := e.fs.ReadFile(b.Path); err == nil {
					cur = strings.TrimSpace(string(raw))
				}
				if cur != b.OrigValue {
					changes = append(changes, ChangeItem{
						Kind: b.Kind, Key: k, Path: b.Path, Before: cur, After: b.OrigValue,
					})
				}
			}
			sort.Slice(changes, func(i, j int) bool { return changes[i].Key < changes[j].Key })
			return ActionResult{OK: true, DryRun: true, Summary: fmt.Sprintf("预览重置 %d 项内核运行态参数", len(changes)), Changes: changes}, nil
		}

		e.opMu.Lock()
		defer e.opMu.Unlock()

		e.mu.Lock()
		if e.closed {
			e.mu.Unlock()
			return ActionResult{}, errors.New("调优引擎已停止")
		}
		if e.pending != nil {
			id := e.pending.meta.ID
			e.mu.Unlock()
			return ActionResult{}, fmt.Errorf("已有待确认的原厂调优事务（%s），请先确认或撤销后再重置运行态参数", id)
		}
		e.mu.Unlock()

		j := loadJournal(e.fs, e.configDir)
		var sysKeys []string
		for k, b := range j.Baseline {
			if b.Kind == "sysctl" || b.Kind == "sysfs" {
				sysKeys = append(sysKeys, k)
			}
		}
		sort.Strings(sysKeys)

		var changes []ChangeItem
		var prunedKeys []string
		for _, k := range sysKeys {
			b := j.Baseline[k]
			cur := ""
			if raw, err := e.fs.ReadFile(b.Path); err == nil {
				cur = strings.TrimSpace(string(raw))
			}
			if cur != b.OrigValue {
				ch := ChangeItem{Kind: b.Kind, Key: k, Path: b.Path, Before: cur, After: b.OrigValue}
				if err := e.execChange(ctx, ch); err != nil {
					return ActionResult{}, err
				}
				changes = append(changes, ch)
			}
			prunedKeys = append(prunedKeys, k)
		}
		var warnings []string
		if len(prunedKeys) > 0 {
			for _, k := range prunedKeys {
				delete(j.Baseline, k)
			}
			j.UpdatedAt = e.now().UTC().Format(time.RFC3339)
			j.Firmware = ReadCurrentFirmware(e.fs, e.fallbackFW)
			j.Entries = append(j.Entries, JournalEntry{
				Time:    j.UpdatedAt,
				TxID:    "runtime-reset",
				Tool:    "stock_runtime_tune",
				Domain:  "runtime",
				Summary: fmt.Sprintf("重置 %d 项内核运行态参数到基线", len(changes)),
				Status:  "rolled_back",
				Changes: changes,
			})
			if err := saveJournal(e.fs, e.configDir, j, e.flashFloor, e.freeFn); err != nil {
				warnings = append(warnings, "变更日志保存警告: "+err.Error())
			}
		}
		return ActionResult{
			OK:         true,
			RolledBack: true,
			Summary:    fmt.Sprintf("已重置 %d 项内核运行态参数到基线", len(changes)),
			Changes:    changes,
			Warnings:   warnings,
		}, nil
	}

	var changes []ChangeItem
	if req.ConntrackMax != nil {
		lo, hi := e.conntrackBounds()
		if *req.ConntrackMax < lo || *req.ConntrackMax > hi {
			return ActionResult{}, fmt.Errorf("nf_conntrack_max 需在当前硬件安全范围 %d..%d 内", lo, hi)
		}
		p := "/proc/sys/net/netfilter/nf_conntrack_max"
		raw, err := e.fs.ReadFile(p)
		if err != nil {
			return ActionResult{}, fmt.Errorf("unsupported_on_device: 无法读取 %s: %w", p, err)
		}
		cur := strings.TrimSpace(string(raw))
		after := strconv.Itoa(*req.ConntrackMax)
		if cur != after {
			changes = append(changes, ChangeItem{Kind: "sysctl", Key: "sysctl:nf_conntrack_max", Path: p, Before: cur, After: after})
		}
	}
	if req.TCPTimeoutEstSec != nil {
		if *req.TCPTimeoutEstSec < 600 || *req.TCPTimeoutEstSec > 86400 {
			return ActionResult{}, errors.New("tcp_timeout_established 需在 600..86400 秒内")
		}
		p := "/proc/sys/net/netfilter/nf_conntrack_tcp_timeout_established"
		raw, err := e.fs.ReadFile(p)
		if err != nil {
			return ActionResult{}, fmt.Errorf("unsupported_on_device: 无法读取 %s: %w", p, err)
		}
		cur := strings.TrimSpace(string(raw))
		after := strconv.Itoa(*req.TCPTimeoutEstSec)
		if cur != after {
			changes = append(changes, ChangeItem{Kind: "sysctl", Key: "sysctl:nf_conntrack_tcp_timeout_established", Path: p, Before: cur, After: after})
		}
	}
	if req.UDPTimeoutSec != nil {
		if *req.UDPTimeoutSec < 30 || *req.UDPTimeoutSec > 180 {
			return ActionResult{}, errors.New("udp_timeout 需在 30..180 秒内")
		}
		p := "/proc/sys/net/netfilter/nf_conntrack_udp_timeout"
		raw, err := e.fs.ReadFile(p)
		if err != nil {
			return ActionResult{}, fmt.Errorf("unsupported_on_device: 无法读取 %s: %w", p, err)
		}
		cur := strings.TrimSpace(string(raw))
		after := strconv.Itoa(*req.UDPTimeoutSec)
		if cur != after {
			changes = append(changes, ChangeItem{Kind: "sysctl", Key: "sysctl:nf_conntrack_udp_timeout", Path: p, Before: cur, After: after})
		}
	}
	if len(req.RPSCPUs) > 0 {
		cores := e.hw.CPUCores
		if cores <= 0 {
			cores = 2
		}
		maxMask := (uint64(1) << min(cores, 16)) - 1
		ifaces := make([]string, 0, len(req.RPSCPUs))
		for k := range req.RPSCPUs {
			ifaces = append(ifaces, k)
		}
		sort.Strings(ifaces)
		for _, iface := range ifaces {
			if !allowedRPSIface[iface] {
				return ActionResult{}, fmt.Errorf("接口 %q 不在允许调整 rps_cpus 的白名单内", iface)
			}
			maskStr := strings.ToLower(strings.TrimSpace(req.RPSCPUs[iface]))
			v, err := strconv.ParseUint(maskStr, 16, 64)
			if err != nil || v > maxMask {
				return ActionResult{}, fmt.Errorf("接口 %s 的 rps_cpus 掩码 %q 超出本机 CPU 范围（0..%x）", iface, maskStr, maxMask)
			}
			p := filepath.Join("/sys/class/net", iface, "queues/rx-0/rps_cpus")
			raw, err := e.fs.ReadFile(p)
			if err != nil {
				return ActionResult{}, fmt.Errorf("unsupported_on_device: 接口 %s 不支持 rps_cpus", iface)
			}
			cur := strings.TrimSpace(string(raw))
			after := strconv.FormatUint(v, 16)
			if cur != after {
				changes = append(changes, ChangeItem{Kind: "sysfs", Key: "sysfs:rps:" + iface, Path: p, Before: cur, After: after})
			}
		}
	}

	if req.DryRun {
		return ActionResult{
			OK:      true,
			DryRun:  true,
			Summary: fmt.Sprintf("预览调整 %d 项内核运行态参数（纯内存，断电自动还原）", len(changes)),
			Changes: changes,
		}, nil
	}
	return e.startTransaction(ctx, "stock_runtime_tune", "runtime", fmt.Sprintf("调整 %d 项内核运行态参数", len(changes)), changes, false, -1, "")
}

var (
	defaultLegal24G = []int{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13}
	defaultLegal5G  = []int{36, 40, 44, 48, 52, 56, 60, 64, 149, 153, 157, 161}
)

// WiFiTune adjusts whitelisted radio channel / bandwidth / TX power tier on
// 2.4G or 5G using two-stage readiness-aware rollback (Stage 1 waits for radio
// UP before Stage 2 reconnect confirm countdown starts). Never touches SSID or
// passwords and never disables Wi-Fi.
func (e *Engine) WiFiTune(ctx context.Context, req WiFiTuneRequest) (ActionResult, error) {
	if !req.DryRun {
		if err := e.requireWriteGate(); err != nil {
			return ActionResult{}, err
		}
	}
	if !e.caps.HasSendcmd || e.cmd == nil {
		return ActionResult{}, errors.New("unsupported_on_device: 当前设备不支持 sendcmd 射频调优")
	}

	band := strings.ToLower(strings.TrimSpace(req.Band))
	is5G := false
	switch band {
	case "2.4g", "2g", "2.4ghz":
		band = "2.4G"
	case "5g", "5ghz":
		is5G = true
		band = "5G"
	default:
		return ActionResult{}, errors.New("band 必须为 2.4g 或 5g")
	}

	raw, _, err := e.cmd.Run(ctx, "sendcmd", "1", "DB", "p", "WLANBase")
	if err != nil {
		return ActionResult{}, fmt.Errorf("读取 WLANBase 失败: %w", err)
	}
	rows, _ := ParseCSPRows(raw, false)
	var row *CSPRow
	for i := range rows {
		if b, ok := resolveWLANBaseBand(rows[i]); ok && b == band {
			row = &rows[i]
			break
		}
	}
	if row == nil {
		return ActionResult{}, fmt.Errorf("unsupported_on_device: 未找到 %s 对应的 WLANBase 行", band)
	}
	if strings.TrimSpace(row.Fields["VirtualCard"]) == "1" {
		return ActionResult{}, fmt.Errorf("unsupported_on_device: 当前机型为纯有线路由器（%s 仅含 EasyMesh 虚拟配置 VirtualCard=1），无本地 Wi-Fi 射频可调", band)
	}
	rowNo := row.No

	var changes []ChangeItem
	var warnings []string

	if req.Channel != nil {
		ch := *req.Channel
		if ch == 0 {
			if row.Fields["AutoChannelEnabled"] != "1" {
				changes = append(changes, ChangeItem{
					Kind: "csp_set", Key: fmt.Sprintf("csp:WLANBase:%d:AutoChannelEnabled", rowNo),
					Table: "WLANBase", Row: rowNo, Field: "AutoChannelEnabled",
					Before: row.Fields["AutoChannelEnabled"], After: "1",
				})
			}
		} else {
			legal := defaultLegal24G
			if is5G {
				legal = defaultLegal5G
			}
			if e.caps.HasWlanMgr {
				if out, _, err := e.cmd.Run(ctx, "sendcmd", "1", "wlan_mgr", "get_channel_list", strconv.Itoa(rowNo)); err == nil {
					if parsed := parseLegalChannels(out); len(parsed) > 0 {
						legal = parsed
					}
				}
			}
			if !slices.Contains(legal, ch) {
				return ActionResult{}, fmt.Errorf("信道 %d 不在 %s 当前区域合法信道列表（%v）内", ch, band, legal)
			}
			if is5G && ch >= 52 && ch <= 64 {
				warnings = append(warnings, "所选 5G 信道属于 DFS 雷达信道，射频重启后可能经历约 60 秒雷达静默检测（CAC），系统将自动等待接口就绪后再起算确认窗口")
			}
			if row.Fields["AutoChannelEnabled"] != "0" {
				changes = append(changes, ChangeItem{
					Kind: "csp_set", Key: fmt.Sprintf("csp:WLANBase:%d:AutoChannelEnabled", rowNo),
					Table: "WLANBase", Row: rowNo, Field: "AutoChannelEnabled",
					Before: row.Fields["AutoChannelEnabled"], After: "0",
				})
			}
			chStr := strconv.Itoa(ch)
			if row.Fields["Channel"] != chStr {
				changes = append(changes, ChangeItem{
					Kind: "csp_set", Key: fmt.Sprintf("csp:WLANBase:%d:Channel", rowNo),
					Table: "WLANBase", Row: rowNo, Field: "Channel",
					Before: row.Fields["Channel"], After: chStr,
				})
			}
		}
	}

	if req.Bandwidth != nil {
		bwCode, ok := mapBandwidthToCSP(is5G, *req.Bandwidth)
		if !ok {
			return ActionResult{}, fmt.Errorf("%s 不支持频宽 %q", band, *req.Bandwidth)
		}
		if row.Fields["BandWidth"] != bwCode {
			changes = append(changes, ChangeItem{
				Kind: "csp_set", Key: fmt.Sprintf("csp:WLANBase:%d:BandWidth", rowNo),
				Table: "WLANBase", Row: rowNo, Field: "BandWidth",
				Before: row.Fields["BandWidth"], After: bwCode,
			})
		}
	}

	if req.TxPowerMode != nil {
		enh, pwr, ok := mapTxPowerToCSP(*req.TxPowerMode)
		if !ok {
			return ActionResult{}, fmt.Errorf("发射功率档位 %q 无效（仅支持 high / standard / eco）", *req.TxPowerMode)
		}
		if row.Fields["PowerEnhance"] != enh {
			changes = append(changes, ChangeItem{
				Kind: "csp_set", Key: fmt.Sprintf("csp:WLANBase:%d:PowerEnhance", rowNo),
				Table: "WLANBase", Row: rowNo, Field: "PowerEnhance",
				Before: row.Fields["PowerEnhance"], After: enh,
			})
		}
		if row.Fields["TxPower"] != pwr {
			changes = append(changes, ChangeItem{
				Kind: "csp_set", Key: fmt.Sprintf("csp:WLANBase:%d:TxPower", rowNo),
				Table: "WLANBase", Row: rowNo, Field: "TxPower",
				Before: row.Fields["TxPower"], After: pwr,
			})
		}
	}

	if e.caps.WiFiApplyMode == "db_only" {
		warnings = append(warnings, "当前机型未探测到 wlan_mgr 热重载接口，改动写入内存库后可能需要重连或确认落盘后生效")
	}
	if req.DryRun {
		return ActionResult{
			OK:       true,
			DryRun:   true,
			Summary:  fmt.Sprintf("预览调整 %s Wi-Fi 射频参数（%d 项字段变动）", band, len(changes)),
			Changes:  changes,
			Warnings: warnings,
		}, nil
	}
	radioCardIdx := -1
	if e.caps.HasWlanMgr {
		radioCardIdx = rowNo
	}
	res, err := e.startTransaction(ctx, "stock_wifi_tune", "wifi", fmt.Sprintf("调整 %s Wi-Fi 射频参数", band), changes, true, radioCardIdx, band)
	if err != nil {
		return ActionResult{}, err
	}
	res.Warnings = append(res.Warnings, warnings...)
	return res, nil
}

func mapBandwidthToCSP(is5G bool, raw string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "20", "20mhz":
		return "0", true
	case "40", "40mhz":
		return "1", true
	case "auto":
		return "2", true
	case "80", "80mhz":
		if is5G {
			return "3", true
		}
		return "", false
	case "160", "160mhz":
		if is5G {
			return "4", true
		}
		return "", false
	default:
		return "", false
	}
}

func mapTxPowerToCSP(mode string) (enhance, power string, ok bool) {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "high", "wall", "max":
		return "1", "1", true
	case "standard", "normal", "default":
		return "0", "1", true
	case "eco", "low", "sleep":
		return "0", "2", true
	default:
		return "", "", false
	}
}

// DHCPLeases lists, upserts, or deletes static LAN DHCP IP bindings in
// DHCP4sStaticAddr while strictly validating LAN subnet membership.
func (e *Engine) DHCPLeases(ctx context.Context, req DHCPLeaseRequest) (ActionResult, error) {
	if !e.caps.HasSendcmd || e.cmd == nil {
		return ActionResult{}, errors.New("unsupported_on_device: 当前设备不支持 sendcmd DHCP 管理")
	}
	action := strings.ToLower(strings.TrimSpace(req.Action))
	if action == "" {
		action = "list"
	}

	raw, _, err := e.cmd.Run(ctx, "sendcmd", "1", "DB", "p", "DHCP4sStaticAddr")
	if err != nil {
		return ActionResult{}, fmt.Errorf("读取 DHCP4sStaticAddr 失败: %w", err)
	}
	rows, _ := ParseCSPRows(raw, false)

	if action == "list" {
		return ActionResult{
			OK:      true,
			Summary: fmt.Sprintf("当前共 %d 条静态 DHCP IP 绑定", len(rows)),
			Data:    rows,
		}, nil
	}
	if !req.DryRun {
		if err := e.requireWriteGate(); err != nil {
			return ActionResult{}, err
		}
	}

	mac, err := util.NormalizeMAC(req.MAC)
	if err != nil {
		return ActionResult{}, fmt.Errorf("MAC 地址无效: %w", err)
	}

	var existing *CSPRow
	for i := range rows {
		if strings.EqualFold(strings.TrimSpace(rows[i].Fields["Chaddr"]), mac) {
			existing = &rows[i]
			break
		}
	}

	var changes []ChangeItem
	switch action {
	case "delete":
		if existing == nil {
			return ActionResult{}, fmt.Errorf("未找到 MAC %s 的静态 DHCP 绑定", mac)
		}
		changes = append(changes, ChangeItem{
			Kind:      "csp_del_row",
			Key:       "csp:DHCP4sStaticAddr:" + mac,
			Table:     "DHCP4sStaticAddr",
			Row:       existing.No,
			Before:    existing.Fields["Yiaddr"],
			After:     "",
			RowFields: cloneStringMap(existing.Fields),
		})
	case "upsert":
		ip, err := e.validateLANClientIP(req.IP)
		if err != nil {
			return ActionResult{}, err
		}
		// Reject duplicate IP assigned to another MAC.
		for _, r := range rows {
			if strings.TrimSpace(r.Fields["Yiaddr"]) == ip && !strings.EqualFold(strings.TrimSpace(r.Fields["Chaddr"]), mac) {
				return ActionResult{}, fmt.Errorf("IP %s 已被其他静态绑定占用", ip)
			}
		}
		alias := strings.TrimSpace(req.Name)
		if alias == "" {
			alias = "zteplus-" + strings.ReplaceAll(mac[9:], ":", "")
		}
		if len(alias) > 32 || strings.ContainsAny(alias, "\"'<>\r\n\t") {
			return ActionResult{}, errors.New("静态绑定名称无效（限 32 字符且不含特殊引号）")
		}
		if existing != nil {
			origRow := cloneStringMap(existing.Fields)
			if existing.Fields["Yiaddr"] != ip {
				changes = append(changes, ChangeItem{
					Kind: "csp_set", Key: fmt.Sprintf("csp:DHCP4sStaticAddr:%s:Yiaddr", mac),
					Table: "DHCP4sStaticAddr", Row: existing.No, Field: "Yiaddr",
					Before: existing.Fields["Yiaddr"], After: ip,
					RowFields: origRow,
				})
			}
			if existing.Fields["Alias"] != alias {
				changes = append(changes, ChangeItem{
					Kind: "csp_set", Key: fmt.Sprintf("csp:DHCP4sStaticAddr:%s:Alias", mac),
					Table: "DHCP4sStaticAddr", Row: existing.No, Field: "Alias",
					Before: existing.Fields["Alias"], After: alias,
					RowFields: origRow,
				})
			}
			if existing.Fields["Enable"] != "1" {
				changes = append(changes, ChangeItem{
					Kind: "csp_set", Key: fmt.Sprintf("csp:DHCP4sStaticAddr:%s:Enable", mac),
					Table: "DHCP4sStaticAddr", Row: existing.No, Field: "Enable",
					Before: existing.Fields["Enable"], After: "1",
					RowFields: origRow,
				})
			}
		} else {
			changes = append(changes, ChangeItem{
				Kind:  "csp_add_row",
				Key:   "csp:DHCP4sStaticAddr:" + mac,
				Table: "DHCP4sStaticAddr",
				After: ip,
				RowFields: map[string]string{
					"Enable":    "1",
					"Alias":     alias,
					"Chaddr":    mac,
					"Yiaddr":    ip,
					"IPRouters": e.routerIP,
				},
			})
		}
	default:
		return ActionResult{}, fmt.Errorf("不支持的 action %q（仅支持 list / upsert / delete）", action)
	}

	summary := fmt.Sprintf("静态 DHCP 绑定 %s (%s)", action, mac)
	if req.DryRun {
		return ActionResult{OK: true, DryRun: true, Summary: "预览：" + summary, Changes: changes}, nil
	}
	return e.startTransaction(ctx, "stock_dhcp_leases", "dhcp", summary, changes, true, -1, "")
}

// forbiddenForwardPorts permanently blocks exposing router management and
// reserved local service ports on WAN regardless of Level-3 unlock status.
var forbiddenForwardPorts = map[int]bool{
	22: true, 23: true, 53: true, 80: true, 443: true,
	7890: true, 7892: true, 8085: true, 8086: true, 9090: true, 9099: true,
}

func (e *Engine) portForwardTable(ctx context.Context) string {
	if e.caps.CSPTables["NatPtMapping"] {
		return "NatPtMapping"
	}
	// If startup capability probe timed out/returned empty, live-probe NatPtMapping
	// on demand before falling back to legacy FWPM.
	if len(e.caps.CSPTables) == 0 && e.cmd != nil {
		if raw, _, err := e.cmd.Run(ctx, "sendcmd", "1", "DB", "p", "NatPtMapping"); err == nil && strings.Contains(string(raw), `name="NatPtMapping"`) {
			return "NatPtMapping"
		}
	}
	return "FWPM"
}

func nextNatPtMappingViewName(rows []CSPRow) string {
	const defaultPrefix = "DEV.NAT.PtMapping"
	prefix := ""
	maxID := 0
	for _, r := range rows {
		vn := strings.TrimSpace(r.Fields["ViewName"])
		if vn == "" {
			continue
		}
		digitStart := len(vn)
		for digitStart > 0 && vn[digitStart-1] >= '0' && vn[digitStart-1] <= '9' {
			digitStart--
		}
		if digitStart == 0 || digitStart == len(vn) {
			continue
		}
		n, err := strconv.Atoi(vn[digitStart:])
		if err != nil {
			continue
		}
		if prefix == "" {
			prefix = vn[:digitStart]
		}
		if n > maxID {
			maxID = n
		}
	}
	if prefix == "" {
		prefix = defaultPrefix
	}
	return fmt.Sprintf("%s%d", prefix, maxID+1)
}

// PortForward manages whitelisted LAN port forwarding rules (preferring active
// TR-181 NatPtMapping when available, falling back to legacy FWPM) and UPnP
// toggle (UPnPCfg) while permanently blocking router management ports.
func (e *Engine) PortForward(ctx context.Context, req PortForwardRequest) (ActionResult, error) {
	if !e.caps.HasSendcmd || e.cmd == nil {
		return ActionResult{}, errors.New("unsupported_on_device: 当前设备不支持 sendcmd 端口转发管理")
	}
	action := strings.ToLower(strings.TrimSpace(req.Action))
	if action == "" {
		action = "list"
	}

	table := e.portForwardTable(ctx)
	useNatPt := table == "NatPtMapping"
	nameField, hostField, portField := "Name", "InternalHost", "MinExtPort"
	if useNatPt {
		nameField, hostField, portField = "Alias", "InternalClient", "ExternPort"
	}

	fwRaw, _, err := e.cmd.Run(ctx, "sendcmd", "1", "DB", "p", table)
	if err != nil {
		return ActionResult{}, fmt.Errorf("读取 %s 失败: %w", table, err)
	}
	fwRows, _ := ParseCSPRows(fwRaw, false)
	upnpEnabled := false
	if uRaw, _, err := e.cmd.Run(ctx, "sendcmd", "1", "DB", "p", "UPnPCfg"); err == nil {
		if uRows, _ := ParseCSPRows(uRaw, false); len(uRows) > 0 {
			upnpEnabled = uRows[0].Fields["EnableUPnPIGD"] == "1"
		}
	}

	if action == "list" {
		return ActionResult{
			OK:      true,
			Summary: fmt.Sprintf("当前共 %d 条端口转发规则（%s），UPnP=%v", len(fwRows), table, upnpEnabled),
			Data:    map[string]any{"table": table, "rules": fwRows, "upnp_enabled": upnpEnabled},
		}, nil
	}
	if !req.DryRun {
		if err := e.requireWriteGate(); err != nil {
			return ActionResult{}, err
		}
	}

	var changes []ChangeItem
	switch action {
	case "set_upnp":
		if req.UPnPEnabled == nil {
			return ActionResult{}, errors.New("set_upnp 需要提供 upnp_enabled")
		}
		before := "0"
		if upnpEnabled {
			before = "1"
		}
		after := "0"
		if *req.UPnPEnabled {
			after = "1"
		}
		if before != after {
			changes = append(changes, ChangeItem{
				Kind: "csp_set", Key: "csp:UPnPCfg:0:EnableUPnPIGD",
				Table: "UPnPCfg", Row: 0, Field: "EnableUPnPIGD",
				Before: before, After: after,
			})
		}
	case "delete":
		name := strings.TrimSpace(req.Name)
		if name == "" {
			return ActionResult{}, errors.New("delete 需要提供规则名称 name")
		}
		var target *CSPRow
		for i := range fwRows {
			if strings.EqualFold(strings.TrimSpace(fwRows[i].Fields[nameField]), name) {
				target = &fwRows[i]
				break
			}
		}
		if target == nil {
			return ActionResult{}, fmt.Errorf("未找到端口转发规则 %q", name)
		}
		changes = append(changes, ChangeItem{
			Kind:      "csp_del_row",
			Key:       fmt.Sprintf("csp:%s:%s", table, strings.ToLower(name)),
			Table:     table,
			Row:       target.No,
			Before:    target.Fields[hostField] + ":" + target.Fields[portField],
			RowFields: cloneStringMap(target.Fields),
		})
	case "upsert":
		name := strings.TrimSpace(req.Name)
		if name == "" || len(name) > 32 || strings.ContainsAny(name, "\"'<>\r\n\t") {
			return ActionResult{}, errors.New("端口转发规则名称无效（1..32 字符且不含引号）")
		}
		proto := strings.ToUpper(strings.TrimSpace(req.Protocol))
		if proto == "" {
			proto = "TCP"
		}
		protoCSP, ok := fwpmProtocolToCSP(proto)
		if !ok {
			return ActionResult{}, errors.New("protocol 仅支持 TCP / UDP / BOTH")
		}
		protoNorm := map[string]string{"0": "TCP", "1": "UDP", "2": "BOTH"}[protoCSP]
		ip, err := e.validateLANClientIP(req.InternalIP)
		if err != nil {
			return ActionResult{}, err
		}
		extStart := req.ExternalPort
		extEnd := req.ExternalEnd
		if extEnd == 0 {
			extEnd = extStart
		}
		intStart := req.InternalPort
		if intStart == 0 {
			intStart = extStart
		}
		intEnd := req.InternalEnd
		if intEnd == 0 {
			intEnd = intStart + (extEnd - extStart)
		}
		if extStart < 1 || extEnd > 65535 || extStart > extEnd || intStart < 1 || intEnd > 65535 || intStart > intEnd {
			return ActionResult{}, errors.New("端口范围无效（须在 1..65535 且起始端口 <= 结束端口）")
		}
		for p := range forbiddenForwardPorts {
			if p >= extStart && p <= extEnd {
				return ActionResult{}, fmt.Errorf("安全红线禁止将路由器管理/控制端口 %d 映射到外网", p)
			}
		}
		en := "1"
		if req.Enabled != nil && !*req.Enabled {
			en = "0"
		}
		var fields map[string]string
		if useNatPt {
			// Active TR-181 NatPtMapping schema read by cspd fw_core_mgr (fwPmStart/fwPmRuleSetup).
			fields = map[string]string{
				"Enable":               en,
				"Alias":                name,
				"AllInterface":         "1",
				"Protocol":             protoNorm,
				"ExternPort":           strconv.Itoa(extStart),
				"ExternPortEndRange":   strconv.Itoa(extEnd),
				"InternalClient":       ip,
				"InternalPort":         strconv.Itoa(intStart),
				"InternalPortEndRange": strconv.Itoa(intEnd),
			}
		} else {
			// Legacy FWPM.Protocol is CSP DB domain type 14 (uint32 enum): 0=TCP, 1=UDP, 2=BOTH.
			fields = map[string]string{
				"Enable":       en,
				"Name":         name,
				"Protocol":     protoCSP,
				"MinExtPort":   strconv.Itoa(extStart),
				"MaxExtPort":   strconv.Itoa(extEnd),
				"InternalHost": ip,
				"MinIntPort":   strconv.Itoa(intStart),
				"MaxIntPort":   strconv.Itoa(intEnd),
			}
		}
		var existing *CSPRow
		for i := range fwRows {
			if strings.EqualFold(strings.TrimSpace(fwRows[i].Fields[nameField]), name) {
				existing = &fwRows[i]
				break
			}
		}
		if existing != nil {
			origRow := cloneStringMap(existing.Fields)
			fKeys := make([]string, 0, len(fields))
			for k := range fields {
				fKeys = append(fKeys, k)
			}
			sort.Strings(fKeys)
			for _, k := range fKeys {
				if existing.Fields[k] != fields[k] {
					changes = append(changes, ChangeItem{
						Kind: "csp_set", Key: fmt.Sprintf("csp:%s:%s:%s", table, strings.ToLower(name), k),
						Table: table, Row: existing.No, Field: k,
						Before: existing.Fields[k], After: fields[k],
						RowFields: origRow,
					})
				}
			}
		} else {
			if useNatPt {
				fields["ViewName"] = nextNatPtMappingViewName(fwRows)
			}
			changes = append(changes, ChangeItem{
				Kind:      "csp_add_row",
				Key:       fmt.Sprintf("csp:%s:%s", table, strings.ToLower(name)),
				Table:     table,
				After:     fmt.Sprintf("%s %d-%d -> %s:%d-%d", protoNorm, extStart, extEnd, ip, intStart, intEnd),
				RowFields: fields,
			})
		}
	default:
		return ActionResult{}, fmt.Errorf("不支持的 action %q（仅支持 list / upsert / delete / set_upnp）", action)
	}

	summary := fmt.Sprintf("端口转发 / UPnP 调优 (%s)", action)
	cspReloadNote := "该改动通过原厂 CSP 数据库下发；如原厂防火墙/UPnP 守护进程未即时热重载，请确认保留落盘后重启路由器使其生效"
	if req.DryRun {
		return ActionResult{OK: true, DryRun: true, Summary: "预览：" + summary, Changes: changes, Warnings: []string{cspReloadNote}}, nil
	}
	res, err := e.startTransaction(ctx, "stock_port_forward", "port_forward", summary, changes, true, -1, "")
	if err != nil {
		return ActionResult{}, err
	}
	res.Warnings = append(res.Warnings, cspReloadNote)
	return res, nil
}

func fwpmProtocolToCSP(proto string) (string, bool) {
	switch strings.ToUpper(strings.TrimSpace(proto)) {
	case "TCP", "0":
		return "0", true
	case "UDP", "1":
		return "1", true
	case "BOTH", "2":
		return "2", true
	default:
		return "", false
	}
}

// SystemPrefs adjusts non-disconnecting stock preferences (LED, dynQoS).
func (e *Engine) SystemPrefs(ctx context.Context, req SystemPrefsRequest) (ActionResult, error) {
	if !req.DryRun {
		if err := e.requireWriteGate(); err != nil {
			return ActionResult{}, err
		}
	}
	if !e.caps.HasSendcmd || e.cmd == nil {
		return ActionResult{}, errors.New("unsupported_on_device: 当前设备不支持 sendcmd 系统偏好配置")
	}

	var changes []ChangeItem
	if req.LEDEnabled != nil {
		raw, _, err := e.cmd.Run(ctx, "sendcmd", "1", "DB", "p", "LEDCfg")
		if err != nil {
			return ActionResult{}, fmt.Errorf("读取 LEDCfg 失败: %w", err)
		}
		rows, _ := ParseCSPRows(raw, false)
		if len(rows) == 0 {
			return ActionResult{}, errors.New("unsupported_on_device: 当前机型无 LEDCfg 表")
		}
		after := "0"
		if *req.LEDEnabled {
			after = "1"
		}
		if rows[0].Fields["EnableLEDCfg"] != after {
			changes = append(changes, ChangeItem{
				Kind: "csp_set", Key: "csp:LEDCfg:0:EnableLEDCfg",
				Table: "LEDCfg", Row: 0, Field: "EnableLEDCfg",
				Before: rows[0].Fields["EnableLEDCfg"], After: after,
			})
		}
		// Keep LedTimerCfg.0.LedSchedule in sync when present on models such as
		// BE5100 (4B8) and BE7200 Pro+ (8B4), matching stock Web UI behavior.
		if rawTimer, _, timerErr := e.cmd.Run(ctx, "sendcmd", "1", "DB", "p", "LedTimerCfg"); timerErr == nil {
			if tRows, _ := ParseCSPRows(rawTimer, false); len(tRows) > 0 {
				if prevSched, hasField := tRows[0].Fields["LedSchedule"]; hasField && prevSched != after {
					changes = append(changes, ChangeItem{
						Kind: "csp_set", Key: "csp:LedTimerCfg:0:LedSchedule",
						Table: "LedTimerCfg", Row: 0, Field: "LedSchedule",
						Before: prevSched, After: after,
					})
				}
			}
		}
	}

	if req.DynQoSEnabled != nil || req.DynQoSUpMbps != nil || req.DynQoSDownMbps != nil {
		raw, _, err := e.cmd.Run(ctx, "sendcmd", "1", "DB", "p", "dynQoS")
		if err != nil {
			return ActionResult{}, fmt.Errorf("读取 dynQoS 失败: %w", err)
		}
		rows, _ := ParseCSPRows(raw, false)
		if len(rows) == 0 {
			return ActionResult{}, errors.New("unsupported_on_device: 当前机型无 dynQoS 表")
		}
		r := rows[0]
		if req.DynQoSEnabled != nil {
			after := "0"
			if *req.DynQoSEnabled {
				after = "1"
			}
			if r.Fields["Enable"] != after {
				changes = append(changes, ChangeItem{
					Kind: "csp_set", Key: "csp:dynQoS:0:Enable",
					Table: "dynQoS", Row: 0, Field: "Enable",
					Before: r.Fields["Enable"], After: after,
				})
			}
		}
		if req.DynQoSUpMbps != nil {
			if *req.DynQoSUpMbps < 10 || *req.DynQoSUpMbps > 10000 {
				return ActionResult{}, errors.New("dyn_qos_up_mbps 需在 10..10000 Mbps 内")
			}
			after := strconv.Itoa(*req.DynQoSUpMbps)
			if r.Fields["UpRate"] != after {
				changes = append(changes, ChangeItem{
					Kind: "csp_set", Key: "csp:dynQoS:0:UpRate",
					Table: "dynQoS", Row: 0, Field: "UpRate",
					Before: r.Fields["UpRate"], After: after,
				})
			}
		}
		if req.DynQoSDownMbps != nil {
			if *req.DynQoSDownMbps < 10 || *req.DynQoSDownMbps > 10000 {
				return ActionResult{}, errors.New("dyn_qos_down_mbps 需在 10..10000 Mbps 内")
			}
			after := strconv.Itoa(*req.DynQoSDownMbps)
			if r.Fields["DownRate"] != after {
				changes = append(changes, ChangeItem{
					Kind: "csp_set", Key: "csp:dynQoS:0:DownRate",
					Table: "dynQoS", Row: 0, Field: "DownRate",
					Before: r.Fields["DownRate"], After: after,
				})
			}
		}
	}

	summary := fmt.Sprintf("调整 %d 项原厂系统偏好（LED / QoS）", len(changes))
	cspReloadNote := "该改动通过原厂 CSP 数据库（LEDCfg / LedTimerCfg / dynQoS）下发，确认保留后会落盘保存；如原厂守护进程（cspd）未即时热重载，重启路由器或在原厂 Web 界面切换保存一次即可立即生效"
	if req.DryRun {
		return ActionResult{OK: true, DryRun: true, Summary: "预览：" + summary, Changes: changes, Warnings: []string{cspReloadNote}}, nil
	}
	res, err := e.startTransaction(ctx, "stock_system_prefs", "system_prefs", summary, changes, true, -1, "")
	if err != nil {
		return ActionResult{}, err
	}
	res.Warnings = append(res.Warnings, cspReloadNote)
	return res, nil
}

func (e *Engine) validateLANClientIP(raw string) (string, error) {
	addr, err := netip.ParseAddr(strings.TrimSpace(raw))
	if err != nil || !addr.Is4() {
		return "", fmt.Errorf("内网 IPv4 地址无效: %q", raw)
	}
	cidr := e.lanCIDR
	if cidr == "" {
		cidr = "192.168.5.0/24"
	}
	pfx, err := netip.ParsePrefix(cidr)
	if err != nil || !pfx.Addr().Is4() {
		return "", fmt.Errorf("路由器 LAN 网段配置无效: %q", cidr)
	}
	if !pfx.Contains(addr) {
		return "", fmt.Errorf("IP %s 不在当前局域网段 %s 内", addr.String(), cidr)
	}
	// Reject true network and broadcast addresses for any IPv4 prefix length.
	masked := pfx.Masked()
	if bits := masked.Bits(); bits < 31 {
		netBytes := masked.Addr().As4()
		netU32 := binary.BigEndian.Uint32(netBytes[:])
		hostMask := uint32(0xffffffff) >> uint(bits)
		bcastU32 := netU32 | hostMask
		addrBytes := addr.As4()
		addrU32 := binary.BigEndian.Uint32(addrBytes[:])
		if addrU32 == netU32 || addrU32 == bcastU32 {
			return "", fmt.Errorf("IP %s 不能为网段地址或广播地址", addr.String())
		}
	}
	// Fail closed if router gateway IP is missing, wildcard, loopback, or outside LAN CIDR.
	gw, err := netip.ParseAddr(strings.TrimSpace(e.routerIP))
	if err != nil || !gw.Is4() || gw.IsUnspecified() || gw.IsLoopback() || !pfx.Contains(gw) {
		return "", errors.New("无法确认路由器有效局域网网关 IP，已安全拒绝写入以保护网关红线")
	}
	if addr == gw {
		return "", fmt.Errorf("安全红线禁止绑定或转发到路由器自身网关 IP（%s）", gw.String())
	}
	return addr.String(), nil
}
