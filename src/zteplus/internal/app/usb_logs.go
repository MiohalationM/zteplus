package app

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"zteplus/internal/config"
	"zteplus/internal/rpkghost"
	"zteplus/internal/usbstore"
)

// The existing timeline and per-process rings are the only queues. Keep
// cursors in RAM, advance them only after the whole batch is on its own disk.
type usbLogState struct {
	seq, archived, merged, lost uint64
	problem                     string
}

type usbRow struct {
	Source  string          `json:"source,omitempty"`
	Message string          `json:"message,omitempty"`
	First   string          `json:"first,omitempty"`
	Last    string          `json:"last,omitempty"`
	Count   uint64          `json:"count,omitempty"`
	Event   json.RawMessage `json:"event,omitempty"`
}

func (a *App) SetUSBLogs(volume string, events, plugins bool) error {
	if err := a.pluginMutationError(); err != nil {
		return err
	}
	release, ok := a.TryPackageWork()
	if !ok {
		return rpkghost.ErrBusy
	}
	defer release()
	a.usbBackupMu.Lock()
	defer a.usbBackupMu.Unlock()
	p := a.store.Plugins()
	if volume == "" || p.USBVolumeID != volume {
		return rpkghost.ErrUSBUnavailable
	}
	if p.USBEvents == events && p.USBPluginLogs == plugins {
		return nil
	}
	return a.store.Update(func(c *config.Config) error {
		if c.Plugins.USBVolumeID != volume {
			return rpkghost.ErrUSBUnavailable
		}
		c.Plugins.USBEvents, c.Plugins.USBPluginLogs = events, plugins
		return nil
	})
}

// The existing supervisor only schedules a writer when there is work.
// Keep usbBackupMu until the writer finishes to serialize with eject and
// avoid building up a backlog on slow media.
func (a *App) scheduleUSBLogs(m *rpkghost.Manager) {
	if !a.usbBackupMu.TryLock() {
		return
	}
	write := a.pendingUSBLogs(m)
	if write == nil || a.pluginMutationError() != nil {
		a.usbBackupMu.Unlock()
		return
	}
	go func() {
		defer a.usbBackupMu.Unlock()
		write(usbstore.Volume{}, nil)
	}()
}

func (a *App) flushUSBLogs(m *rpkghost.Manager) {
	a.usbBackupMu.Lock()
	defer a.usbBackupMu.Unlock()
	a.drainUSBLogsLocked(m, usbstore.Volume{}, nil)
}

// Bound shutdown work even if producers are still active. A failed batch
// leaves its cursors untouched and must not spin on an unavailable disk.
func (a *App) drainUSBLogsLocked(m *rpkghost.Manager, vol usbstore.Volume, meta *os.Root) {
	deadline := time.Now().Add(2 * time.Second)
	for i := 0; i < 32 && time.Now().Before(deadline); i++ {
		write := a.pendingUSBLogs(m)
		if write == nil {
			return
		}
		before := a.usbLog
		write(vol, meta)
		if before.archived == a.usbLog.archived && before.lost == a.usbLog.lost {
			return
		}
	}
}

// Eject pins the root before stopping services so the final batch includes
// the stop hooks, without opening a new disk after the volume latch is set.
func (a *App) pendingUSBLogs(m *rpkghost.Manager) func(usbstore.Volume, *os.Root) {
	settings := a.store.Plugins()
	if settings.USBVolumeID == "" {
		return nil
	}
	var first uint64
	var events []json.RawMessage
	var chunks []rpkghost.LogDelta
	if settings.USBEvents {
		first, events = a.events.Since(a.usbLog.seq, 64)
	}
	if settings.USBPluginLogs {
		chunks = m.PendingLogs()
	}
	if len(events)+len(chunks) == 0 {
		return nil
	}
	return func(vol usbstore.Volume, meta *os.Root) {
		st := &a.usbLog
		if meta == nil {
			var err error
			vol, meta, err = a.verifyActiveUSBVolume()
			if err != nil {
				return
			}
			defer meta.Close()
		}
		if vol.VolumeID != settings.USBVolumeID {
			return
		}
		if vol.FreeBytes <= usbstore.MinBindBytes+4096 {
			st.problem = usbstore.ErrInsufficientSpace.Error()
			return
		}
		logs, err := rpkghost.OpenStorageDir(meta, "logs", true)
		if err != nil {
			st.problem = "USB 日志目录不可用"
			return
		}
		defer logs.Close()
		merged, err := writeLogBatch(logs, vol.FreeBytes, a.now().UTC().Format(time.RFC3339), events, chunks)
		if err != nil {
			st.problem = "日志写入失败，将从内存重试"
			if errors.Is(err, usbstore.ErrInsufficientSpace) {
				st.problem = err.Error()
			}
			return
		}
		st.problem = ""
		st.merged += merged
		if len(events) > 0 {
			st.seq = first + uint64(len(events)) - 1
			st.archived += uint64(len(events))
		}
		for _, c := range chunks {
			st.archived += uint64(len(c.Lines))
			st.lost += c.Lost
			c.Commit()
		}
	}
}

// Merge only equal messages from the same plugin in the active segment.
// System operations retain their distinct epoch, sequence, time and outcome.
func writeLogBatch(root *os.Root, free int64, at string, events []json.RawMessage, chunks []rpkghost.LogDelta) (uint64, error) {
	dir, err := root.Open(".")
	if err != nil {
		return 0, err
	}
	names, err := dir.Readdirnames(128)
	dir.Close()
	if err != nil && len(names) == 0 && !errors.Is(err, io.EOF) {
		return 0, err
	}
	if len(names) == 128 {
		return 0, rpkghost.ErrUSBIntegrity
	}
	var files []string
	for _, n := range names {
		if len(n) == 25 && strings.HasPrefix(n, "log-") && strings.HasSuffix(n, ".json") {
			if _, err := strconv.ParseUint(n[4:20], 16, 64); err == nil {
				files = append(files, n)
			}
		}
	}
	slices.Sort(files)
	var rows []usbRow
	var seq uint64
	if len(files) > 0 {
		name := files[len(files)-1]
		seq, _ = strconv.ParseUint(name[4:20], 16, 64)
		info, err := root.Lstat(name)
		if err != nil || !info.Mode().IsRegular() {
			return 0, rpkghost.ErrUSBIntegrity
		}
		// Rotate early to bound write amplification; a large burst can
		// occupy one whole segment without growing the next write.
		if info.Size() < 64<<10 {
			raw, err := rpkghost.ReadStorageFile(root, name, 64<<10)
			if err != nil {
				return 0, err
			}
			if json.Unmarshal(raw, &rows) != nil {
				rows = nil
				seq++
			}
		} else {
			seq++
		}
		if seq == 0 {
			return 0, rpkghost.ErrUSBIntegrity
		}
	} else {
		seq = 1
	}
	index := make(map[[2]string]int, len(rows))
	for i, row := range rows {
		if row.Source != "" {
			index[[2]string{row.Source, row.Message}] = i
		}
	}
	for _, event := range events {
		rows = append(rows, usbRow{Event: event})
	}
	var merged uint64
	for _, chunk := range chunks {
		for _, msg := range chunk.Lines {
			k := [2]string{chunk.ID, msg}
			if i, ok := index[k]; ok {
				rows[i].Count++
				rows[i].Last = at
				merged++
			} else {
				index[k] = len(rows)
				rows = append(rows, usbRow{Source: chunk.ID, Message: msg, First: at, Count: 1})
			}
		}
	}
	if len(events) == 0 && len(index) == 0 {
		return 0, nil
	}
	raw, err := json.Marshal(rows)
	if err != nil {
		return 0, err
	}
	if len(raw) > 1<<20 || free-usbstore.MinBindBytes < int64(len(raw))+4096 {
		return 0, usbstore.ErrInsufficientSpace
	}
	name := fmt.Sprintf("log-%016x.json", seq)
	if err = usbstore.WriteFile(root, name, raw, 0600); err != nil {
		return 0, err
	}
	if len(files) == 0 || name != files[len(files)-1] {
		files = append(files, name)
	}
	for len(files) > 8 {
		if err = root.Remove(files[0]); err != nil {
			break
		}
		files = files[1:]
	}
	return merged, nil
}
