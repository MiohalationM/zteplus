package stocktune

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"time"

	"zteplus/internal/config"
	"zteplus/internal/util"
)

const (
	// MaxJournalBytes strictly bounds stock-tuning-journal.json on JFFS2 flash.
	MaxJournalBytes = 32 << 10
	// MaxJournalEntries caps recent audit history length.
	MaxJournalEntries = 20

	journalFlashHeadroom int64 = 65536
)

// JournalPath returns the on-flash path for stock-tuning-journal.json.
func JournalPath(configDir string) string {
	return filepath.Join(configDir, JournalFilename)
}

// ErrJournalCorrupt indicates stock-tuning-journal.json exists but cannot be
// decoded; callers must fail closed and preserve the original file.
var ErrJournalCorrupt = errors.New("stocktune: 变更日志文件已损坏，已保留原件并锁定写入")

func emptyJournal() Journal {
	return Journal{
		SchemaVersion: 1,
		Baseline:      map[string]BaselineEntry{},
		Entries:       []JournalEntry{},
	}
}

// loadJournalStrict distinguishes first-run absence (os.ErrNotExist) from I/O
// failures and corrupt JSON. It never silently discards a corrupt journal.
func loadJournalStrict(fs FS, configDir string) (Journal, error) {
	if fs == nil {
		fs = OSFS{}
	}
	raw, err := fs.ReadFile(JournalPath(configDir))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return emptyJournal(), nil
		}
		return emptyJournal(), errors.New("stocktune: 无法读取变更日志: " + err.Error())
	}
	var j Journal
	if err := json.Unmarshal(raw, &j); err != nil {
		return emptyJournal(), ErrJournalCorrupt
	}
	if j.SchemaVersion == 0 {
		j.SchemaVersion = 1
	}
	if j.Baseline == nil {
		j.Baseline = map[string]BaselineEntry{}
	}
	if j.Entries == nil {
		j.Entries = []JournalEntry{}
	}
	return j, nil
}

func loadJournal(fs FS, configDir string) Journal {
	j, _ := loadJournalStrict(fs, configDir)
	return j
}

func saveJournal(fs FS, configDir string, j Journal, flashFloor int64, freeFn func(string) (int64, error)) error {
	j.SchemaVersion = 1
	if j.Baseline == nil {
		j.Baseline = map[string]BaselineEntry{}
	}
	if len(j.Entries) > MaxJournalEntries {
		j.Entries = j.Entries[len(j.Entries)-MaxJournalEntries:]
	}
	data, err := util.EncodeJSON(j)
	if err != nil {
		return err
	}
	// If entry bloat pushes over 32 KiB, trim oldest entries while ALWAYS keeping Baseline intact.
	for len(data) > MaxJournalBytes && len(j.Entries) > 1 {
		j.Entries = j.Entries[1:]
		data, err = util.EncodeJSON(j)
		if err != nil {
			return err
		}
	}
	// If a single entry still exceeds 32 KiB, compact its verbose Changes while preserving Baseline.
	if len(data) > MaxJournalBytes && len(j.Entries) > 0 {
		for i := range j.Entries {
			for k := range j.Entries[i].Changes {
				j.Entries[i].Changes[k].RowFields = nil
			}
		}
		data, err = util.EncodeJSON(j)
		if err != nil {
			return err
		}
	}
	if len(data) > MaxJournalBytes && len(j.Entries) > 0 {
		for i := range j.Entries {
			j.Entries[i].Changes = nil
		}
		data, err = util.EncodeJSON(j)
		if err != nil {
			return err
		}
	}
	if len(data) > MaxJournalBytes && len(j.Entries) > 0 {
		j.Entries = []JournalEntry{}
		data, err = util.EncodeJSON(j)
		if err != nil {
			return err
		}
	}
	if len(data) > MaxJournalBytes {
		return errors.New("stocktune: 变更日志超出 32 KiB 闪存上限")
	}

	if freeFn == nil {
		freeFn = util.FreeSpace
	}
	floor := max(flashFloor, config.DefaultFlashFloorBytes)
	need := floor + int64(len(data)) + journalFlashHeadroom
	if free, err := freeFn(configDir); err != nil || free < need {
		return errors.New("stocktune: 闪存剩余空间不足（低于 2.5 MiB 安全底线），已拒绝写入变更日志")
	}

	if fs != nil {
		if _, isOS := fs.(OSFS); !isOS {
			return fs.WriteFile(JournalPath(configDir), data, 0o600)
		}
	}
	if err := os.MkdirAll(configDir, 0o700); err != nil {
		return err
	}
	return util.AtomicWriteFile(JournalPath(configDir), data, 0o600)
}

func isMultiRowCSPTable(table string) bool {
	return table == "DHCP4sStaticAddr" || table == "FWPM" || table == "NatPtMapping"
}

// canonicalRowBaselineKey returns a primary-keyed baseline key for multi-row
// CSP tables (DHCP4sStaticAddr keyed by Chaddr, FWPM keyed by lowercased Name,
// NatPtMapping keyed by lowercased Alias).
func canonicalRowBaselineKey(table string, row map[string]string, fallback string) string {
	switch table {
	case "DHCP4sStaticAddr":
		if mac := strings.ToLower(strings.TrimSpace(row["Chaddr"])); mac != "" {
			return "csp:DHCP4sStaticAddr:" + mac
		}
	case "FWPM":
		if name := strings.ToLower(strings.TrimSpace(row["Name"])); name != "" {
			return "csp:FWPM:" + name
		}
	case "NatPtMapping":
		if alias := strings.ToLower(strings.TrimSpace(row["Alias"])); alias != "" {
			return "csp:NatPtMapping:" + alias
		}
	}
	return fallback
}

// recordBaselineFirstOnly records the original factory value for each change
// ONLY when no baseline has been recorded for that key yet.
// Multi-row tables (DHCP4sStaticAddr, FWPM, NatPtMapping) are keyed by primary
// key (Chaddr / Name / Alias) so row-index shifts, edits after adds, or re-adds
// after deletes never corrupt rollback.
func recordBaselineFirstOnly(j *Journal, changes []ChangeItem, now time.Time) {
	ts := now.UTC().Format(time.RFC3339)
	for _, ch := range changes {
		key := ch.Key
		if isMultiRowCSPTable(ch.Table) && len(ch.RowFields) > 0 {
			key = canonicalRowBaselineKey(ch.Table, ch.RowFields, key)
		}
		if key == "" {
			continue
		}
		if _, exists := j.Baseline[key]; exists {
			continue
		}
		entry := BaselineEntry{
			Table:      ch.Table,
			Row:        ch.Row,
			Field:      ch.Field,
			Path:       ch.Path,
			OrigValue:  ch.Before,
			RecordedAt: ts,
		}
		switch ch.Kind {
		case "csp_add_row":
			entry.Kind = "csp_row_added"
			entry.OrigRow = cloneStringMap(ch.RowFields)
		case "csp_del_row":
			entry.Kind = "csp_row_deleted"
			entry.OrigRow = cloneStringMap(ch.RowFields)
		case "csp_set":
			if isMultiRowCSPTable(ch.Table) && len(ch.RowFields) > 0 {
				entry.Kind = "csp_row_updated"
				entry.Field = ""
				entry.OrigValue = ""
				entry.OrigRow = cloneStringMap(ch.RowFields)
			} else {
				entry.Kind = ch.Kind
			}
		default:
			entry.Kind = ch.Kind
		}
		j.Baseline[key] = entry
	}
}

func cloneStringMap(m map[string]string) map[string]string {
	if len(m) == 0 {
		return nil
	}
	out := make(map[string]string, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}
