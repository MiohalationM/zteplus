package timeline

import (
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"
)

const (
	DefaultLimit = 50
	MaxLimit     = 100
)

var ErrQuery = errors.New("invalid timeline cursor or page size")

type Event struct {
	Body
	PrevDigest        string `json:"prev_digest"`
	Digest            string `json:"digest"`
	ParentUnavailable bool   `json:"parent_unavailable,omitempty"`
}

type Range struct {
	Epoch     string `json:"epoch"`
	OldestSeq uint64 `json:"oldest_seq"`
	NewestSeq uint64 `json:"newest_seq"`
	Dropped   uint64 `json:"dropped"`
	Gap       bool   `json:"gap"`
	GapReason string `json:"gap_reason,omitempty"`
}

type Page struct {
	Range
	Events     []Event `json:"events"`
	NextCursor string  `json:"next_cursor,omitempty"`
}

// Cursors address a specific sequence, so concurrent appends cannot shift
// subsequent pages. Cursors carry no authority and never authenticate readers.
func encodeCursor(epoch string, seq uint64) string {
	var b [24]byte
	hex.Decode(b[:16], []byte(epoch))
	binary.BigEndian.PutUint64(b[16:], seq)
	return base64.RawURLEncoding.EncodeToString(b[:])
}

func parseCursor(cursor string) (string, uint64, error) {
	if cursor == "" {
		return "", 0, nil
	}
	if len(cursor) != 32 {
		return "", 0, ErrQuery
	}
	b, err := base64.RawURLEncoding.DecodeString(cursor)
	if err != nil || len(b) != 24 {
		return "", 0, ErrQuery
	}
	seq := binary.BigEndian.Uint64(b[16:])
	if seq == 0 {
		return "", 0, ErrQuery
	}
	return hex.EncodeToString(b[:16]), seq, nil
}

func (l *Log) bounds() Range {
	r := Range{Epoch: l.epoch, NewestSeq: l.seq, Dropped: l.dropped}
	if l.seq != 0 {
		r.OldestSeq = l.dropped + 1
	}
	return r
}

// Since returns only new, immutable event bodies in sequence order. The
// position belongs to this log instance. A first sequence greater than
// after+1 indicates that the in-memory retention limit was reached.
func (l *Log) Since(after uint64, limit int) (first uint64, bodies []json.RawMessage) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if after >= l.seq {
		return 0, nil
	}
	first = max(l.dropped, after) + 1
	bodies = make([]json.RawMessage, 0, min(uint64(limit), l.seq-first+1))
	for _, s := range l.segments {
		for i := max(first, s.first) - s.first; i < uint64(s.count); i++ {
			if len(bodies) >= limit {
				return first, bodies
			}
			bodies = append(bodies, append(json.RawMessage(nil), s.entries[i].raw...))
		}
	}
	return first, bodies
}

// snapshot captures immutable references under the writer lock. All decoding
// and copying into public response objects happen after releasing the lock.
func (l *Log) snapshot(limit int, epoch string, last uint64) (Range, []record, digest, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.init(time.Time{})
	r := l.bounds()
	switch {
	case epoch == "":
	case epoch != l.epoch:
		r.GapReason = "epoch_changed"
	case last <= r.Dropped:
		r.GapReason = "cursor_expired"
	case last > r.NewestSeq:
		return Range{}, nil, digest{}, ErrQuery
	}
	r.Gap = r.GapReason != ""
	if epoch == "" || r.Gap {
		last = l.seq
	}
	n := min(uint64(limit), last-r.Dropped)
	first := last - n + 1
	records := make([]record, 0, n)
	var anchor digest
	for _, s := range l.segments {
		if last < s.first {
			break
		}
		if first >= s.first+uint64(s.count) {
			continue
		}
		i := max(first, s.first) - s.first
		if len(records) == 0 {
			anchor = s.prev
			if i > 0 {
				anchor = s.entries[i-1].sum
			}
		}
		end := min(uint64(s.count), last-s.first+1)
		records = append(records, s.entries[i:end]...)
	}
	return r, records, anchor, nil
}

// Page returns newest first. An expired cursor starts a fresh page with
// explicit loss metadata so consumers can discard their stale view.
func (l *Log) Page(limit int, cursor string) (Page, error) {
	if limit == 0 {
		limit = DefaultLimit
	}
	if limit < 1 || limit > MaxLimit {
		return Page{}, ErrQuery
	}
	epoch, last, err := parseCursor(cursor)
	if err != nil {
		return Page{}, err
	}
	r, records, anchor, err := l.snapshot(limit, epoch, last)
	if err != nil {
		return Page{}, err
	}
	p := Page{Range: r, Events: make([]Event, len(records))}
	for i, rec := range records {
		e := &p.Events[len(records)-i-1]
		if err := json.Unmarshal(rec.raw, &e.Body); err != nil {
			return Page{}, err
		}
		e.PrevDigest = anchor.text()
		e.Digest = rec.sum.text()
		e.ParentUnavailable = e.ParentSeq != 0 && e.ParentSeq < r.OldestSeq
		anchor = rec.sum
	}
	if len(p.Events) > 0 {
		tail := p.Events[len(p.Events)-1].Seq
		if tail > r.OldestSeq {
			p.NextCursor = encodeCursor(r.Epoch, tail-1)
		}
	}
	return p, nil
}
