// Package timeline keeps an in-memory, append-only record of host operations.
// It has no persistence, network, authorization or command execution hooks.
package timeline

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"strconv"
	"strings"
	"sync"
	"time"

	"zteplus/internal/clock"
)

const (
	MaxEvents   = 512
	MaxBytes    = 256 << 10
	segmentSize = 16
	// Reserve space for segment header, 16 immutable byte slices and their
	// SHA-256 values. Round encoded bodies up to account for allocation classes.
	segmentOverhead = 1024
	domain          = "zteplus.timeline.event.v1\x00"
)

// No operation takes request text or a dynamic object identifier. Extend the
// vocabulary explicitly when a new trusted source starts emitting events.
func validOperation(kind, result string) bool {
	switch result {
	case "partial", "success", "failed", "pending", "skipped", "rejected", "rolled_back":
	default:
		return false
	}
	switch kind {
	case "system.start", "automation.save", "automation.alert", "automation.sample", "automation.deliver",
		"plugin.install", "plugin.update", "plugin.enable", "plugin.disable", "plugin.start", "plugin.stop", "plugin.exit",
		"plugin.uninstall", "plugin.rollback", "plugin.disable_all", "plugin.recover", "plugin.configure",
		"plugin.mcp", "plugin.authorize", "plugin.revoke", "plugin.trial", "plugin.confirm", "plugin.discard",
		"ota.preview", "ota.apply", "ota.confirm", "ota.rollback",
		"dns.update", "dns.switch", "dns.apply", "dns.rollback",
		"snapshot.create", "snapshot.restore", "snapshot.rollback", "snapshot.delete":
		return true
	}
	return false
}

// Body is the immutable event payload. It is encoded once on admission.
// ParentUnavailable and digests belong to the derived view, not this body.
type Body struct {
	Epoch       string `json:"epoch"`
	Seq         uint64 `json:"seq"`
	ElapsedMS   int64  `json:"elapsed_ms"`
	WallTime    string `json:"wall_time,omitempty"`
	ClockState  string `json:"clock_state"`
	OperationID string `json:"operation_id"`
	ParentSeq   uint64 `json:"parent_seq,omitempty"`
	Actor       string `json:"actor"`
	Origin      string `json:"origin"`
	Kind        string `json:"kind"`
	Subject     string `json:"subject"`
	Result      string `json:"result"`
}

type digest [sha256.Size]byte

func (d digest) text() string { return hex.EncodeToString(d[:]) }

func chain(prev digest, raw []byte) digest {
	h := sha256.New()
	h.Write([]byte(domain))
	h.Write(prev[:])
	var length [8]byte
	binary.BigEndian.PutUint64(length[:], uint64(len(raw)))
	h.Write(length[:])
	h.Write(raw)
	var sum digest
	h.Sum(sum[:0])
	return sum
}

// Ref can only be obtained by appending an accepted event. It does not keep
// the parent record alive and it cannot link two log epochs.
type Ref struct {
	epoch          string
	seq, operation uint64
}

func (r Ref) Sequence() uint64 { return r.seq }

type record struct {
	raw []byte
	sum digest
}
type segment struct {
	first        uint64
	prev         digest
	count, bytes int
	entries      [segmentSize]record
}

// Log is ready to use at its zero value. A single mutex serializes admission,
// clock changes, sequence assignment and publication. Do not copy after use.
type Log struct {
	mu           sync.Mutex
	epoch        string
	started      time.Time
	lastWall     time.Time
	clockState   string
	now          func() time.Time // deterministic clocks in offline tests
	seq, dropped uint64
	tail         digest
	segments     []*segment
	bytes        int
}

func (l *Log) init(start time.Time) {
	if l.epoch != "" {
		return
	}
	var id [16]byte
	rand.Read(id[:])
	l.epoch = hex.EncodeToString(id[:])
	if start.IsZero() {
		start = time.Now()
	}
	l.started = start
	if start.Before(clock.BuildEpoch()) {
		l.clockState = "unset"
	}
}

// Start associates elapsed time with the daemon's monotonic start timestamp.
// A second caller cannot reset the log, its epoch or its clock.
func (l *Log) Start(start time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.init(start)
}

func (l *Log) Append(kind, result string) Ref { return l.Follow(Ref{}, kind, result) }

// Follow appends a related event without changing the original outcome.
// Invalid vocabulary and references from another epoch never consume a seq.
func (l *Log) Follow(parent Ref, kind, result string) Ref {
	return l.Record(parent, kind, result, "host")
}

func validOrigin(origin string) bool {
	switch origin {
	case "host", "panel", "mcp", "rescue", "update", "automatic", "automation":
		return true
	}
	return false
}

// Record admits only host-defined origin labels, never request metadata.
func (l *Log) Record(parent Ref, kind, result, origin string) Ref {
	if !validOrigin(origin) || !validOperation(kind, result) {
		return Ref{}
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.init(time.Time{})
	if parent.seq != 0 && (parent.epoch != l.epoch || parent.seq > l.seq) {
		return Ref{}
	}
	wall := time.Now()
	if l.now != nil {
		wall = l.now()
	}
	elapsed := max(int64(0), time.Since(l.started).Milliseconds())
	stamp, state := "", "wall"
	switch {
	case wall.Before(clock.BuildEpoch()) || wall.Year() > 9999:
		state = "unset"
	case wall.Before(l.lastWall):
		state = "regressed"
	default:
		stamp = wall.UTC().Format(time.RFC3339Nano)
		l.lastWall = wall.UTC()
	}
	if state == "wall" && (l.clockState == "unset" || l.clockState == "regressed") {
		l.add(Ref{}, "clock.corrected", "success", "host", stamp, state, elapsed)
	}
	l.clockState = state
	return l.add(parent, kind, result, origin, stamp, state, elapsed)
}

func (l *Log) add(parent Ref, kind, result, origin, stamp, state string, elapsed int64) Ref {
	seq := l.seq + 1
	operation := parent.operation
	if operation == 0 {
		operation = seq
	}
	subject, _, _ := strings.Cut(kind, ".")
	event := Body{Epoch: l.epoch, Seq: seq, ElapsedMS: elapsed, WallTime: stamp, ClockState: state,
		OperationID: strconv.FormatUint(operation, 10), ParentSeq: parent.seq,
		Actor: "system", Origin: origin, Kind: kind, Subject: subject, Result: result}
	raw, err := json.Marshal(event)
	if err != nil {
		return Ref{}
	}
	r := record{raw: raw, sum: chain(l.tail, raw)}
	charge := (cap(raw) + 63) &^ 63
	fresh := len(l.segments) == 0 || l.segments[len(l.segments)-1].count == segmentSize
	if fresh {
		charge += segmentOverhead
	}
	for seq-l.dropped > MaxEvents || l.bytes+charge > MaxBytes {
		// Fixed vocabularies and segment size bound each segment below MaxBytes.
		retired := l.segments[0]
		l.dropped += uint64(retired.count)
		l.bytes -= retired.bytes
		l.segments[0] = nil
		l.segments = l.segments[1:]
	}
	if fresh {
		l.segments = append(l.segments, &segment{first: seq, prev: l.tail})
	}
	s := l.segments[len(l.segments)-1]
	s.entries[s.count] = r
	s.count++
	s.bytes += charge
	l.bytes += charge
	l.tail = r.sum
	l.seq = seq
	return Ref{l.epoch, seq, operation}
}
