package timeline

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"time"
)

const format = "zteplus.timeline.v1"

var (
	ErrIntegrity = errors.New("invalid timeline archive")
	ErrGap       = errors.New("timeline checkpoint is outside the retained range")
	ErrEpoch     = errors.New("timeline checkpoint is from a different epoch")
)

// Entry contains the original JSON bytes, base64-encoded by encoding/json.
// Never re-serialize into the digest calculation.
type Entry struct {
	Raw    []byte `json:"raw"`
	Digest string `json:"digest"`
}

type Archive struct {
	Range
	Format        string  `json:"format"`
	Count         int     `json:"count"`
	InitialDigest string  `json:"initial_digest"`
	LatestDigest  string  `json:"latest_digest"`
	Entries       []Entry `json:"entries"`
}

func (l *Log) Export() Archive {
	// The full retained range needs no client cursor, so it cannot expire.
	r, records, prev, _ := l.snapshot(MaxEvents, "", 0)
	if r.Dropped > 0 {
		r.Gap = true
		r.GapReason = "retention"
	}
	a := Archive{Range: r, Format: format, Count: len(records), InitialDigest: prev.text(), Entries: make([]Entry, len(records))}
	for i, rec := range records {
		a.Entries[i] = Entry{Raw: bytes.Clone(rec.raw), Digest: rec.sum.text()}
		prev = rec.sum
	}
	a.LatestDigest = prev.text()
	return a
}

// Checkpoint is meaningful only if stored independently of the daemon.
type Checkpoint struct {
	Epoch  string `json:"epoch"`
	Seq    uint64 `json:"seq"`
	Digest string `json:"digest"`
}

func Verify(a Archive) error {
	_, err := VerifyAfter(a, Checkpoint{})
	return err
}

// VerifyAfter checks the retained chain and an optional previously seen tail.
// A valid copy can be replayed. A different epoch, missing interval or
// conflicting overlap must be acknowledged by the receiver, never merged.
func VerifyAfter(a Archive, seen Checkpoint) (Checkpoint, error) {
	var zero Checkpoint
	if a.Format != format || a.Count != len(a.Entries) || a.Count > MaxEvents || a.Entries == nil ||
		len(a.Epoch) != 32 || len(a.InitialDigest) != 64 || a.NewestSeq < a.Dropped || a.NewestSeq-a.Dropped != uint64(a.Count) {
		return zero, ErrIntegrity
	}
	if epoch, err := hex.DecodeString(a.Epoch); err != nil || hex.EncodeToString(epoch) != a.Epoch {
		return zero, ErrIntegrity
	}
	var prev digest
	if _, err := hex.Decode(prev[:], []byte(a.InitialDigest)); err != nil || prev.text() != a.InitialDigest {
		return zero, ErrIntegrity
	}
	if a.Dropped == 0 {
		if a.Gap || a.GapReason != "" || prev != (digest{}) {
			return zero, ErrIntegrity
		}
	} else if !a.Gap || a.GapReason != "retention" {
		return zero, ErrIntegrity
	}
	if a.Count == 0 {
		if a.OldestSeq != 0 || a.NewestSeq != 0 {
			return zero, ErrIntegrity
		}
	} else if a.OldestSeq != a.Dropped+1 {
		return zero, ErrIntegrity
	}
	var elapsed int64
	var lastWall time.Time
	operations := make([]string, len(a.Entries))
	for i, e := range a.Entries {
		var body Body
		if len(e.Raw) > 1024 || json.Unmarshal(e.Raw, &body) != nil || body.Epoch != a.Epoch ||
			body.Seq != a.OldestSeq+uint64(i) || body.ElapsedMS < elapsed || !validBody(body) {
			return zero, ErrIntegrity
		}
		// v1 records are emitted using exactly this typed encoding. Reject
		// hidden fields and duplicate JSON keys before projecting a replay.
		// The chain below always hashes the original bytes.
		encoded, err := json.Marshal(body)
		if err != nil || !bytes.Equal(encoded, e.Raw) {
			return zero, ErrIntegrity
		}
		if body.ParentSeq >= a.OldestSeq && operations[body.ParentSeq-a.OldestSeq] != body.OperationID {
			return zero, ErrIntegrity
		}
		operations[i] = body.OperationID
		if body.ClockState == "wall" {
			wall, err := time.Parse(time.RFC3339Nano, body.WallTime)
			if err != nil || wall.Before(lastWall) {
				return zero, ErrIntegrity
			}
			lastWall = wall
		}
		elapsed = body.ElapsedMS
		prev = chain(prev, e.Raw)
		if prev.text() != e.Digest {
			return zero, ErrIntegrity
		}
	}
	if a.LatestDigest != prev.text() {
		return zero, ErrIntegrity
	}
	if seen != (Checkpoint{}) {
		if seen.Epoch != a.Epoch {
			return zero, ErrEpoch
		}
		if seen.Seq < a.Dropped || seen.Seq > a.NewestSeq {
			return zero, ErrGap
		}
		want := a.InitialDigest
		if seen.Seq > a.Dropped {
			want = a.Entries[seen.Seq-a.OldestSeq].Digest
		}
		if want != seen.Digest {
			return zero, ErrIntegrity
		}
	}
	return Checkpoint{a.Epoch, a.NewestSeq, a.LatestDigest}, nil
}

func validBody(b Body) bool {
	subject, _, _ := strings.Cut(b.Kind, ".")
	if b.Actor != "system" || !validOrigin(b.Origin) || b.Subject != subject ||
		!(validOperation(b.Kind, b.Result) || (b.Kind == "clock.corrected" && b.Result == "success" && b.ClockState == "wall")) {
		return false
	}
	operation, err := strconv.ParseUint(b.OperationID, 10, 64)
	if err != nil || operation == 0 || strconv.FormatUint(operation, 10) != b.OperationID || b.ParentSeq >= b.Seq ||
		(b.ParentSeq == 0 && operation != b.Seq) || (b.ParentSeq != 0 && operation > b.ParentSeq) {
		return false
	}
	switch b.ClockState {
	case "wall":
		_, err := time.Parse(time.RFC3339Nano, b.WallTime)
		return err == nil && strings.HasSuffix(b.WallTime, "Z")
	case "unset", "regressed":
		return b.WallTime == ""
	}
	return false
}
