package rpkghost

import (
	"bytes"
	"strings"
)

// LogDelta holds complete, redacted lines only. Commit after durable
// publication, never while holding a ring or process-manager lock.
type LogDelta struct {
	ID     string
	Lines  []string
	Lost   uint64
	Commit func()
}

func (m *Manager) PendingLogs() []LogDelta {
	m.mu.Lock()
	defer m.mu.Unlock()
	var pending []LogDelta
	budget, lines := logBufferBytes, 256
	// Rotate the first producer when a busy ring consumed the batch.
	start := m.logStart
	for n := range m.order {
		i := (start + n) % len(m.order)
		id := m.order[i]
		p := m.plugins[id]
		l := p.logs
		l.mu.Lock()
		if l.archived == l.written {
			l.mu.Unlock()
			continue
		}
		base := l.written - uint64(len(l.buf))
		pos := max(base, l.archived)
		b := l.buf[pos-base:]
		stopped := p.proc == nil && p.startDone == nil
		if pos > l.archived {
			// Never archive a truncated prefix: a credential key may be gone.
			i := bytes.IndexByte(b, '\n')
			if i < 0 && !stopped {
				l.mu.Unlock()
				continue
			}
			if i < 0 {
				i = len(b) - 1
			}
			b = b[i+1:]
			pos += uint64(i + 1)
		}
		lost := pos - l.archived
		if !stopped {
			b = b[:bytes.LastIndexByte(b, '\n')+1]
		}
		raw := bytes.Clone(b[:min(len(b), budget)])
		more := len(b) > len(raw)
		l.mu.Unlock()
		d := LogDelta{ID: id, Lost: lost}
		for line := range bytes.Lines(raw) {
			if lines == 0 || (more && line[len(line)-1] != '\n') {
				break
			}
			text := strings.TrimSuffix(strings.TrimSuffix(string(line), "\n"), "\r")
			d.Lines = append(d.Lines, scrubLogLine(text))
			pos += uint64(len(line))
			lines--
			budget -= len(line)
		}
		if len(d.Lines) > 0 || d.Lost > 0 {
			if len(pending) == 0 {
				m.logStart = (i + 1) % len(m.order)
			}
			d.Commit = func() { l.mu.Lock(); l.archived = max(l.archived, pos); l.mu.Unlock() }
			pending = append(pending, d)
		}
		if budget == 0 || lines == 0 {
			break
		}
	}
	return pending
}
