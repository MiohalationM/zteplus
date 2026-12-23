package telnet

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"sync"
	"time"
)

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// parser is an incremental RFC 854 filter: it removes IAC sequences, keeps
// partial sequences across reads, and accumulates the replies the peer expects
// for option negotiation.
type parser struct {
	// state is 0 (data), 1 (after IAC), 2 (after IAC+verb), 3 (in SB).
	state byte
	verb  byte
	// sb collects sub-negotiation bytes until IAC SE.
	sb []byte

	out     []byte
	replies []byte
}

func (p *parser) feed(chunk []byte) {
	for _, b := range chunk {
		switch p.state {
		case 0:
			if b == IAC {
				p.state = 1
				continue
			}
			p.out = append(p.out, b)

		case 1:
			switch b {
			case IAC:
				p.out = append(p.out, IAC)
				p.state = 0
			case WILL, WONT, DO, DONT:
				p.verb = b
				p.state = 2
			case SB:
				p.sb = p.sb[:0]
				p.state = 3
			default:
				// Two-byte command (NOP, GA, ...): ignore.
				p.state = 0
			}

		case 2:
			p.negotiate(p.verb, b)
			p.state = 0

		case 3:
			if b == IAC {
				p.state = 4
				continue
			}
			p.sb = append(p.sb, b)

		case 4:
			switch b {
			case SE:
				p.state = 0
			case IAC:
				p.sb = append(p.sb, IAC)
				p.state = 3
			default:
				p.state = 3
			}
		}
	}
}

// negotiate answers one option request.
//
// Accept server-side ECHO/SGA (WILL -> DO) and client-side SGA (DO -> WILL),
// while refusing client-side ECHO (DO ECHO -> WONT ECHO) and all other options
// so a Telnet client never echoes the server's own output back to it.
func (p *parser) negotiate(verb, opt byte) {
	switch verb {
	case WILL:
		if opt == OptionEcho || opt == OptionSGA {
			p.reply(DO, opt)
		} else {
			p.reply(DONT, opt)
		}
	case DO:
		if opt == OptionSGA {
			p.reply(WILL, opt)
		} else {
			p.reply(WONT, opt)
		}
	case WONT, DONT:
		// Nothing to answer.
	}
}

func (p *parser) reply(verb, opt byte) {
	p.replies = append(p.replies, IAC, verb, opt)
}

// take returns and clears the accumulated payload.
func (p *parser) take() []byte {
	if len(p.out) == 0 {
		return nil
	}
	out := p.out
	p.out = nil
	return out
}

// takeReplies returns and clears the pending negotiation replies.
func (p *parser) takeReplies() []byte {
	if len(p.replies) == 0 {
		return nil
	}
	r := p.replies
	p.replies = nil
	return r
}

// reader offers deadline-bounded, predicate-driven reads over a connection.
type reader struct {
	conn net.Conn

	mu  sync.Mutex
	buf []byte
	p   parser
}

func newReader(conn net.Conn) *reader { return &reader{conn: conn} }

// drain discards buffered payload without blocking.
func (r *reader) drain() {
	r.mu.Lock()
	r.buf = r.buf[:0]
	r.p.take()
	r.mu.Unlock()
}

// readUntil accumulates payload until pred matches or the deadline passes.
// A timeout returns ErrTimeout together with everything read so far.
func (r *reader) readUntil(ctx context.Context, deadline time.Time, pred func([]byte) bool) ([]byte, error) {
	chunk := make([]byte, 4096)
	for {
		r.mu.Lock()
		if len(r.buf) > 0 {
			if pred(r.buf) {
				out := r.buf
				r.buf = nil
				r.mu.Unlock()
				return out, nil
			}
		}
		r.mu.Unlock()

		if err := ctx.Err(); err != nil {
			return r.snapshot(), err
		}
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return r.snapshot(), ErrTimeout
		}
		slice := remaining
		if slice > 200*time.Millisecond {
			slice = 200 * time.Millisecond
		}
		_ = r.conn.SetReadDeadline(time.Now().Add(slice))
		n, err := r.conn.Read(chunk)
		if n > 0 {
			r.mu.Lock()
			r.p.feed(chunk[:n])
			if data := r.p.take(); len(data) > 0 {
				r.buf = append(r.buf, data...)
			}
			if replies := r.p.takeReplies(); len(replies) > 0 {
				_ = r.conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
				_, _ = r.conn.Write(replies)
			}
			r.mu.Unlock()
			continue
		}
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			if errors.Is(err, io.EOF) {
				return r.snapshot(), io.EOF
			}
			if cerr := ctx.Err(); cerr != nil {
				return r.snapshot(), cerr
			}
			return r.snapshot(), err
		}
	}
}

func (r *reader) snapshot() []byte {
	r.mu.Lock()
	defer r.mu.Unlock()
	return bytes.Clone(r.buf)
}
