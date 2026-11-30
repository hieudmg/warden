package wish

import (
	"context"
	"io"
	"strings"
	"sync"
	"time"
	"unicode"

	"golang.org/x/crypto/ssh"
)

type terminalSize struct {
	Cols, Rows, PixelWidth, PixelHeight uint32
}

func (s terminalSize) valid() bool {
	return s.Cols > 0 && s.Cols <= 65535 && s.Rows > 0 && s.Rows <= 65535
}

type terminalPTY struct {
	Term                                string
	Cols, Rows, PixelWidth, PixelHeight uint32
	Modes                               string
}

func (p terminalPTY) size() terminalSize {
	return terminalSize{p.Cols, p.Rows, p.PixelWidth, p.PixelHeight}
}

func (p *terminalPTY) setSize(s terminalSize) {
	p.Cols, p.Rows, p.PixelWidth, p.PixelHeight = s.Cols, s.Rows, s.PixelWidth, s.PixelHeight
}

func parseTerminalPTY(payload []byte) (*terminalPTY, bool) {
	var p terminalPTY
	if ssh.Unmarshal(payload, &p) != nil || len(p.Term) > 128 || len(p.Modes) > 4096 ||
		strings.ContainsFunc(p.Term, unicode.IsControl) {
		return nil, false
	}
	if p.Term == "" {
		p.Term = "dumb"
	}
	if p.Cols == 0 || p.Rows == 0 {
		p.Cols, p.Rows = 80, 24
	}
	if !p.size().valid() {
		return nil, false
	}
	return &p, true
}

type shellTerminal struct {
	ch         ssh.Channel
	input      *terminalInput
	disconnect func()

	mu      sync.Mutex
	pty     terminalPTY
	windows chan struct{}
}

func newShellTerminal(ctx context.Context, ch ssh.Channel, pty terminalPTY, disconnect func()) *shellTerminal {
	return &shellTerminal{
		ch: ch, input: newTerminalInput(ctx, ch), pty: pty,
		windows: make(chan struct{}, 1), disconnect: disconnect,
	}
}

func (t *shellTerminal) snapshot() terminalPTY {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.pty
}

func (t *shellTerminal) resize(payload []byte) bool {
	var size terminalSize
	if ssh.Unmarshal(payload, &size) != nil || !size.valid() {
		return false
	}
	t.mu.Lock()
	t.pty.setSize(size)
	t.mu.Unlock()
	select {
	case t.windows <- struct{}{}:
	default:
	}
	return true
}

// The SSH channel has no read deadline. One bounded read-ahead pump lets
// each mode stop its reads on cancellation without closing caller input or
// leaving a reader competing with the next mode.
type terminalInput struct {
	queue   chan []byte
	pending []byte // Owned by the current prompt, picker or shell (never concurrent).
	skipLF  bool   // The previous prompt consumed CR; swallow the LF of CRLF.
}

func newTerminalInput(ctx context.Context, source io.Reader) *terminalInput {
	in := &terminalInput{queue: make(chan []byte, 1)}
	go func() {
		defer close(in.queue)
		for ctx.Err() == nil {
			buf := make([]byte, 4096)
			n, err := source.Read(buf)
			if n != 0 {
				select {
				case in.queue <- buf[:n]:
				case <-ctx.Done():
					return
				}
			}
			if err != nil {
				return
			}
		}
	}()
	return in
}

func (in *terminalInput) ready(ctx context.Context, block bool, timeout <-chan time.Time) (bool, error) {
	for {
		if err := ctx.Err(); err != nil {
			return false, err
		}
		if len(in.pending) == 0 {
			var next []byte
			var ok bool
			if block {
				select {
				case next, ok = <-in.queue:
				case <-ctx.Done():
					return false, ctx.Err()
				case <-timeout:
					return false, nil
				}
			} else {
				select {
				case next, ok = <-in.queue:
				default:
					return false, nil
				}
			}
			if !ok {
				return false, io.EOF
			}
			in.pending = next
		}
		if in.skipLF {
			in.skipLF = false
			if in.pending[0] == '\n' {
				in.pending = in.pending[1:]
				continue
			}
		}
		return true, nil
	}
}

func (in *terminalInput) read(ctx context.Context, p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if _, err := in.ready(ctx, true, nil); err != nil {
		return 0, err
	}
	n := copy(p, in.pending)
	in.pending = in.pending[n:]
	return n, nil
}

type terminalReader struct {
	ctx   context.Context
	input *terminalInput
}

func (r terminalReader) Read(p []byte) (int, error) { return r.input.read(r.ctx, p) }
