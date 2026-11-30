package wish

import (
	"context"
	"errors"
	"fmt"
	"io"
	"time"

	"warden/internal/client/picker"
)

func (m *Manager) pickShell(ctx context.Context, terminal *shellTerminal) int {
	for ctx.Err() == nil {
		choices, err := m.store.ListWishSSHChoices(ctx)
		if err != nil {
			fmt.Fprint(terminal.ch.Stderr(), "wish xssh: could not load active connections\r\n")
			return 1
		}
		if len(choices) == 0 {
			fmt.Fprint(terminal.ch.Stderr(), "wish xssh: no active SSH connections\r\n")
			return 1
		}
		choice, err := picker.SelectHosted(ctx, pickerTerminal{ctx, terminal}, choices)
		if errors.Is(err, picker.ErrSelectionAborted) || errors.Is(err, io.EOF) {
			return 0
		}
		if err != nil {
			if ctx.Err() == nil {
				fmt.Fprint(terminal.ch.Stderr(), "wish xssh: could not run the connection picker (use an ANSI terminal)\r\n")
			}
			return 1
		}
		m.shellOnProfile(ctx, choice.Name, terminal)
	}
	return 1
}

// Native OpenSSH owns raw mode and restoration; the picker never touches
// the Hub's terminal. Its polling reads from the same queued input as the
// target shell, so selecting a profile doesn't leave a competing reader.
type pickerTerminal struct {
	ctx      context.Context
	terminal *shellTerminal
}

func (p pickerTerminal) EnterRaw() error               { return nil }
func (p pickerTerminal) Restore() error                { return nil }
func (p pickerTerminal) Stdin() io.Reader              { return terminalReader{p.ctx, p.terminal.input} }
func (p pickerTerminal) Stdout() io.Writer             { return p.terminal.ch }
func (p pickerTerminal) Stderr() io.Writer             { return p.terminal.ch.Stderr() }
func (p pickerTerminal) SupportsANSI() bool            { return p.terminal.snapshot().Term != "dumb" }
func (p pickerTerminal) ResizeEvents() <-chan struct{} { return p.terminal.windows }

func (p pickerTerminal) Size() (int, int) {
	s := p.terminal.snapshot()
	// Match Bubble Tea's window limits for caller-provided sizes.
	if s.Cols > 4096 || s.Rows > 4096 || uint64(s.Cols)*uint64(s.Rows) > 1<<20 {
		return 80, 24
	}
	return int(s.Cols), int(s.Rows)
}

func (p pickerTerminal) StdinReadyWithin(d time.Duration) (bool, error) {
	if d <= 0 {
		return p.terminal.input.ready(p.ctx, false, nil)
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	return p.terminal.input.ready(p.ctx, true, timer.C)
}
