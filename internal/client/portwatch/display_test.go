package portwatch

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"warden/internal/client/terminal"
)

func TestWatchWithDisplayNegotiatesFullScreenAfterEnteringRaw(t *testing.T) {
	rawErr := errors.New("raw setup failed")
	modeErr := errors.New("full-screen mode rejected")
	restoreErr := errors.New("restore failed")
	for _, tc := range []struct {
		name       string
		vt         bool
		rawErr     error
		modeErr    error
		restoreErr error
	}{
		{name: "full-screen mode enabled", vt: true},
		{name: "full-screen mode rejected", vt: true, modeErr: modeErr},
		{name: "full-screen mode rejected and restore failed", vt: true, modeErr: modeErr, restoreErr: restoreErr},
		{name: "VT unavailable"},
		{name: "VT unavailable and restore failed", restoreErr: restoreErr},
		{name: "raw setup failed", rawErr: rawErr},
		{name: "raw setup and restore failed", rawErr: rawErr, restoreErr: restoreErr},
	} {
		t.Run(tc.name, func(t *testing.T) {
			terminalFailed := tc.rawErr != nil || tc.restoreErr != nil
			var polls atomic.Int32
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			session := &negotiatingWatchSession{vt: tc.vt, rawErr: tc.rawErr, modeErr: tc.modeErr, restoreErr: tc.restoreErr}
			var output bytes.Buffer
			out := watchOutputFunc(func(p []byte) (int, error) {
				if bytes.ContainsRune(p, '\x1b') {
					if !session.SupportsANSI() || !session.fullScreen {
						t.Errorf("escape sequence written before full-screen mode was enabled: %q", p)
					}
				} else if !session.restored {
					t.Errorf("plain output written before terminal restore: %q", p)
				}
				if !terminalFailed && (bytes.Contains(p, []byte("Host process name")) || bytes.Contains(p, []byte("port-watch: watching"))) {
					cancel()
				}
				return output.Write(p)
			})
			err := watchWithDisplay(ctx, "profile", "3000", out, func() (terminal.Session, error) {
				return session, nil
			}, func(ctx context.Context, _ func([]portRow)) error {
				polls.Add(1)
				<-ctx.Done()
				return nil
			})
			if !terminalFailed && err != nil {
				t.Errorf("watchWithDisplay error = %v, want nil", err)
			}
			var rejectedModeErr error
			if tc.restoreErr != nil {
				rejectedModeErr = tc.modeErr
			}
			for _, want := range []error{tc.rawErr, rejectedModeErr, tc.restoreErr} {
				if want != nil && !errors.Is(err, want) {
					t.Errorf("watchWithDisplay error = %v, want it to include %v", err, want)
				}
			}
			got := output.String()
			switch {
			case tc.vt && tc.modeErr == nil:
				for _, want := range []string{"\x1b[?1049h", "Host process name", "\x1b[?1049l"} {
					if !strings.Contains(got, want) {
						t.Errorf("missing %q in %q", want, got)
					}
				}
			case terminalFailed:
				if got != "" || polls.Load() != 0 {
					t.Errorf("terminal failure started plain watch: output = %q, polls = %d", got, polls.Load())
				}
			default:
				if strings.ContainsRune(got, '\x1b') || !strings.Contains(got, "port-watch: watching") {
					t.Errorf("expected plain fallback without escapes, got %q", got)
				}
			}
			if want := tc.vt && tc.rawErr == nil; (session.modeCalls == 1) != want || session.modeCalls > 1 {
				t.Errorf("EnableFullScreenOutput called %d times; want one call = %v", session.modeCalls, want)
			}
			if session.rawCalls != 1 || session.restoreCalls != 1 {
				t.Errorf("EnterRaw called %d times, Restore called %d times; want one each", session.rawCalls, session.restoreCalls)
			}
		})
	}
}

type negotiatingWatchSession struct {
	viewSession
	vt, fullScreen                    bool
	rawErr, modeErr, restoreErr       error
	rawCalls, modeCalls, restoreCalls int
}

func (s *negotiatingWatchSession) EnterRaw() error {
	s.rawCalls++
	if s.rawErr != nil {
		return s.rawErr
	}
	return s.viewSession.EnterRaw()
}

func (s *negotiatingWatchSession) SupportsANSI() bool { return s.vt && s.raw && !s.restored }

func (s *negotiatingWatchSession) EnableFullScreenOutput() error {
	s.modeCalls++
	if !s.SupportsANSI() {
		return errors.New("attempted full-screen mode before VT was enabled")
	}
	s.fullScreen = s.modeErr == nil
	return s.modeErr
}

func (s *negotiatingWatchSession) Restore() error {
	s.restoreCalls++
	if s.restoreErr != nil {
		return s.restoreErr
	}
	return s.viewSession.Restore()
}

type watchOutputFunc func([]byte) (int, error)

func (f watchOutputFunc) Write(p []byte) (int, error) { return f(p) }
