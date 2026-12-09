package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"

	"golang.org/x/term"
)

// errNoTTY is returned when a question cannot be asked because rossh has no
// terminal.
var errNoTTY = errors.New("no terminal to ask on")

// tty is the user's terminal, opened directly (/dev/tty, or CONIN$ and
// CONOUT$ on Windows), so questions work even when stdin or stdout are
// redirected, and fail when there is no terminal at all.
type tty struct {
	in, out *os.File
	// mu keeps one question on the terminal at a time; prompts can come
	// from several hosts at once.
	mu sync.Mutex
}

// terminal returns the terminal, opening it on first use.
func (e *env) terminal() (*tty, error) {
	if e.tty != nil {
		return e.tty, nil
	}
	t, err := openTTY()
	if err != nil {
		return nil, errNoTTY
	}
	if !term.IsTerminal(int(t.in.Fd())) {
		t.close()
		return nil, errNoTTY
	}
	e.tty = t
	return t, nil
}

func (t *tty) close() {
	t.in.Close()
	if t.out != t.in {
		t.out.Close()
	}
}

// ask shows question and reads one line. It returns ctx's error if ctx ends
// first.
func (t *tty) ask(ctx context.Context, question string) (string, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	fmt.Fprint(t.out, question)
	type result struct {
		line string
		err  error
	}
	ch := make(chan result, 1)
	go func() {
		line, err := t.readLine()
		ch <- result{line, err}
	}()
	select {
	case r := <-ch:
		return strings.TrimSpace(r.line), r.err
	case <-ctx.Done():
		fmt.Fprintln(t.out)
		return "", ctx.Err()
	}
}

// readLine reads up to a newline, one byte at a time, so nothing is
// buffered past the line.
func (t *tty) readLine() (string, error) {
	var b strings.Builder
	buf := make([]byte, 1)
	for {
		n, err := t.in.Read(buf)
		if n == 1 {
			if buf[0] == '\n' {
				return strings.TrimSuffix(b.String(), "\r"), nil
			}
			b.WriteByte(buf[0])
		}
		if err != nil {
			return b.String(), err
		}
	}
}

// secret shows prompt and reads a line without echo. The terminal is put
// back as it was even if ctx ends while waiting.
func (t *tty) secret(ctx context.Context, prompt string) ([]byte, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	fd := int(t.in.Fd())
	state, err := term.GetState(fd)
	if err != nil {
		return nil, err
	}
	fmt.Fprint(t.out, prompt)
	type result struct {
		b   []byte
		err error
	}
	ch := make(chan result, 1)
	go func() {
		b, err := term.ReadPassword(fd)
		ch <- result{b, err}
	}()
	select {
	case r := <-ch:
		fmt.Fprintln(t.out)
		return r.b, r.err
	case <-ctx.Done():
		_ = term.Restore(fd, state)
		fmt.Fprintln(t.out)
		return nil, ctx.Err()
	}
}

// confirm asks a yes/no question; --yes answers it. Without a terminal it
// fails unless --yes is set; "no" returns errDeclined.
func (e *env) confirm(question string) error {
	if e.opts.yes {
		return nil
	}
	t, err := e.terminal()
	if err != nil {
		return fmt.Errorf("%s: confirmation needed, but there is %w; rerun with --yes", strings.TrimSuffix(question, "?"), errNoTTY)
	}
	ans, err := t.ask(e.ctx, question+" [y/N] ")
	if errors.Is(err, io.EOF) {
		return errDeclined // no answer is no
	}
	if err != nil {
		return err
	}
	switch strings.ToLower(ans) {
	case "y", "yes":
		return nil
	}
	return errDeclined
}
