package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/jonreyna/neutron/internal/term"
)

// prompt asks questions on out and reads the answers from in, one
// unbuffered line at a time, so a username, password, and two-factor code
// can all come from one piped input.
type prompt struct {
	// in is where answers are read.
	in *os.File
	// out is where questions are written.
	out io.Writer
}

// line asks question and returns the answer with surrounding space
// trimmed. The answer is echoed as it's typed.
func (p prompt) line(ctx context.Context, question string) (string, error) {

	if err := p.ask(question); err != nil {
		return "", err
	}

	answer, err := term.ReadLineContext(ctx, int(p.in.Fd()))
	if err != nil {
		return "", fmt.Errorf("read answer to %q: %w", strings.TrimSpace(question), err)
	}

	return strings.TrimSpace(string(answer)), nil
}

// secret asks question and returns the answer as typed. On a terminal,
// echo is off while it's typed; other input is read as a plain line. The
// caller clears the returned bytes.
func (p prompt) secret(ctx context.Context, question string) ([]byte, error) {

	if err := p.ask(question); err != nil {
		return nil, err
	}

	fd := int(p.in.Fd())
	if !term.IsTerminal(fd) {
		answer, err := term.ReadLineContext(ctx, fd)
		if err != nil {
			return nil, fmt.Errorf("read answer to %q: %w", strings.TrimSpace(question), err)
		}

		return answer, nil
	}

	answer, err := term.ReadPasswordContext(ctx, fd)

	// With echo off, the Enter key didn't move to a new line.
	if _, werr := io.WriteString(p.out, "\n"); werr != nil && err == nil {
		clear(answer)

		return nil, fmt.Errorf("write newline: %w", werr)
	}

	if err != nil {
		return nil, fmt.Errorf("read answer to %q: %w", strings.TrimSpace(question), err)
	}

	return answer, nil
}

// ask writes question to p.out.
func (p prompt) ask(question string) error {

	if _, err := io.WriteString(p.out, question); err != nil {
		return fmt.Errorf("write prompt: %w", err)
	}

	return nil
}
