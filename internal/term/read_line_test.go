//go:build linux

package term

import (
	"context"
	"errors"
	"io"
	"os"
	"strings"
	"testing"
)

// TestReadLineContext checks that consecutive reads from one pipe each get
// one line, so several prompts can share one input.
func TestReadLineContext(t *testing.T) {

	t.Parallel()

	tests := []struct {
		name    string
		input   string
		want    []string
		wantErr error
	}{
		{
			name:  "three prompts share one input",
			input: "alice@proton.me\nsecret\r\n123456\n",
			want:  []string{"alice@proton.me", "secret", "123456"},
		},
		{name: "a last line without a newline", input: "last", want: []string{"last"}},
		{name: "an empty line", input: "\n", want: []string{""}},
		{name: "no input is EOF", input: "", wantErr: io.EOF},
		{name: "a line too long", input: strings.Repeat("a", maxLineBytes+1) + "\n", wantErr: ErrLineTooLong},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {

			t.Parallel()

			r := pipeWith(t, tc.input)
			ctx := t.Context()

			for i, want := range tc.want {
				got, err := ReadLineContext(ctx, int(r.Fd()))
				if err != nil {
					t.Fatalf("read %d: %v", i, err)
				}

				if string(got) != want {
					t.Fatalf("read %d = %q, want %q", i, got, want)
				}
			}

			if tc.wantErr == nil {
				return
			}

			if _, err := ReadLineContext(ctx, int(r.Fd())); !errors.Is(err, tc.wantErr) {
				t.Fatalf("ReadLineContext error = %v, want %v", err, tc.wantErr)
			}
		})
	}
}

// TestReadContextCanceled checks that both reads return the context's error
// once it's canceled while they wait, and that a password read restores
// echo first.
func TestReadContextCanceled(t *testing.T) {

	t.Parallel()

	tests := []struct {
		name     string
		password bool
	}{
		{name: "a line read on a pipe"},
		{name: "a password read on a terminal", password: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {

			t.Parallel()

			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()

			read := lineReadUnderTest(ctx, t)
			if tc.password {
				read = passwordReadUnderTest(ctx, t)
			}

			finished := make(chan struct{})
			errCh := make(chan error, 1)
			go func() {
				_, err := read.read(finished)
				errCh <- err
			}()

			read.waiting()
			cancel()

			if err := <-errCh; !errors.Is(err, context.Canceled) {
				t.Fatalf("read error = %v, want context.Canceled", err)
			}

			read.checkRestored()

			// The abandoned read must end before cleanup closes its file,
			// or it could read from whatever file reuses the descriptor.
			read.release()
			<-finished
		})
	}
}

// lineReadUnderTest returns a line read on a pipe that waits until its
// write end closes.
func lineReadUnderTest(ctx context.Context, t *testing.T) readUnderTest {

	t.Helper()

	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}

	t.Cleanup(func() { closeFile(t, r) })

	return readUnderTest{
		read: func(finished chan<- struct{}) ([]byte, error) {
			return readLineUntilDone(ctx, int(r.Fd()), ErrLineTooLong, finished)
		},
		waiting:       func() {},
		checkRestored: func() {},
		release:       func() { closeFile(t, w) },
	}
}

// passwordReadUnderTest returns a password read on a pseudo-terminal that
// checks the terminal settings are back to what they were.
func passwordReadUnderTest(ctx context.Context, t *testing.T) readUnderTest {

	t.Helper()

	pty := openPTY(t)
	t.Cleanup(func() { closeFile(t, pty.master) })
	t.Cleanup(func() { closeFile(t, pty.slave) })

	fd := int(pty.slave.Fd())

	before, err := getTermios(fd)
	if err != nil {
		t.Fatalf("getTermios before: %v", err)
	}

	return readUnderTest{
		read:    func(finished chan<- struct{}) ([]byte, error) { return readPasswordUntilDone(ctx, fd, finished) },
		waiting: func() { waitForEchoOff(t, fd) },
		checkRestored: func() {

			after, err := getTermios(fd)
			if err != nil {
				t.Fatalf("getTermios after: %v", err)
			}

			if after.Lflag != before.Lflag || after.Iflag != before.Iflag {
				t.Fatalf("termios after cancel: Lflag %#x, Iflag %#x, want %#x, %#x",
					after.Lflag, after.Iflag, before.Lflag, before.Iflag)
			}
		},
		release: func() {
			if _, err := pty.master.WriteString("late\n"); err != nil {
				t.Errorf("write a line to release the read: %v", err)
			}
		},
	}
}

// pipeWith returns the read end of a pipe holding input, with the write
// end already closed.
func pipeWith(t *testing.T, input string) *os.File {

	t.Helper()

	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}

	t.Cleanup(func() { closeFile(t, r) })

	if _, err := w.WriteString(input); err != nil {
		t.Fatalf("write pipe: %v", err)
	}

	closeFile(t, w)

	return r
}
