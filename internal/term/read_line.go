//go:build linux

package term

import (
	"context"
	"errors"
	"fmt"
)

// ErrLineTooLong reports a line longer than [maxLineBytes].
var ErrLineTooLong = errors.New("line too long")

// ReadLineContext reads one line from fd, which may be a terminal, a pipe,
// or a file, without changing any terminal settings, and strips the
// trailing newline or carriage return. It reads one byte at a time, so
// whatever follows the newline stays on fd for the next read; several
// prompts can share one input this way. End of input before any byte
// returns [io.EOF].
//
// ReadLineContext returns ctx's cause once ctx is done. The read itself
// keeps waiting in the background until a line arrives or the process
// exits, and then clears what it read.
func ReadLineContext(ctx context.Context, fd int) ([]byte, error) {

	return readLineUntilDone(ctx, fd, ErrLineTooLong, nil)
}

// readLineUntilDone runs [readLineUnbuffered] and returns its result, or ctx's
// cause as soon as ctx is done. A context that can't be canceled reads
// directly, without a goroutine. When finished isn't nil, it's closed once
// the read itself has ended, which is later than the return when ctx was
// canceled; tests wait on it so the abandoned read can't take input meant
// for a file that later reuses fd.
func readLineUntilDone(ctx context.Context, fd int, tooLong error, finished chan<- struct{}) ([]byte, error) {

	if ctx.Done() == nil {
		defer closeIfSet(finished)

		return readLineUnbuffered(fd, tooLong)
	}

	done := make(chan lineResult)

	go func() {

		defer closeIfSet(finished)

		line, err := readLineUnbuffered(fd, tooLong)
		select {
		case done <- lineResult{line: line, err: err}:
		case <-ctx.Done():
			clear(line)
		}
	}()

	select {
	case res := <-done:
		return res.line, res.err
	case <-ctx.Done():
		return nil, fmt.Errorf("read line: %w", context.Cause(ctx))
	}
}

// closeIfSet closes ch unless it's nil.
func closeIfSet(ch chan<- struct{}) {

	if ch != nil {
		close(ch)
	}
}
