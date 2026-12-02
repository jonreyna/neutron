package report

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
)

// SkipWriter appends [SkipRecord] entries as newline-delimited JSON. It is
// safe for concurrent use by pipeline workers.
type SkipWriter struct {
	// mu serializes writes and flushing.
	mu sync.Mutex
	// file is the backing file when opened via OpenSkipWriter, or nil.
	file *os.File
	// buf buffers JSON lines before flushing.
	buf *bufio.Writer
	// count tracks total records written.
	count int64
	// firstErr records the first write error so Close surfaces it.
	firstErr error
}

const (
	// skipDirPerm sets owner-rwx, group-rx permissions for parent dirs.
	skipDirPerm os.FileMode = 0o750
	// skipFilePerm sets owner-rw permissions for skip report files.
	skipFilePerm os.FileMode = 0o600
)

// OpenSkipWriter creates or truncates path for JSONL skip/failure reporting.
func OpenSkipWriter(path string) (*SkipWriter, error) {

	dir := filepath.Dir(path)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, skipDirPerm); err != nil {
			return nil, fmt.Errorf("create skip report directory: %w", err)
		}
	}

	//nolint:gosec // G304: user explicitly passed --skip-report path on CLI
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, skipFilePerm)
	if err != nil {
		return nil, fmt.Errorf("open skip report %s: %w", path, err)
	}

	return &SkipWriter{
		file: f,
		buf:  bufio.NewWriter(f),
	}, nil
}

// NewSkipWriter wraps an arbitrary [io.Writer] for JSONL skip reporting.
func NewSkipWriter(w io.Writer) *SkipWriter {

	return &SkipWriter{buf: bufio.NewWriter(w)}
}

// Write encodes rec as one JSON line.
func (w *SkipWriter) Write(rec SkipRecord) error {

	if w == nil {
		return nil
	}

	line, err := json.Marshal(rec)
	if err != nil {
		return fmt.Errorf("encode skip record: %w", err)
	}

	line = append(line, '\n')

	w.mu.Lock()
	defer w.mu.Unlock()

	if _, writeErr := w.buf.Write(line); writeErr != nil {
		if w.firstErr == nil {
			w.firstErr = fmt.Errorf("write skip record: %w", writeErr)
		}

		return w.firstErr
	}

	w.count++

	return nil
}

// Record writes rec as one JSON line; any write error is retained and
// returned by [SkipWriter.Close].
func (w *SkipWriter) Record(rec SkipRecord) {

	if err := w.Write(rec); err != nil {
		return
	}
}

// Count returns the number of records written so far.
func (w *SkipWriter) Count() int64 {

	if w == nil {
		return 0
	}

	w.mu.Lock()
	n := w.count
	w.mu.Unlock()

	return n
}

// Close flushes buffered JSON lines and closes the backing file if any.
func (w *SkipWriter) Close() error {

	if w == nil {
		return nil
	}

	w.mu.Lock()
	defer w.mu.Unlock()

	flushErr := w.buf.Flush()
	var closeErr error
	if w.file != nil {
		closeErr = w.file.Close()
		w.file = nil
	}

	if w.firstErr != nil {
		return w.firstErr
	}

	if flushErr != nil {
		return fmt.Errorf("flush skip report: %w", flushErr)
	}

	if closeErr != nil {
		return fmt.Errorf("close skip report: %w", closeErr)
	}

	return nil
}
