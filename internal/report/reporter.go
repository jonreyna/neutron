package report

import (
	"fmt"
	"io"
	"strings"
	"sync"
	"time"

	"github.com/jonreyna/neutron/internal/pipeline"
)

// Reporter writes past-tense diagnostic log lines and optional single-line
// terminal status updates to stderr without interleaving them. Reporter is
// safe for concurrent use.
type Reporter struct {
	// mu serializes all writes to out.
	mu sync.Mutex
	// out receives status lines and logs (typically stderr).
	out io.Writer
	// tty enables in-place carriage-return status updates.
	tty bool
	// statusLen tracks the width of the currently displayed status line.
	statusLen int
}

const (
	// secondsPerMinute converts throughput rates to per-minute figures.
	secondsPerMinute = 60.0
	// bytesPerMiB formats byte counts in MiB.
	bytesPerMiB = 1 << 20
	// minElapsedSeconds prevents division by zero on sub-millisecond runs.
	minElapsedSeconds = 0.001
)

// NewReporter constructs a plain-stream [Reporter] writing to out.
func NewReporter(out io.Writer) *Reporter {

	if out == nil {
		out = io.Discard
	}

	return &Reporter{out: out}
}

// NewTTYReporter constructs an interactive-terminal [Reporter] that renders
// in-place status updates and clears them before printing log lines.
func NewTTYReporter(out io.Writer) *Reporter {

	if out == nil {
		out = io.Discard
	}

	return &Reporter{out: out, tty: true}
}

// Status updates the single-line status bar when r is attached to a TTY.
// Non-TTY writers ignore status updates so log files stay clean.
func (r *Reporter) Status(line string) {

	if r == nil || !r.tty {
		return
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	pad := ""
	if len(line) < r.statusLen {
		pad = strings.Repeat(" ", r.statusLen-len(line))
	}

	if _, err := fmt.Fprintf(r.out, "\r%s%s", line, pad); err == nil {
		r.statusLen = len(line)
	}
}

// Log clears any active TTY status line before printing a past-tense log
// line ending with a newline.
func (r *Reporter) Log(format string, args ...any) error {

	if r == nil {
		return nil
	}

	msg := fmt.Sprintf(format, args...)

	r.mu.Lock()
	defer r.mu.Unlock()

	if err := r.clearStatusLocked(); err != nil {
		return err
	}

	if _, err := fmt.Fprintln(r.out, msg); err != nil {
		return fmt.Errorf("write log line: %w", err)
	}

	return nil
}

// ClearStatus erases any active TTY status line before printing final output.
func (r *Reporter) ClearStatus() error {

	if r == nil {
		return nil
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	return r.clearStatusLocked()
}

// clearStatusLocked clears the active status line on r.out. Caller holds r.mu.
func (r *Reporter) clearStatusLocked() error {

	if !r.tty || r.statusLen == 0 {
		return nil
	}

	clearStr := "\r" + strings.Repeat(" ", r.statusLen) + "\r"
	r.statusLen = 0
	if _, err := io.WriteString(r.out, clearStr); err != nil {
		return fmt.Errorf("clear status line: %w", err)
	}

	return nil
}

// WriteSummary prints a concise past-tense sync summary to w. When bench is
// non-nil, it also prints throughput rates, 429 count, and memory metrics.
func WriteSummary(w io.Writer, sum *pipeline.Summary, mode SummaryMode, bench *BenchMetrics) error {

	verb := "completed sync"
	if mode == SummaryDryRun {
		verb = "completed dry run"
	}

	trashedPart := ""
	if sum.Trashed > 0 {
		trashedPart = fmt.Sprintf(", trashed %d", sum.Trashed)
	}

	_, err := fmt.Fprintf(
		w,
		"%s: created %d folders, uploaded %d files, revised %d, adopted %d, "+
			"unchanged %d, skipped %d, excluded %d, conflicts %d%s, failed %d\n",
		verb,
		sum.DirsCreated,
		sum.FilesUploaded,
		sum.FilesRevised,
		sum.FilesAdopted,
		sum.FilesUnchanged,
		sum.Skipped,
		sum.Excluded,
		sum.FilesSkippedConflict,
		trashedPart,
		sum.DirsFailed+sum.FilesFailed,
	)
	if err != nil {
		return fmt.Errorf("write sync summary: %w", err)
	}

	if bench == nil {
		return nil
	}

	return writeBenchSummary(w, sum, bench)
}

// writeBenchSummary formats throughput, 429 count, and peak memory lines.
func writeBenchSummary(w io.Writer, sum *pipeline.Summary, bench *BenchMetrics) error {

	secs := max(bench.Elapsed.Seconds(), minElapsedSeconds)
	totalFiles := sum.FilesUploaded + sum.FilesRevised
	filesPerMin := float64(totalFiles) / secs * secondsPerMinute
	foldersPerMin := float64(sum.DirsCreated) / secs * secondsPerMinute
	peakHeapMiB := float64(bench.PeakHeapBytes) / bytesPerMiB
	peakBufMiB := float64(sum.PeakBufferBytes) / bytesPerMiB

	_, err := fmt.Fprintf(
		w,
		"measured benchmark: elapsed %s, %.1f files/min, %.1f folders/min, "+
			"%d bytes uploaded, %d rate limits, peak heap %.1f MiB, peak buffer %.1f MiB\n",
		bench.Elapsed.Round(time.Millisecond),
		filesPerMin,
		foldersPerMin,
		sum.BytesUploaded,
		bench.RateLimits,
		peakHeapMiB,
		peakBufMiB,
	)
	if err != nil {
		return fmt.Errorf("write benchmark summary: %w", err)
	}

	return nil
}
