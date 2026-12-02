package report_test

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jonreyna/neutron/internal/pipeline"
	"github.com/jonreyna/neutron/internal/report"
)

// TestSkipWriterJSONL verifies atomic JSONL skip/failure writing and record
// counts.
func TestSkipWriterJSONL(t *testing.T) {

	t.Parallel()

	outPath := filepath.Join(t.TempDir(), "reports", "skip.jsonl")
	sw, err := report.OpenSkipWriter(outPath)
	if err != nil {
		t.Fatalf("OpenSkipWriter: %v", err)
	}

	if err = sw.Write(report.SkipRecord{Event: "skip", Path: "link", Reason: "symlink", Detail: "symlink"}); err != nil {
		t.Fatalf("Write(skip): %v", err)
	}

	if err = sw.Write(report.SkipRecord{Event: "failure", Path: "bad.txt", Reason: "failed", Detail: "boom"}); err != nil {
		t.Fatalf("Write(failure): %v", err)
	}

	if sw.Count() != 2 {
		t.Fatalf("Count() = %d, want 2", sw.Count())
	}

	if err = sw.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	raw, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}

	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	if len(lines) != 2 {
		t.Fatalf("got %d JSONL lines, want 2", len(lines))
	}

	var first report.SkipRecord
	if err = json.Unmarshal([]byte(lines[0]), &first); err != nil {
		t.Fatalf("Unmarshal line 0: %v", err)
	}

	if first.Event != "skip" || first.Path != "link" || first.Reason != "symlink" {
		t.Fatalf("unexpected first record: %+v", first)
	}
}

// TestReporterNoInterleaveAndSummary verifies TTY status clearing before
// past-tense log lines and summary/benchmark formatting.
func TestReporterNoInterleaveAndSummary(t *testing.T) {

	t.Parallel()

	var buf bytes.Buffer
	rep := report.NewTTYReporter(&buf)
	rep.Status("uploading 10/100")
	if err := rep.Log("uploaded docs/readme.md"); err != nil {
		t.Fatalf("Log: %v", err)
	}

	if err := rep.ClearStatus(); err != nil {
		t.Fatalf("ClearStatus: %v", err)
	}

	got := buf.String()
	if !strings.Contains(got, "\r                \ruploaded docs/readme.md\n") {
		t.Fatalf("TTY status line was not cleared before log line: %q", got)
	}

	var summaryBuf bytes.Buffer
	sum := pipeline.Summary{
		DirsCreated:     5,
		FilesUploaded:   20,
		FilesRevised:    2,
		FilesAdopted:    1,
		FilesUnchanged:  10,
		BytesUploaded:   1024,
		PeakBufferBytes: 4 << 20,
	}
	err := report.WriteSummary(&summaryBuf, &sum, report.SummarySync, &report.BenchMetrics{
		Elapsed:       2 * time.Second,
		RateLimits:    1,
		PeakHeapBytes: 32 << 20,
	})
	if err != nil {
		t.Fatalf("WriteSummary: %v", err)
	}

	text := summaryBuf.String()
	if !strings.Contains(text, "completed sync: created 5 folders, uploaded 20 files") {
		t.Fatalf("unexpected summary text: %q", text)
	}

	if !strings.Contains(text, "measured benchmark:") || !strings.Contains(text, "1 rate limits") {
		t.Fatalf("unexpected benchmark text: %q", text)
	}
}
