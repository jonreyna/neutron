package testutil

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// spyTB records Errorf calls from checkGoroutines without failing the outer
// test.
type spyTB struct {
	// TB supplies unused testing.TB methods.
	testing.TB
	// errors collects formatted error messages passed to Errorf.
	errors []string
}

// Helper satisfies [testing.TB] without mutating the outer test.
func (*spyTB) Helper() {}

// Errorf records the formatted message instead of failing the outer test.
func (s *spyTB) Errorf(format string, args ...any) {
	s.errors = append(s.errors, fmt.Sprintf(format, args...))
}

// TestCheckGoroutinesCleanAndDelayedExit verifies that CheckGoroutines
// passes when no goroutines leak and tolerates a goroutine that exits
// shortly after cleanup starts.
//
//nolint:paralleltest // CheckGoroutines inspects the process-wide goroutine count
func TestCheckGoroutinesCleanAndDelayedExit(t *testing.T) {

	CheckGoroutines(t)

	// Spawn a goroutine that exits within the retry window.
	done := make(chan struct{})
	go func() {
		time.Sleep(20 * time.Millisecond)
		close(done)
	}()

	t.Cleanup(func() {
		<-done
	})
}

// TestCheckGoroutinesDetectsLeak verifies that a leaked goroutine triggers
// an error containing the counts and a goroutine stack dump.
//
//nolint:paralleltest // inspects the process-wide goroutine count
func TestCheckGoroutinesDetectsLeak(t *testing.T) {

	before := runtime.NumGoroutine()
	started := make(chan struct{})
	release := make(chan struct{})
	exited := make(chan struct{})

	go func() {
		close(started)
		<-release
		close(exited)
	}()

	<-started

	spy := &spyTB{TB: t}
	pollGoroutines(spy, before, 3, time.Millisecond)

	close(release)
	<-exited

	if len(spy.errors) != 1 {
		t.Fatalf("got %d errors, want 1 (%v)", len(spy.errors), spy.errors)
	}

	msg := spy.errors[0]
	if !strings.Contains(msg, "goroutine leak:") || !strings.Contains(msg, "goroutine ") {
		t.Fatalf("unexpected leak message:\n%s", msg)
	}
}

// TestWriteTree creates nested files and verifies their contents on disk.
func TestWriteTree(t *testing.T) {

	t.Parallel()

	root := t.TempDir()
	want := map[string]string{
		"a.txt":          "hello",
		"sub/dir/b.json": `{"ok":true}`,
	}

	WriteTree(t, root, want)

	for rel, content := range want {
		got, err := os.ReadFile(filepath.Join(root, rel))
		if err != nil {
			t.Fatalf("ReadFile(%q): %v", rel, err)
		}

		if string(got) != content {
			t.Fatalf("%s = %q, want %q", rel, got, content)
		}
	}
}
