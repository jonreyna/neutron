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

	before := settledGoroutineCount()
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

// settledGoroutineCount returns [runtime.NumGoroutine] once it reads the
// same twice in a row, a millisecond apart. The goroutine that ran the
// previous test reports it done before it returns, so it can still be
// counted when the next test starts; if it exits after a baseline is
// taken, it hides one leaked goroutine.
func settledGoroutineCount() int {

	const maxReads = 200

	n := runtime.NumGoroutine()
	for range maxReads {
		runtime.Gosched()
		time.Sleep(time.Millisecond)

		m := runtime.NumGoroutine()
		if m == n {
			return n
		}

		n = m
	}

	return n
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

// TestAllocatedBytes checks that AllocatedBytes reports about the size of
// what f allocates, including nothing.
//
//nolint:paralleltest // AllocatedBytes reads the process-wide allocation counter
func TestAllocatedBytes(t *testing.T) {

	tests := []struct {
		name string
		size uint64
	}{
		{name: "nothing", size: 0},
		{name: "one MiB", size: 1 << 20},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {

			// sink keeps the allocations: the closure's writes escape.
			var sink []byte

			got := AllocatedBytes(4, func() {
				if tc.size > 0 {
					sink = make([]byte, tc.size)
				}
			})

			if uint64(len(sink)) != tc.size {
				t.Fatalf("sink holds %d bytes, want %d", len(sink), tc.size)
			}

			// The runtime rounds a large allocation up by up to a few
			// pages.
			const slack = 16 << 10
			if got < tc.size || got > tc.size+slack {
				t.Errorf("AllocatedBytes() = %d, want %d to %d", got, tc.size, tc.size+slack)
			}
		})
	}
}
