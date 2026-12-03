package inotify_test

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/jonreyna/neutron/internal/inotify"
)

// TestWatcherCreateCloseWriteRenameAndCloseUnblock exercises real Linux
// inotify events and verifies Close unblocks ReadEvents cleanly.
func TestWatcherCreateCloseWriteRenameAndCloseUnblock(t *testing.T) {

	t.Parallel()

	w, err := inotify.New()
	if err != nil {
		t.Fatalf("inotify.New: %v", err)
	}

	dir := t.TempDir()
	wd, err := w.AddWatch(dir)
	if err != nil {
		t.Fatalf("AddWatch: %v", err)
	}

	aPath := filepath.Join(dir, "alpha.txt")
	if writeErr := os.WriteFile(aPath, []byte("hello"), 0o600); writeErr != nil {
		t.Fatalf("WriteFile: %v", writeErr)
	}

	bPath := filepath.Join(dir, "beta.txt")
	if renErr := os.Rename(aPath, bPath); renErr != nil {
		t.Fatalf("Rename: %v", renErr)
	}

	buf := make([]byte, inotify.ReadBufSize)
	evs, err := w.ReadEvents(buf)
	if err != nil {
		t.Fatalf("ReadEvents: %v", err)
	}

	var sawCloseWrite bool
	var movedFromCookie, movedToCookie uint32
	for _, ev := range evs {
		if ev.WD != wd {
			continue
		}

		if ev.Mask&inotify.MaskCloseWrite != 0 && ev.Name == "alpha.txt" {
			sawCloseWrite = true
		}

		if ev.Mask&inotify.MaskMovedFrom != 0 && ev.Name == "alpha.txt" {
			movedFromCookie = ev.Cookie
		}

		if ev.Mask&inotify.MaskMovedTo != 0 && ev.Name == "beta.txt" {
			movedToCookie = ev.Cookie
		}
	}

	if !sawCloseWrite || movedFromCookie == 0 || movedFromCookie != movedToCookie {
		t.Fatalf(
			"unexpected events: closeWrite=%v fromCookie=%d toCookie=%d events=%+v",
			sawCloseWrite,
			movedFromCookie,
			movedToCookie,
			evs,
		)
	}

	// Verify Close unblocks a concurrent ReadEvents without leaking.
	done := make(chan error, 1)
	go func() {
		_, readErr := w.ReadEvents(make([]byte, inotify.ReadBufSize))
		done <- readErr
	}()

	time.Sleep(20 * time.Millisecond)
	if closeErr := w.Close(); closeErr != nil {
		t.Fatalf("Close: %v", closeErr)
	}

	select {
	case readErr := <-done:
		if !errors.Is(readErr, inotify.ErrClosed) {
			t.Fatalf("ReadEvents after Close err = %v, want ErrClosed", readErr)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("ReadEvents did not unblock after Close")
	}
}

// TestMaxUserWatches reads the Linux sysctl limit and checks it is positive.
func TestMaxUserWatches(t *testing.T) {

	t.Parallel()

	limit, err := inotify.MaxUserWatches()
	if err != nil {
		t.Fatalf("MaxUserWatches: %v", err)
	}

	if limit <= 0 {
		t.Fatalf("MaxUserWatches = %d, want > 0", limit)
	}
}
