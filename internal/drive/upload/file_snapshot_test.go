package upload

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// TestFileSnapshotDetectsChanges checks that a size or modification time
// change after the snapshot, or a short read, returns ErrFileChanged.
func TestFileSnapshotDetectsChanges(t *testing.T) {

	t.Parallel()

	tests := []struct {
		name   string
		change func(t *testing.T, path string)
		want   error
	}{
		{name: "unchanged", change: func(*testing.T, string) {}, want: nil},
		{name: "appended", change: func(t *testing.T, path string) {

			t.Helper()

			f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
			if err != nil {
				t.Fatalf("OpenFile: %v", err)
			}

			defer closeFile(t, f)

			if _, err := f.WriteString("more"); err != nil {
				t.Fatalf("WriteString: %v", err)
			}
		}, want: ErrFileChanged},
		{name: "touched", change: func(t *testing.T, path string) {

			t.Helper()

			later := time.Now().Add(time.Hour)
			if err := os.Chtimes(path, later, later); err != nil {
				t.Fatalf("Chtimes: %v", err)
			}
		}, want: ErrFileChanged},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {

			t.Parallel()

			path := filepath.Join(t.TempDir(), "f")
			if err := os.WriteFile(path, []byte("content"), 0o600); err != nil {
				t.Fatalf("WriteFile: %v", err)
			}

			f, err := os.Open(path)
			if err != nil {
				t.Fatalf("Open: %v", err)
			}

			defer closeFile(t, f)

			snap, err := snapshotOf(f)
			if err != nil {
				t.Fatalf("snapshotOf: %v", err)
			}

			tc.change(t, path)

			if err := snap.verify(f); !errors.Is(err, tc.want) {
				t.Fatalf("verify = %v, want %v", err, tc.want)
			}
		})
	}
}
