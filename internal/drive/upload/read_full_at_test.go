package upload

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// TestReadFullAtShortRead checks that a read past the end of a file that
// shrank returns ErrFileChanged.
func TestReadFullAtShortRead(t *testing.T) {

	t.Parallel()

	tests := []struct {
		name   string
		bufLen int
		off    int64
		want   error
	}{
		{name: "whole file", bufLen: 7, off: 0, want: nil},
		{name: "tail", bufLen: 3, off: 4, want: nil},
		{name: "one byte past the end", bufLen: 8, off: 0, want: ErrFileChanged},
		{name: "offset past the end", bufLen: 1, off: 10, want: ErrFileChanged},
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

			if err := readFullAt(f, make([]byte, tc.bufLen), tc.off); !errors.Is(err, tc.want) {
				t.Fatalf("readFullAt = %v, want %v", err, tc.want)
			}
		})
	}
}
