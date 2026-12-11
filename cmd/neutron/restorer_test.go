package main

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/jonreyna/neutron/internal/drive/download"
)

// TestLocalMatchesAttributes verifies SHA-1 matching and the legacy
// size-and-mtime fallback when remote XAttr omits SHA-1.
func TestLocalMatchesAttributes(t *testing.T) {

	t.Parallel()

	content := []byte("legacy proton drive file")
	modTime := time.Date(2019, time.March, 25, 3, 7, 34, 755000000, time.UTC)

	dir := t.TempDir()
	path := filepath.Join(dir, "book.pdf")
	writeDatedFile(t, dir, "book.pdf", content, modTime)

	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("Stat(%s): %v", path, err)
	}

	wantSHA1, err := fileSHA1Hex(path)
	if err != nil {
		t.Fatalf("fileSHA1Hex(%s): %v", path, err)
	}

	tests := []struct {
		name  string
		attrs download.Attributes
		want  bool
	}{
		{
			name: "matching sha1 and size",
			attrs: download.Attributes{
				Size:    int64(len(content)),
				HasSize: true,
				SHA1:    wantSHA1,
			},
			want: true,
		},
		{
			name: "mismatched sha1",
			attrs: download.Attributes{
				Size:    int64(len(content)),
				HasSize: true,
				SHA1:    "0000000000000000000000000000000000000000",
			},
			want: false,
		},
		{
			name: "legacy no sha1 with matching size and mtime",
			attrs: download.Attributes{
				Size:    int64(len(content)),
				HasSize: true,
				ModTime: modTime,
			},
			want: true,
		},
		{
			name: "legacy no sha1 with different mtime",
			attrs: download.Attributes{
				Size:    int64(len(content)),
				HasSize: true,
				ModTime: modTime.Add(time.Second),
			},
			want: false,
		},
		{
			name: "legacy no sha1 with different size",
			attrs: download.Attributes{
				Size:    int64(len(content)) + 1,
				HasSize: true,
				ModTime: modTime,
			},
			want: false,
		},
		{
			name: "legacy no sha1 without size",
			attrs: download.Attributes{
				ModTime: modTime,
			},
			want: false,
		},
		{
			name: "legacy no sha1 without mtime",
			attrs: download.Attributes{
				Size:    int64(len(content)),
				HasSize: true,
			},
			want: false,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {

			t.Parallel()

			got := localMatchesAttributes(path, info, &test.attrs)
			if got != test.want {
				t.Fatalf("localMatchesAttributes(%s) = %v, want %v", test.name, got, test.want)
			}
		})
	}
}
