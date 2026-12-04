package upload

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"testing"
)

// TestDetectMIMEType checks the order detectMIMEType tries: the extension,
// then the content, then the default, always without parameters.
func TestDetectMIMEType(t *testing.T) {

	t.Parallel()

	png := []byte("\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR")
	binary := []byte{0x00, 0x01, 0x02, 0x03, 0xfe, 0xff}

	tests := []struct {
		name     string
		fileName string
		content  io.ReaderAt
		want     string
	}{
		{name: "extension", fileName: "photo.png", content: bytes.NewReader(binary), want: "image/png"},
		{name: "uppercase extension", fileName: "REPORT.PDF", content: bytes.NewReader(binary), want: "application/pdf"},
		{name: "extension type without its charset", fileName: "page.html", content: bytes.NewReader(nil), want: "text/html"},
		{name: "sniffed text without its charset", fileName: "notes", content: bytes.NewReader([]byte("plain words\n")), want: "text/plain"},
		{name: "sniffed image", fileName: "picture", content: bytes.NewReader(png), want: "image/png"},
		{name: "unknown binary", fileName: "blob.neutron-unknown", content: bytes.NewReader(binary), want: defaultMIMEType},
		{name: "empty without an extension", fileName: "empty", content: bytes.NewReader(nil), want: defaultMIMEType},
		{name: "unreadable", fileName: "closed", content: closedFile(t), want: defaultMIMEType},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {

			t.Parallel()

			if got := detectMIMEType(tc.fileName, tc.content); got != tc.want {
				t.Errorf("detectMIMEType(%q) = %q, want %q", tc.fileName, got, tc.want)
			}
		})
	}
}

// closedFile returns a file with text content that has already been
// closed, so every read fails.
func closedFile(t *testing.T) *os.File {

	t.Helper()

	path := filepath.Join(t.TempDir(), "closed")
	if err := os.WriteFile(path, []byte("plain words\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}

	if err := f.Close(); err != nil {
		t.Fatal(err)
	}

	return f
}
