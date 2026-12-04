package upload

import (
	"errors"
	"io"
	"mime"
	"net/http"
	"path/filepath"
)

// sniffSize is how many leading octets [http.DetectContentType] reads.
const sniffSize = 512

// detectMIMEType returns the media type to record for a new file named
// name with content r: the type its extension maps to, from Go's table and
// the system's (such as /etc/mime.types), or else the type sniffed from its
// first 512 octets, or else "application/octet-stream". Parameters such as
// charset are dropped, since Proton's apps record bare types and choose
// previews by them.
func detectMIMEType(name string, r io.ReaderAt) string {

	if t := bareType(mime.TypeByExtension(filepath.Ext(name))); t != "" {
		return t
	}

	buf := make([]byte, sniffSize)

	n, err := r.ReadAt(buf, 0)
	if (err != nil && !errors.Is(err, io.EOF)) || n == 0 {
		return defaultMIMEType
	}

	if t := bareType(http.DetectContentType(buf[:n])); t != "" {
		return t
	}

	return defaultMIMEType
}

// bareType returns media type t without its parameters, or "" when t is
// empty or malformed.
func bareType(t string) string {

	if t == "" {
		return ""
	}

	bare, _, err := mime.ParseMediaType(t)
	if err != nil {
		return ""
	}

	return bare
}
