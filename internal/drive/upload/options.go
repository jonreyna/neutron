package upload

import (
	"io"
	"time"
)

// Options adjusts one upload. A nil *Options uses the defaults documented on
// each field.
type Options struct {
	// MIMEType is the media type recorded on a new file. Empty detects it
	// from the file's extension, then from its first 512 octets, and uses
	// "application/octet-stream" when neither says. Revisions keep the
	// file's existing type.
	MIMEType string
	// ModificationTime is the modification time recorded in the revision's
	// encrypted XAttr. Zero uses the local file's own modification time.
	ModificationTime time.Time
}

// mimeType returns o's MIME type, or the type detected for a file named
// name with content r when o is nil or unset.
func (o *Options) mimeType(name string, r io.ReaderAt) string {

	if o != nil && o.MIMEType != "" {
		return o.MIMEType
	}

	return detectMIMEType(name, r)
}
