package upload

import "time"

// Options adjusts one upload. A nil *Options uses the defaults documented on
// each field.
type Options struct {
	// MIMEType is the media type recorded on a new file. Empty uses
	// "application/octet-stream". Revisions keep the file's existing type.
	MIMEType string
	// ModificationTime is the modification time recorded in the revision's
	// encrypted XAttr. Zero uses the local file's own modification time.
	ModificationTime time.Time
}

// mimeType returns o's MIME type, or the default when o is nil or unset.
func (o *Options) mimeType() string {

	if o != nil && o.MIMEType != "" {
		return o.MIMEType
	}

	return defaultMIMEType
}
