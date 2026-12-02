package walk

import (
	"io/fs"
	"time"
)

// Entry describes an accepted local directory or regular file returned by
// [Scanner.ScanDir].
type Entry struct {
	// Name is the single-segment filename.
	Name string
	// RelPath is the slash-separated path relative to the scan root.
	RelPath string
	// Mode is the entry's Lstat file mode.
	Mode fs.FileMode
	// Size is the file size in bytes (zero for directories).
	Size int64
	// ModTime is the entry's modification timestamp.
	ModTime time.Time
}
