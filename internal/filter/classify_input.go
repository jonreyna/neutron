package filter

import "io/fs"

// ClassifyInput provides the filename, mode, and filesystem device IDs for
// [Classify].
type ClassifyInput struct {
	// Name is the entry's single-segment filename.
	Name string
	// Mode is the entry's Lstat file mode.
	Mode fs.FileMode
	// RootDev is the st_dev of the sync root directory.
	RootDev uint64
	// EntryDev is the st_dev of this entry when HasDev is true.
	EntryDev uint64
	// HasDev reports whether RootDev and EntryDev are valid device IDs.
	HasDev bool
}
