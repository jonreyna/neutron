package filter

// SkipReason identifies why a local filesystem entry was skipped instead of
// being synced.
type SkipReason uint8

const (
	// SkipNone indicates the entry was accepted and not skipped.
	SkipNone SkipReason = iota
	// SkipInvalidName indicates the entry's filename failed [CheckName].
	SkipInvalidName
	// SkipSymlink indicates the entry is a symbolic link (never followed).
	SkipSymlink
	// SkipNamedPipe indicates the entry is a FIFO named pipe.
	SkipNamedPipe
	// SkipSocket indicates the entry is a Unix domain socket.
	SkipSocket
	// SkipDevice indicates the entry is a block or character device node.
	SkipDevice
	// SkipSpecial indicates another non-regular, non-directory entry type.
	SkipSpecial
	// SkipMountPoint indicates the entry resides on a different filesystem
	// (st_dev differs from the sync root).
	SkipMountPoint
	// SkipUnreadable indicates the entry could not be stat'd or read.
	SkipUnreadable
)

// String returns the stable machine-readable reason name used in logs and
// JSONL skip reports.
func (r SkipReason) String() string {

	names := [...]string{
		SkipNone:        "none",
		SkipInvalidName: "invalid_name",
		SkipSymlink:     "symlink",
		SkipNamedPipe:   "fifo",
		SkipSocket:      "socket",
		SkipDevice:      "device",
		SkipSpecial:     "special",
		SkipMountPoint:  "mount_point",
		SkipUnreadable:  "unreadable",
	}
	if int(r) < len(names) {
		return names[r]
	}

	return "unknown"
}
