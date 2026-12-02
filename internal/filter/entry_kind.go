package filter

// EntryKind classifies a non-excluded filesystem entry as a directory,
// regular file, or skipped entry.
type EntryKind uint8

const (
	// KindSkip indicates the entry must be skipped for a typed [SkipReason].
	KindSkip EntryKind = iota
	// KindDir indicates an accepted directory on the same filesystem.
	KindDir
	// KindFile indicates an accepted regular file on the same filesystem.
	KindFile
)
