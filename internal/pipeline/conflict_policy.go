package pipeline

// ConflictPolicy controls how the pipeline handles an untracked name
// collision whose remote SHA-1 does not match the local file, or a remotely
// modified dirty file (sync rules 3 and 4).
type ConflictPolicy uint8

const (
	// ConflictSkip records the entry as skipped_conflict without overwriting.
	ConflictSkip ConflictPolicy = iota
	// ConflictRevision uploads a new revision over the existing remote file.
	ConflictRevision
)
