package pipeline

// ChangePolicy controls how the pipeline handles a tracked file whose local
// content changed (sync rule 2).
type ChangePolicy uint8

const (
	// ChangeRevision uploads a new revision on the existing Drive file.
	ChangeRevision ChangePolicy = iota
	// ChangeSkip skips uploading the modified file and records it in the
	// summary.
	ChangeSkip
)
