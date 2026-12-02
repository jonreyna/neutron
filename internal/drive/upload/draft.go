package upload

// draft identifies an uncommitted revision this client created, and how to
// roll it back.
type draft struct {
	// linkID is the file link the revision belongs to.
	linkID string
	// revisionID is the draft revision.
	revisionID string
	// newFile is true when the link itself is a new draft, so rollback
	// deletes the link; otherwise rollback deletes only the revision.
	newFile bool
	// verificationCode is the revision's 32-byte block verifier challenge.
	verificationCode []byte
}
