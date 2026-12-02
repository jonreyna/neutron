package drivetest

// uploadTarget maps a storage token back to its link, revision, and block
// index.
type uploadTarget struct {
	// linkID is the owning file's link identifier.
	linkID string
	// revisionID is the owning revision identifier.
	revisionID string
	// blockIndex is the 1-based block index.
	blockIndex int
}
