package drivetest

// draftBlockRef bundles the node, draft revision, and block resolved from
// a storage upload token.
type draftBlockRef struct {
	// node is the owning file node.
	node *nodeRecord
	// rev is the draft revision being uploaded.
	rev *revisionRecord
	// blk is the target block within rev.
	blk *blockRecord
}
