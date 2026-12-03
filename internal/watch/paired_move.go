package watch

// pairedMove holds the resolved source, destination, and kind of a paired
// IN_MOVED_FROM / IN_MOVED_TO rename.
type pairedMove struct {
	// oldRel is the slash-separated source path before the move.
	oldRel string
	// newRel is the slash-separated destination path after the move.
	newRel string
	// isDir reports whether the moved entry is a directory.
	isDir bool
}
