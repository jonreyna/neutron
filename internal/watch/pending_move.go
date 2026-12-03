package watch

import "time"

// pendingMove tracks an IN_MOVED_FROM event awaiting a matching IN_MOVED_TO
// with the same kernel cookie within the rename pairing window.
type pendingMove struct {
	// oldRel is the slash-separated source path before the move.
	oldRel string
	// isDir reports whether the moved entry was a directory.
	isDir bool
	// seenAt is when IN_MOVED_FROM was received.
	seenAt time.Time
}
