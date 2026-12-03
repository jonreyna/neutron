package watch

import "time"

// pendingChange tracks one coalesced local path waiting for its quiet period
// or maximum delay before syncing.
type pendingChange struct {
	// relPath is the slash-separated path relative to the watched source root.
	relPath string
	// firstSeen is when the current burst of events began for relPath.
	firstSeen time.Time
	// lastSeen is when the most recent event arrived for relPath.
	lastSeen time.Time
	// retryAfter delays retries after ErrFileChanged or transient errors.
	retryAfter time.Time
	// isDelete marks a local deletion event.
	isDelete bool
	// isDir marks a directory event.
	isDir bool
}
