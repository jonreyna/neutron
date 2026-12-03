package watch

import (
	"slices"
	"time"
)

// deleteWindow enforces --max-delete over a sliding time window, pausing
// further deletions without interrupting uploads once the cap is exceeded.
type deleteWindow struct {
	// window is the sliding duration (default 10 minutes).
	window time.Duration
	// maxDelete is the maximum permitted deletions in window (<= 0 disables).
	maxDelete int
	// timestamps records UTC times of completed remote trashes in window.
	timestamps []time.Time
	// paused reports whether deletions are currently paused.
	paused bool
	// pausedPaths lists unique relative paths paused while over the cap.
	pausedPaths []string
}

// allow reports whether trashing one more item at now stays within maxDelete.
// If the cap would be exceeded, allow pauses deletions, records relPath, and
// returns false.
func (dw *deleteWindow) allow(now time.Time, relPath string) bool {

	if dw.paused {
		dw.addPausedPath(relPath)
		return false
	}

	if dw.maxDelete <= 0 {
		return true
	}

	dw.prune(now)
	if len(dw.timestamps)+1 > dw.maxDelete {
		dw.paused = true
		dw.addPausedPath(relPath)

		return false
	}

	return true
}

// record records one completed remote trash at now.
func (dw *deleteWindow) record(now time.Time) {

	dw.prune(now)
	dw.timestamps = append(dw.timestamps, now)
}

// prune drops timestamps older than dw.window relative to now.
func (dw *deleteWindow) prune(now time.Time) {

	cutoff := now.Add(-dw.window)
	keep := 0
	for _, ts := range dw.timestamps {
		if ts.After(cutoff) {
			dw.timestamps[keep] = ts
			keep++
		}
	}

	dw.timestamps = dw.timestamps[:keep]
}

// addPausedPath appends relPath to pausedPaths if not already listed.
func (dw *deleteWindow) addPausedPath(relPath string) {

	if !slices.Contains(dw.pausedPaths, relPath) {
		dw.pausedPaths = append(dw.pausedPaths, relPath)
	}
}
