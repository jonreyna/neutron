package main

import "sync"

// uploadTracker collects files uploaded or revised during a sync pass so
// --verify-sample can download and check a sample after the walk finishes.
type uploadTracker struct {
	// mu guards refs.
	mu sync.Mutex
	// refs holds uploaded file references in completion order.
	refs []uploadedFileRef
}

// record appends one uploaded file reference.
func (t *uploadTracker) record(relPath, nodeID, sha1Hex string) {

	t.mu.Lock()
	t.refs = append(t.refs, uploadedFileRef{
		relPath: relPath,
		nodeID:  nodeID,
		sha1Hex: sha1Hex,
	})
	t.mu.Unlock()
}

// snapshot returns a copy of all recorded uploads.
func (t *uploadTracker) snapshot() []uploadedFileRef {

	t.mu.Lock()
	out := make([]uploadedFileRef, len(t.refs))
	copy(out, t.refs)
	t.mu.Unlock()

	return out
}
