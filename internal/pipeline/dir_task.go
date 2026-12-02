package pipeline

import "time"

// dirTask represents one local directory queued for remote folder resolution
// and on-demand scanning.
type dirTask struct {
	// relDir is the slash-separated directory path relative to Source ("" for
	// root).
	relDir string
	// parentDir is the parent directory key in store (empty for root).
	parentDir string
	// name is the folder basename (empty for root).
	name string
	// parentID is the remote Drive node ID of the parent folder.
	parentID string
	// knownNodeID is the remote Drive node ID if already known from store or
	// ResolveDest.
	knownNodeID string
	// mtime is the local directory modification timestamp.
	mtime time.Time
	// dirty reports whether knownNodeID was flagged in the store dirty set.
	dirty bool
}
