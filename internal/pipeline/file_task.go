package pipeline

import (
	"time"

	"github.com/jonreyna/neutron/internal/store"
)

// fileTask carries one accepted local file matched with its optional existing
// manifest record into the prepare stage.
type fileTask struct {
	// relDir is the slash-separated parent directory key in store.
	relDir string
	// name is the file basename.
	name string
	// relPath is the slash-separated path relative to Source.
	relPath string
	// parentID is the remote Drive node ID of the parent folder.
	parentID string
	// size is the local file size in bytes from Lstat.
	size int64
	// mtime is the local file modification time from Lstat.
	mtime time.Time
	// hasRecord reports whether record holds an existing manifest entry.
	hasRecord bool
	// record is the existing manifest record when hasRecord is true.
	record store.Record
	// dirty reports whether record.NodeID was marked dirty.
	dirty bool
}
