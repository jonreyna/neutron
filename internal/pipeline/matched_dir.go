package pipeline

import (
	"github.com/jonreyna/neutron/internal/store"
	"github.com/jonreyna/neutron/internal/walk"
)

// matchedDir pairs one accepted local subdirectory with its manifest record.
type matchedDir struct {
	// entry is the scanned local directory entry.
	entry walk.Entry
	// hasRecord reports whether record is populated.
	hasRecord bool
	// record is the existing store record when hasRecord is true.
	record store.Record
}
