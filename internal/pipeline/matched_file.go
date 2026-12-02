package pipeline

import (
	"github.com/jonreyna/neutron/internal/store"
	"github.com/jonreyna/neutron/internal/walk"
)

// matchedFile pairs one accepted local file with its manifest record.
type matchedFile struct {
	// entry is the scanned local file entry.
	entry walk.Entry
	// hasRecord reports whether record is populated.
	hasRecord bool
	// record is the existing store record when hasRecord is true.
	record store.Record
}
