package main

import "github.com/jonreyna/neutron/internal/store"

// repairTarget pairs one affected manifest entry with its reader quirk and
// repair mode ("revision" or "replace").
type repairTarget struct {
	// entry is the affected manifest store record.
	entry store.Entry
	// relPath is the slash-separated path relative to the sync root.
	relPath string
	// readerQuirk names the backwards-compatibility quirk needed to read the
	// old remote copy when the local file is absent or modified.
	readerQuirk string
	// repairMode selects "revision" or "replace".
	repairMode string
}
