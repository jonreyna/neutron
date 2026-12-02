package store

// pendingItem is one flattened, sorted journal entry used during compaction
// and full-store scans.
type pendingItem struct {
	// key is dir + "\x00" + name.
	key string
	// dir is the relative parent directory.
	dir string
	// name is the entry name.
	name string
	// entry is the latest pending journalEntry for key.
	entry journalEntry
}
