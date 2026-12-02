package store

// journalEntry is one pending put or single-key tombstone in memory.
type journalEntry struct {
	// deleted marks a single-key tombstone suppressing any table record.
	deleted bool
	// rec holds the record value when deleted is false.
	rec Record
}
