package store

// Stats summarizes the size and counts of an open [Store].
type Stats struct {
	// TableRecords is the number of records in the compacted table file.
	TableRecords uint64 `json:"table_records"`
	// TableBlocks is the number of 64 KiB data blocks in the table file.
	TableBlocks int `json:"table_blocks"`
	// TableBytes is the size of the table file in bytes.
	TableBytes int64 `json:"table_bytes"`
	// JournalRecords is the number of pending journal operations in memory.
	JournalRecords int `json:"journal_records"`
	// JournalBytes is the size of the uncompacted journal file in bytes.
	JournalBytes int64 `json:"journal_bytes"`
	// DirtyNodes is the number of remote node IDs in the dirty set.
	DirtyNodes int `json:"dirty_nodes"`
	// Writers is the number of registered writer provenance entries.
	Writers int `json:"writers"`
}
