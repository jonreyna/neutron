package store

// tableFooter holds the decoded fields of a validated 36-byte table footer.
type tableFooter struct {
	// indexOffset is the starting byte offset of the block index.
	indexOffset int64
	// indexLen is the byte length of the block index.
	indexLen uint32
	// indexCRC is the Castagnoli CRC-32C of the block index.
	indexCRC uint32
	// recordCount is the total number of records stored in the table.
	recordCount uint64
}
