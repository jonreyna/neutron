package store

// blockIndex locates one 64 KiB block in the table file and holds its first
// key and CRC-32C checksum.
type blockIndex struct {
	// firstKey is the smallest key stored in the block.
	firstKey string
	// offset is the starting byte offset of the block in the table file.
	offset int64
	// length is the byte length of the block payload.
	length uint32
	// crc is the Castagnoli CRC-32C checksum of the block payload.
	crc uint32
}
