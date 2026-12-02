package store

// blockEntry locates one key and encoded record value inside a decoded
// 64 KiB [block] buffer without per-entry string allocations.
type blockEntry struct {
	// keyOff is the byte offset of the key inside [block.buf].
	keyOff uint32
	// keyLen is the byte length of the key inside [block.buf].
	keyLen uint32
	// valOff is the byte offset of the encoded value inside [block.buf].
	valOff uint32
	// valLen is the byte length of the encoded value inside [block.buf].
	valLen uint32
}
