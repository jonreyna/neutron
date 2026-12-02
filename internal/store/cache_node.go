package store

// cacheNode is one entry stored inside [blockCache.order].
type cacheNode struct {
	// id is the block index number.
	id int
	// blk is the decoded block.
	blk *block
}
