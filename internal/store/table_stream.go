package store

// tableStream iterates sequentially over all raw (key, encodedValue) pairs
// in a [table], reading one 64 KiB block at a time for constant memory use.
type tableStream struct {
	// tbl is the immutable table being streamed (may be nil).
	tbl *table
	// blockIdx is the next block index to read from tbl.
	blockIdx int
	// blk is the currently loaded block.
	blk *block
	// entryIdx is the index of the current entry inside blk.
	entryIdx int
	// key is the current entry's key string.
	key string
	// val is the current entry's raw encoded record bytes.
	val []byte
	// valid reports whether key and val hold a current entry.
	valid bool
	// err holds the first read or decode error.
	err error
}

// newTableStream creates a stream positioned at the first entry of tbl.
func newTableStream(tbl *table) *tableStream {

	ts := &tableStream{tbl: tbl}
	ts.next()

	return ts
}

// next advances the stream to the next entry in tbl.
func (ts *tableStream) next() {

	if ts.tbl == nil || ts.err != nil {
		ts.valid = false

		return
	}

	for {
		if ts.blk != nil && ts.entryIdx < len(ts.blk.entries) {
			ts.key = string(ts.blk.keyBytes(ts.entryIdx))
			ts.val = ts.blk.valBytes(ts.entryIdx)
			ts.entryIdx++
			ts.valid = true

			return
		}

		if ts.blockIdx >= len(ts.tbl.index) {
			ts.blk = nil
			ts.valid = false

			return
		}

		blk, err := ts.tbl.readBlockUncached(ts.blockIdx)
		if err != nil {
			ts.err = err
			ts.valid = false

			return
		}

		ts.blk = blk
		ts.blockIdx++
		ts.entryIdx = 0
	}
}
