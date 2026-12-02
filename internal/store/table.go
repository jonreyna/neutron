package store

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io/fs"
	"os"
	"sort"
	"sync/atomic"
)

// table is an immutable, opened SSTable file with its block index and LRU
// block cache. Reference counting allows compaction to swap in a new table
// while concurrent scans finish reading the old one.
type table struct {
	// file is the read-only handle to the table file.
	file *os.File
	// size is the table file size in bytes.
	size int64
	// recordCount is the total number of records recorded in the footer.
	recordCount uint64
	// index is the sorted slice of block descriptors.
	index []blockIndex
	// cache is the 64-block decoded LRU cache.
	cache *blockCache
	// crcTable is the Castagnoli CRC-32C table.
	crcTable *crc32.Table
	// refs tracks active holders (1 for Store plus 1 per concurrent reader).
	refs atomic.Int32
}

// Table validation limits.
const (
	// maxTableIndexBytes caps the block index size (256 MiB).
	maxTableIndexBytes = 256 << 20
	// maxTableBlockBytes caps a single block read (64 MiB).
	maxTableBlockBytes = 64 << 20
	// crcBytes is the size of a CRC-32C checksum in bytes.
	crcBytes = 4
)

// openTable opens an existing table file at path, validates its footer and
// block index, and returns [ErrNotFound] if path does not exist.
func openTable(path string) (*table, error) {

	//nolint:gosec // G304: path is the table file inside the opened store directory
	f, err := os.Open(path)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, ErrNotFound
		}

		return nil, fmt.Errorf("open table: %w", err)
	}

	t, err := initTable(f)
	if err != nil {
		return nil, errors.Join(err, f.Close())
	}

	return t, nil
}

// initTable reads and validates the footer and block index of f.
func initTable(f *os.File) (*table, error) {

	info, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("stat table: %w", err)
	}

	size := info.Size()
	if size < tableFooterSize {
		return nil, fmt.Errorf("%w: table too small (%d bytes)", ErrCorrupt, size)
	}

	crcTable := crc32.MakeTable(crc32.Castagnoli)

	var footerBuf [tableFooterSize]byte
	if _, err = f.ReadAt(footerBuf[:], size-tableFooterSize); err != nil {
		return nil, fmt.Errorf("read table footer: %w", err)
	}

	ft, err := parseTableFooter(footerBuf, size, crcTable)
	if err != nil {
		return nil, err
	}

	indexBuf := make([]byte, ft.indexLen)
	if _, err = f.ReadAt(indexBuf, ft.indexOffset); err != nil {
		return nil, fmt.Errorf("read table index: %w", err)
	}

	if crc32.Checksum(indexBuf, crcTable) != ft.indexCRC {
		return nil, fmt.Errorf("%w: table index CRC mismatch", ErrCorrupt)
	}

	index, err := decodeBlockIndex(indexBuf, ft.indexOffset)
	if err != nil {
		return nil, err
	}

	t := &table{
		file:        f,
		size:        size,
		recordCount: ft.recordCount,
		index:       index,
		cache:       newBlockCache(defaultCacheBlocks),
		crcTable:    crcTable,
	}

	t.refs.Store(1)

	return t, nil
}

// parseTableFooter validates magic, CRC-32C and index bounds in footer.
func parseTableFooter(
	footer [tableFooterSize]byte,
	fileSize int64,
	crcTable *crc32.Table,
) (tableFooter, error) {

	const (
		offIndexOff  = 8
		offIndexLen  = 16
		offIndexCRC  = 20
		offRecCount  = 24
		offFooterCRC = 32
	)

	if string(footer[:tableMagicSize]) != tableMagic {
		return tableFooter{}, fmt.Errorf("%w: bad table magic", ErrCorrupt)
	}

	wantCRC := binary.LittleEndian.Uint32(footer[offFooterCRC:])
	if crc32.Checksum(footer[:tableFooterBodySize], crcTable) != wantCRC {
		return tableFooter{}, fmt.Errorf("%w: table footer CRC mismatch", ErrCorrupt)
	}

	indexOff := binary.LittleEndian.Uint64(footer[offIndexOff:])
	indexLen := binary.LittleEndian.Uint32(footer[offIndexLen:])
	indexCRC := binary.LittleEndian.Uint32(footer[offIndexCRC:])
	recCount := binary.LittleEndian.Uint64(footer[offRecCount:])

	dataEnd := uint64(fileSize - tableFooterSize) //nolint:gosec // G115: fileSize >= tableFooterSize
	if indexLen > maxTableIndexBytes || indexOff > dataEnd || uint64(indexLen) != dataEnd-indexOff {
		return tableFooter{}, fmt.Errorf("%w: invalid table index range", ErrCorrupt)
	}

	return tableFooter{
		indexOffset: int64(indexOff), //nolint:gosec // G115: indexOff <= dataEnd < fileSize
		indexLen:    indexLen,
		indexCRC:    indexCRC,
		recordCount: recCount,
	}, nil
}

// decodeBlockIndex parses and validates the serialized block index.
func decodeBlockIndex(src []byte, indexOff int64) ([]blockIndex, error) {

	count, rest, err := readUvarint(src)
	if err != nil {
		return nil, fmt.Errorf("%w: block index count", ErrCorrupt)
	}

	if count > uint64(len(rest)) {
		return nil, fmt.Errorf("%w: impossible block count %d", ErrCorrupt, count)
	}

	index := make([]blockIndex, 0, count)
	var expectedOff int64
	var prevFirst string

	for i := range count {
		var bi blockIndex
		bi, rest, err = decodeOneBlockIndex(rest, expectedOff, indexOff)
		if err != nil {
			return nil, err
		}

		if i > 0 && bi.firstKey <= prevFirst {
			return nil, fmt.Errorf("%w: block index keys out of order", ErrCorrupt)
		}

		prevFirst = bi.firstKey
		expectedOff = bi.offset + int64(bi.length)
		index = append(index, bi)
	}

	if len(rest) != 0 || expectedOff != indexOff {
		return nil, fmt.Errorf("%w: block index size mismatch", ErrCorrupt)
	}

	return index, nil
}

// decodeOneBlockIndex parses one blockIndex entry and verifies its offset
// continuity and bounds.
func decodeOneBlockIndex(src []byte, expectedOff, dataEnd int64) (blockIndex, []byte, error) {

	firstKey, rest, err := readLenString(src, maxKeyLen)
	if err != nil {
		return blockIndex{}, nil, fmt.Errorf("%w: block index first key: %w", ErrCorrupt, err)
	}

	off, rest, err := readUvarint(rest)
	if err != nil || off != uint64(expectedOff) { //nolint:gosec // G115: expectedOff is non-negative
		return blockIndex{}, nil, fmt.Errorf("%w: block offset mismatch", ErrCorrupt)
	}

	length, rest, err := readUvarint(rest)
	if err != nil || length == 0 || length > maxTableBlockBytes {
		return blockIndex{}, nil, fmt.Errorf("%w: block length %d", ErrCorrupt, length)
	}

	if expectedOff+int64(length) > dataEnd {
		return blockIndex{}, nil, fmt.Errorf("%w: block extends past index", ErrCorrupt)
	}

	if len(rest) < crcBytes {
		return blockIndex{}, nil, fmt.Errorf("%w: truncated block CRC", ErrCorrupt)
	}

	crc := binary.LittleEndian.Uint32(rest[:crcBytes])

	return blockIndex{
		firstKey: firstKey,
		offset:   expectedOff,
		length:   uint32(length),
		crc:      crc,
	}, rest[crcBytes:], nil
}

// retain increments the table's reference count.
func (t *table) retain() {

	if t != nil {
		t.refs.Add(1)
	}
}

// release decrements the table's reference count and closes the file when
// the last holder drops it.
func (t *table) release() error {

	if t == nil {
		return nil
	}

	if t.refs.Add(-1) == 0 {
		if err := t.file.Close(); err != nil {
			return fmt.Errorf("close table: %w", err)
		}
	}

	return nil
}

// loadBlock returns the decoded block i, serving from the LRU cache on hits
// or reading and verifying its CRC-32C on misses.
func (t *table) loadBlock(i int) (*block, error) {

	if blk, ok := t.cache.get(i); ok {
		return blk, nil
	}

	blk, err := t.readBlockUncached(i)
	if err != nil {
		return nil, err
	}

	t.cache.put(i, blk)

	return blk, nil
}

// readBlockUncached reads, verifies CRC-32C and decodes block i directly
// from disk without polluting the LRU cache (used by Check and compaction).
func (t *table) readBlockUncached(i int) (*block, error) {

	bi := t.index[i]
	raw := make([]byte, bi.length)

	if _, err := t.file.ReadAt(raw, bi.offset); err != nil {
		return nil, fmt.Errorf("read table block %d: %w", i, err)
	}

	if crc32.Checksum(raw, t.crcTable) != bi.crc {
		return nil, fmt.Errorf("%w: table block %d CRC mismatch", ErrCorrupt, i)
	}

	blk, err := decodeBlock(raw)
	if err != nil {
		return nil, fmt.Errorf("block %d: %w", i, err)
	}

	if string(blk.keyBytes(0)) != bi.firstKey {
		return nil, fmt.Errorf("%w: table block %d first key mismatch", ErrCorrupt, i)
	}

	return blk, nil
}

// get looks up key in the table and returns the decoded Record and true if
// present.
func (t *table) get(key string) (Record, bool, error) {

	if t == nil || len(t.index) == 0 {
		return Record{}, false, nil
	}

	blockID := t.findBlock(key)
	if blockID < 0 {
		return Record{}, false, nil
	}

	blk, err := t.loadBlock(blockID)
	if err != nil {
		return Record{}, false, err
	}

	raw, ok := blk.find(key)
	if !ok {
		return Record{}, false, nil
	}

	rec, err := decodeRecord(raw)
	if err != nil {
		return Record{}, false, err
	}

	return rec, true, nil
}

// findBlock returns the index of the last block whose firstKey <= key, or
// -1 if key precedes every block.
func (t *table) findBlock(key string) int {

	idx := sort.Search(len(t.index), func(i int) bool {
		return t.index[i].firstKey > key
	})

	return idx - 1
}

// scanDir reads all records in t whose parent directory equals dir, in
// sorted name order.
func (t *table) scanDir(dir string) ([]Entry, error) {

	if t == nil || len(t.index) == 0 {
		return nil, nil
	}

	prefix := dir + keySep
	prefixBytes := []byte(prefix)
	startBlock := max(0, t.findBlock(prefix))

	var out []Entry

	for bID := startBlock; bID < len(t.index); bID++ {
		if bID > startBlock && blockPastPrefix(t.index[bID].firstKey, prefix, prefixBytes) {
			break
		}

		seekPrefix := ""
		if bID == startBlock {
			seekPrefix = prefix
		}

		done, err := t.scanBlockDir(bID, seekPrefix, dir, prefixBytes, &out)
		if err != nil {
			return nil, err
		}

		if done {
			break
		}
	}

	return out, nil
}

// blockPastPrefix reports whether a block starting at firstKey lies past
// all keys sharing prefix.
func blockPastPrefix(firstKey, prefix string, prefixBytes []byte) bool {
	return firstKey > prefix && !bytes.HasPrefix([]byte(firstKey), prefixBytes)
}

// scanBlockDir loads block bID and collects entries matching prefixBytes,
// seeking with lowerBound when seekPrefix is non-empty.
func (t *table) scanBlockDir(
	bID int,
	seekPrefix, dir string,
	prefixBytes []byte,
	out *[]Entry,
) (bool, error) {

	blk, err := t.loadBlock(bID)
	if err != nil {
		return false, err
	}

	start := 0
	if seekPrefix != "" {
		start = blk.lowerBound(seekPrefix)
	}

	return collectDirEntries(blk, start, dir, prefixBytes, out)
}

// collectDirEntries appends entries from blk[start:] matching prefixBytes
// to out, returning done=true once a key past prefixBytes is seen.
func collectDirEntries(blk *block, start int, dir string, prefixBytes []byte, out *[]Entry) (bool, error) {

	for i := start; i < len(blk.entries); i++ {
		kb := blk.keyBytes(i)
		if !bytes.HasPrefix(kb, prefixBytes) {
			return true, nil
		}

		rec, err := decodeRecord(blk.valBytes(i))
		if err != nil {
			return false, err
		}

		*out = append(*out, Entry{
			Dir:    dir,
			Name:   string(kb[len(prefixBytes):]),
			Record: rec,
		})
	}

	return false, nil
}

// check verifies every block CRC, key syntax, strict global key ordering,
// and record decoding across the entire table.
func (t *table) check() error {

	if t == nil {
		return nil
	}

	var total uint64
	var prevKey string

	for i := range t.index {
		blk, err := t.readBlockUncached(i)
		if err != nil {
			return err
		}

		prevKey, err = checkBlockEntries(blk, prevKey)
		if err != nil {
			return err
		}

		total += uint64(len(blk.entries))
	}

	if total != t.recordCount {
		return fmt.Errorf("%w: table record count %d != footer %d", ErrCorrupt, total, t.recordCount)
	}

	return nil
}

// checkBlockEntries validates key ordering, key syntax and record decoding
// for every entry in blk.
func checkBlockEntries(blk *block, prevKey string) (string, error) {

	for j := range blk.entries {
		key := string(blk.keyBytes(j))
		if prevKey != "" && key <= prevKey {
			return "", fmt.Errorf("%w: table keys out of order across blocks", ErrCorrupt)
		}

		if _, err := splitKey(key); err != nil {
			return "", err
		}

		if _, err := decodeRecord(blk.valBytes(j)); err != nil {
			return "", err
		}

		prevKey = key
	}

	return prevKey, nil
}
