package store

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"sort"
)

// block holds a decoded 64 KiB table data block with offsets into its raw
// backing buffer.
type block struct {
	// buf is the raw block payload read from the table file.
	buf []byte
	// entries lists the sorted entries stored in buf.
	entries []blockEntry
}

// Block decoding bounds.
const (
	// maxBlockEntries caps the number of entries in a single block to guard
	// against corrupt length floods.
	maxBlockEntries = 1 << 20
	// estBytesPerEntry estimates entry size to pre-size the entries slice.
	estBytesPerEntry = 64
)

// decodeBlock parses all length-prefixed (key, value) entries from buf and
// checks that keys are strictly ascending.
func decodeBlock(buf []byte) (*block, error) {

	if len(buf) == 0 || len(buf) > maxTableBlockBytes {
		return nil, fmt.Errorf("%w: invalid block length %d", ErrCorrupt, len(buf))
	}

	entries := make([]blockEntry, 0, max(1, len(buf)/estBytesPerEntry))
	var prevKey []byte

	off := 0
	for off < len(buf) {
		e, nextOff, err := decodeBlockEntry(buf, off)
		if err != nil {
			return nil, err
		}

		key := buf[e.keyOff : e.keyOff+e.keyLen]
		if prevKey != nil && bytes.Compare(prevKey, key) >= 0 {
			return nil, fmt.Errorf("%w: block keys out of order", ErrCorrupt)
		}

		prevKey = key
		entries = append(entries, e)

		if len(entries) > maxBlockEntries {
			return nil, fmt.Errorf("%w: block entry count exceeds limit", ErrCorrupt)
		}

		off = nextOff
	}

	return &block{buf: buf, entries: entries}, nil
}

// decodeBlockEntry parses one entry starting at buf[off] and returns its
// descriptor and the next byte offset.
func decodeBlockEntry(buf []byte, off int) (blockEntry, int, error) {

	kLen, n := binary.Uvarint(buf[off:])
	if n <= 0 || kLen == 0 || kLen > maxKeyLen || int(kLen) > len(buf)-off-n {
		return blockEntry{}, 0, fmt.Errorf("%w: bad block key length", ErrCorrupt)
	}

	keyOff := off + n
	valLenOff := keyOff + int(kLen)

	vLen, m := binary.Uvarint(buf[valLenOff:])
	if m <= 0 || vLen > maxTableBlockBytes || int(vLen) > len(buf)-valLenOff-m {
		return blockEntry{}, 0, fmt.Errorf("%w: bad block value length", ErrCorrupt)
	}

	valOff := valLenOff + m
	nextOff := valOff + int(vLen)

	return blockEntry{
		keyOff: uint32(keyOff), //nolint:gosec // G115: len(buf) <= maxTableBlockBytes
		keyLen: uint32(kLen),
		valOff: uint32(valOff), //nolint:gosec // G115: len(buf) <= maxTableBlockBytes
		valLen: uint32(vLen),
	}, nextOff, nil
}

// find performs a binary search for key in b and returns its encoded value
// slice if found.
func (b *block) find(key string) ([]byte, bool) {

	idx := sort.Search(len(b.entries), func(i int) bool {
		e := b.entries[i]

		return string(b.buf[e.keyOff:e.keyOff+e.keyLen]) >= key
	})

	if idx >= len(b.entries) {
		return nil, false
	}

	e := b.entries[idx]
	if string(b.buf[e.keyOff:e.keyOff+e.keyLen]) != key {
		return nil, false
	}

	return b.buf[e.valOff : e.valOff+e.valLen], true
}

// lowerBound returns the smallest index i in b whose key is >= prefix.
func (b *block) lowerBound(prefix string) int {

	return sort.Search(len(b.entries), func(i int) bool {
		e := b.entries[i]

		return string(b.buf[e.keyOff:e.keyOff+e.keyLen]) >= prefix
	})
}

// keyBytes returns the key slice for entry index i.
func (b *block) keyBytes(i int) []byte {

	e := b.entries[i]

	return b.buf[e.keyOff : e.keyOff+e.keyLen]
}

// valBytes returns the encoded record value slice for entry index i.
func (b *block) valBytes(i int) []byte {

	e := b.entries[i]

	return b.buf[e.valOff : e.valOff+e.valLen]
}
