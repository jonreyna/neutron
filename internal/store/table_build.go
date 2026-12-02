package store

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"os"
)

// tableBuild streams sorted (key, encodedValue) pairs into a temporary table
// file in 64 KiB blocks, writing the block index and checksummed footer on
// finish.
type tableBuild struct {
	// file is the open temporary table file.
	file *os.File
	// buf buffers writes to file.
	buf *bufio.Writer
	// crcTable is the Castagnoli CRC-32C table.
	crcTable *crc32.Table
	// blockBuf accumulates entries for the current 64 KiB block.
	blockBuf []byte
	// blockFirstKey is the first key in blockBuf.
	blockFirstKey string
	// prevKey is the last key written, used to enforce strict ordering.
	prevKey string
	// hasPrev reports whether at least one key has been written.
	hasPrev bool
	// offset tracks the current byte offset in file.
	offset int64
	// recordCount is the total number of records written.
	recordCount uint64
	// index holds metadata for every flushed block.
	index []blockIndex
}

// Table format constants.
const (
	// tableBlockTarget is the target size of each table data block (64 KiB).
	tableBlockTarget = 64 << 10
	// tableMagic identifies the table footer format.
	tableMagic = "NTRNTBL1"
	// tableFooterSize is the fixed byte length of the table footer.
	tableFooterSize = 36
	// tableMagicSize is the byte length of tableMagic.
	tableMagicSize = 8
	// tableFooterBodySize is the number of footer bytes covered by footerCRC.
	tableFooterBodySize = 32
	// tableWriteBufSize is the bufio writer size during compaction.
	tableWriteBufSize = 256 << 10
)

// newTableBuild creates a new temporary table file at path.
func newTableBuild(path string) (*tableBuild, error) {

	//nolint:gosec // G304: path is table.tmp inside the opened store directory
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, filePerm)
	if err != nil {
		return nil, fmt.Errorf("create table %s: %w", path, err)
	}

	return &tableBuild{
		file:     f,
		buf:      bufio.NewWriterSize(f, tableWriteBufSize),
		crcTable: crc32.MakeTable(crc32.Castagnoli),
		blockBuf: make([]byte, 0, tableBlockTarget),
	}, nil
}

// add appends a key and pre-encoded record value to the table. Keys must be
// added in strictly ascending order.
func (tb *tableBuild) add(key string, val []byte) error {

	if tb.hasPrev && key <= tb.prevKey {
		return fmt.Errorf("%w: non-ascending table key %q after %q", ErrCorrupt, key, tb.prevKey)
	}

	entrySize := varintLen(uint64(len(key))) + len(key) + varintLen(uint64(len(val))) + len(val)
	if len(tb.blockBuf) > 0 && len(tb.blockBuf)+entrySize > tableBlockTarget {
		if err := tb.flushBlock(); err != nil {
			return err
		}
	}

	if len(tb.blockBuf) == 0 {
		tb.blockFirstKey = key
	}

	tb.blockBuf = binary.AppendUvarint(tb.blockBuf, uint64(len(key)))
	tb.blockBuf = append(tb.blockBuf, key...)
	tb.blockBuf = binary.AppendUvarint(tb.blockBuf, uint64(len(val)))
	tb.blockBuf = append(tb.blockBuf, val...)
	tb.prevKey = key
	tb.hasPrev = true
	tb.recordCount++

	return nil
}

// flushBlock writes the accumulated blockBuf to file and records its index
// entry.
func (tb *tableBuild) flushBlock() error {

	if len(tb.blockBuf) == 0 {
		return nil
	}

	if uint64(len(tb.blockBuf)) > uint64(^uint32(0)) {
		return fmt.Errorf("%w: table block exceeds 4 GiB", ErrMalformed)
	}

	crc := crc32.Checksum(tb.blockBuf, tb.crcTable)
	if _, err := tb.buf.Write(tb.blockBuf); err != nil {
		return fmt.Errorf("write table block: %w", err)
	}

	tb.index = append(tb.index, blockIndex{
		firstKey: tb.blockFirstKey,
		offset:   tb.offset,
		length:   uint32(len(tb.blockBuf)), //nolint:gosec // G115: checked above
		crc:      crc,
	})
	tb.offset += int64(len(tb.blockBuf))
	tb.blockBuf = tb.blockBuf[:0]
	tb.blockFirstKey = ""

	return nil
}

// finish flushes the last block, writes the index and checksummed footer,
// fsyncs the file and closes it.
func (tb *tableBuild) finish() error {

	if err := tb.flushBlock(); err != nil {
		return errors.Join(err, tb.abort())
	}

	indexBytes := encodeBlockIndex(tb.index)
	if uint64(len(indexBytes)) > uint64(^uint32(0)) {
		return errors.Join(fmt.Errorf("%w: table index exceeds 4 GiB", ErrMalformed), tb.abort())
	}

	indexOffset := tb.offset
	indexCRC := crc32.Checksum(indexBytes, tb.crcTable)

	if _, err := tb.buf.Write(indexBytes); err != nil {
		return errors.Join(fmt.Errorf("write table index: %w", err), tb.abort())
	}

	footer := encodeTableFooter(
		uint64(indexOffset),     //nolint:gosec // G115: offset is non-negative
		uint32(len(indexBytes)), //nolint:gosec // G115: checked above
		indexCRC,
		tb.recordCount,
		tb.crcTable,
	)

	if _, err := tb.buf.Write(footer[:]); err != nil {
		return errors.Join(fmt.Errorf("write table footer: %w", err), tb.abort())
	}

	if err := tb.buf.Flush(); err != nil {
		return errors.Join(fmt.Errorf("flush table: %w", err), tb.abort())
	}

	if err := tb.file.Sync(); err != nil {
		return errors.Join(fmt.Errorf("sync table: %w", err), tb.abort())
	}

	if err := tb.file.Close(); err != nil {
		return fmt.Errorf("close table: %w", err)
	}

	tb.file = nil

	return nil
}

// abort closes the temporary file if still open.
func (tb *tableBuild) abort() error {

	if tb.file == nil {
		return nil
	}

	f := tb.file
	tb.file = nil

	if err := f.Close(); err != nil {
		return fmt.Errorf("close aborted table: %w", err)
	}

	return nil
}

// encodeBlockIndex serializes index entries into binary form.
func encodeBlockIndex(index []blockIndex) []byte {

	out := binary.AppendUvarint(nil, uint64(len(index)))

	for _, bi := range index {
		out = binary.AppendUvarint(out, uint64(len(bi.firstKey)))
		out = append(out, bi.firstKey...)
		out = binary.AppendUvarint(out, uint64(bi.offset)) //nolint:gosec // G115: offset is non-negative
		out = binary.AppendUvarint(out, uint64(bi.length))
		out = binary.LittleEndian.AppendUint32(out, bi.crc)
	}

	return out
}

// encodeTableFooter encodes the fixed 36-byte table footer with CRC-32C.
func encodeTableFooter(
	indexOffset uint64,
	indexLen, indexCRC uint32,
	recordCount uint64,
	crcTable *crc32.Table,
) [tableFooterSize]byte {

	const (
		offIndexOff  = 8
		offIndexLen  = 16
		offIndexCRC  = 20
		offRecCount  = 24
		offFooterCRC = 32
	)

	var footer [tableFooterSize]byte
	copy(footer[:tableMagicSize], tableMagic)
	binary.LittleEndian.PutUint64(footer[offIndexOff:], indexOffset)
	binary.LittleEndian.PutUint32(footer[offIndexLen:], indexLen)
	binary.LittleEndian.PutUint32(footer[offIndexCRC:], indexCRC)
	binary.LittleEndian.PutUint64(footer[offRecCount:], recordCount)

	crc := crc32.Checksum(footer[:tableFooterBodySize], crcTable)
	binary.LittleEndian.PutUint32(footer[offFooterCRC:], crc)

	return footer
}

// varintLen returns the encoded byte length of an unsigned varint.
func varintLen(v uint64) int {

	const bitsPerByte = 7

	n := 1
	for v >= 1<<bitsPerByte {
		v >>= bitsPerByte
		n++
	}

	return n
}
