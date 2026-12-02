package store

import (
	"encoding/binary"
	"fmt"
	"hash/crc32"
)

// journalOp identifies the mutation encoded in a journal frame payload.
type journalOp uint8

// Journal operation types and framing sizes.
const (
	// opPut inserts or updates a single manifest record.
	opPut journalOp = 1
	// opDelete removes a single manifest record.
	opDelete journalOp = 2
	// opDeleteSubtree removes a directory record and all its descendants.
	opDeleteSubtree journalOp = 3
	// journalHeaderSize is uint32 payload length + uint32 CRC-32C.
	journalHeaderSize = 8
	// maxJournalPayload caps one journal frame payload (4 MiB).
	maxJournalPayload = 4 << 20
)

// encodeJournalPut builds a CRC-32C framed journal record for Put.
func encodeJournalPut(key string, rec *Record, crcTable *crc32.Table) ([]byte, error) {

	val, err := encodeRecord(nil, rec)
	if err != nil {
		return nil, err
	}

	payload := make([]byte, 0, 1+varintLen(uint64(len(key)))+len(key)+varintLen(uint64(len(val)))+len(val))
	payload = append(payload, byte(opPut))
	payload = binary.AppendUvarint(payload, uint64(len(key)))
	payload = append(payload, key...)
	payload = binary.AppendUvarint(payload, uint64(len(val)))
	payload = append(payload, val...)

	return frameJournalPayload(payload, crcTable)
}

// encodeJournalDelete builds a CRC-32C framed journal record for Delete or
// DeleteSubtree.
func encodeJournalDelete(op journalOp, key string, crcTable *crc32.Table) ([]byte, error) {

	payload := make([]byte, 0, 1+varintLen(uint64(len(key)))+len(key))
	payload = append(payload, byte(op))
	payload = binary.AppendUvarint(payload, uint64(len(key)))
	payload = append(payload, key...)

	return frameJournalPayload(payload, crcTable)
}

// frameJournalPayload prepends little-endian payload length and CRC-32C.
func frameJournalPayload(payload []byte, crcTable *crc32.Table) ([]byte, error) {

	if len(payload) > maxJournalPayload {
		return nil, fmt.Errorf("%w: journal payload of %d bytes", ErrMalformed, len(payload))
	}

	frame := make([]byte, journalHeaderSize+len(payload))
	binary.LittleEndian.PutUint32(frame[:4], uint32(len(payload))) //nolint:gosec // G115: bounded by maxJournalPayload
	binary.LittleEndian.PutUint32(frame[4:journalHeaderSize], crc32.Checksum(payload, crcTable))
	copy(frame[journalHeaderSize:], payload)

	return frame, nil
}
