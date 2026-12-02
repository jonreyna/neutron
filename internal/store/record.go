package store

import (
	"encoding/binary"
	"errors"
	"fmt"
)

// Record holds the synced state of one file or directory in the manifest.
type Record struct {
	// Kind is [KindFile] or [KindDir].
	Kind Kind `json:"kind"`
	// Size is the local file size in bytes (0 for directories).
	Size int64 `json:"size"`
	// MtimeSec is the local modification time in Unix seconds.
	MtimeSec int64 `json:"mtime_sec"`
	// MtimeNsec is the sub-second modification time in nanoseconds.
	MtimeNsec int32 `json:"mtime_nsec"`
	// HasSHA1 reports whether SHA1 holds a valid content digest.
	HasSHA1 bool `json:"has_sha1"`
	// SHA1 is the 20-byte content SHA-1 digest when HasSHA1 is true.
	SHA1 [20]byte `json:"sha1"`
	// NodeID is the remote Proton Drive link or node ID.
	NodeID string `json:"node_id"`
	// Status is the sync state of the record.
	Status Status `json:"status"`
	// Detail is an optional human-readable note (for example a conflict reason).
	Detail string `json:"detail,omitempty"`
	// WriterID is the 1-based index into writers.json identifying which
	// writer produced the upload, or 0 if unset.
	WriterID uint32 `json:"writer_id"`
}

// Record binary encoding constants.
const (
	// recordFlagSHA1 marks that a 20-byte SHA-1 digest follows the header.
	recordFlagSHA1 = 1 << 0
	// recordFlagDetail marks that a length-prefixed Detail string is present.
	recordFlagDetail = 1 << 1
	// recordFlagMask is the bitmask of defined record flags.
	recordFlagMask = recordFlagSHA1 | recordFlagDetail
	// sha1Size is the length of a SHA-1 digest in bytes.
	sha1Size = 20
	// recordHeaderBytes is the fixed 3-byte prefix: kind, status, flags.
	recordHeaderBytes = 3
	// maxRecordFieldLen caps NodeID and Detail length to prevent OOM on
	// corrupt inputs.
	maxRecordFieldLen = 1 << 20
	// maxMtimeNsec is the largest valid nanosecond offset within a second.
	maxMtimeNsec = 999_999_999
)

// ErrMalformed reports an invalid key, record or path passed to a store
// method.
var ErrMalformed = errors.New("malformed")

// ErrCorrupt reports on-disk store data whose framing, ordering or CRC-32C
// checksum failed validation.
var ErrCorrupt = errors.New("corrupt")

// encodeRecord appends the compact varint encoding of r to dst.
func encodeRecord(dst []byte, r *Record) ([]byte, error) {

	if err := validateRecord(r); err != nil {
		return nil, err
	}

	var flags byte
	if r.HasSHA1 {
		flags |= recordFlagSHA1
	}

	if r.Detail != "" {
		flags |= recordFlagDetail
	}

	dst = append(dst, byte(r.Kind), byte(r.Status), flags)
	dst = binary.AppendVarint(dst, r.Size)
	dst = binary.AppendVarint(dst, r.MtimeSec)
	dst = binary.AppendVarint(dst, int64(r.MtimeNsec))
	dst = binary.AppendUvarint(dst, uint64(r.WriterID))

	if r.HasSHA1 {
		dst = append(dst, r.SHA1[:]...)
	}

	dst = appendLenString(dst, r.NodeID)
	if r.Detail != "" {
		dst = appendLenString(dst, r.Detail)
	}

	return dst, nil
}

// validateRecord verifies that r's fields are within legal bounds before
// encoding.
func validateRecord(r *Record) error {

	if !r.Kind.valid() {
		return fmt.Errorf("%w: record kind %s", ErrMalformed, r.Kind)
	}

	if !r.Status.valid() {
		return fmt.Errorf("%w: record status %s", ErrMalformed, r.Status)
	}

	if r.Size < 0 {
		return fmt.Errorf("%w: negative record size %d", ErrMalformed, r.Size)
	}

	if r.MtimeNsec < 0 || r.MtimeNsec > maxMtimeNsec {
		return fmt.Errorf("%w: record mtime_nsec %d", ErrMalformed, r.MtimeNsec)
	}

	if len(r.NodeID) > maxRecordFieldLen || len(r.Detail) > maxRecordFieldLen {
		return fmt.Errorf("%w: record string field too long", ErrMalformed)
	}

	return nil
}

// decodeRecord decodes a binary record produced by encodeRecord.
func decodeRecord(src []byte) (Record, error) {

	if len(src) < recordHeaderBytes {
		return Record{}, fmt.Errorf("%w: short record of %d bytes", ErrCorrupt, len(src))
	}

	r := Record{Kind: Kind(src[0]), Status: Status(src[1])}
	flags := src[2]

	if !r.Kind.valid() || !r.Status.valid() || flags&^recordFlagMask != 0 {
		return Record{}, fmt.Errorf("%w: invalid record header", ErrCorrupt)
	}

	rest, err := decodeRecordScalars(src[recordHeaderBytes:], &r)
	if err != nil {
		return Record{}, err
	}

	if err := decodeRecordTail(rest, flags, &r); err != nil {
		return Record{}, err
	}

	return r, nil
}

// decodeRecordScalars reads Size, MtimeSec, MtimeNsec and WriterID from src.
func decodeRecordScalars(src []byte, r *Record) ([]byte, error) {

	size, rest, err := readVarint(src)
	if err != nil || size < 0 {
		return nil, fmt.Errorf("%w: record size", ErrCorrupt)
	}

	mtimeSec, rest, err := readVarint(rest)
	if err != nil {
		return nil, fmt.Errorf("%w: record mtime_sec", ErrCorrupt)
	}

	mtimeNsec, rest, err := readVarint(rest)
	if err != nil || mtimeNsec < 0 || mtimeNsec > maxMtimeNsec {
		return nil, fmt.Errorf("%w: record mtime_nsec", ErrCorrupt)
	}

	writerID, rest, err := readUvarint(rest)
	if err != nil || writerID > uint64(^uint32(0)) {
		return nil, fmt.Errorf("%w: record writer_id", ErrCorrupt)
	}

	r.Size = size
	r.MtimeSec = mtimeSec
	r.MtimeNsec = int32(mtimeNsec)
	r.WriterID = uint32(writerID)

	return rest, nil
}

// decodeRecordTail reads optional SHA-1, NodeID and optional Detail from src.
func decodeRecordTail(src []byte, flags byte, r *Record) error {

	rest := src
	if flags&recordFlagSHA1 != 0 {
		if len(rest) < sha1Size {
			return fmt.Errorf("%w: truncated record sha1", ErrCorrupt)
		}

		r.HasSHA1 = true
		copy(r.SHA1[:], rest[:sha1Size])
		rest = rest[sha1Size:]
	}

	var err error

	r.NodeID, rest, err = readLenString(rest, maxRecordFieldLen)
	if err != nil {
		return fmt.Errorf("%w: record node_id: %w", ErrCorrupt, err)
	}

	if flags&recordFlagDetail != 0 {
		r.Detail, rest, err = readLenString(rest, maxRecordFieldLen)
		if err != nil {
			return fmt.Errorf("%w: record detail: %w", ErrCorrupt, err)
		}
	}

	if len(rest) != 0 {
		return fmt.Errorf("%w: %d trailing record bytes", ErrCorrupt, len(rest))
	}

	return nil
}

// appendLenString appends uvarint(len(s)) followed by the bytes of s.
func appendLenString(dst []byte, s string) []byte {

	dst = binary.AppendUvarint(dst, uint64(len(s)))

	return append(dst, s...)
}

// readVarint decodes a signed varint and returns the value and unread tail.
func readVarint(src []byte) (int64, []byte, error) {

	v, n := binary.Varint(src)
	if n <= 0 {
		return 0, nil, fmt.Errorf("%w: bad varint", ErrCorrupt)
	}

	return v, src[n:], nil
}

// readUvarint decodes an unsigned varint and returns the value and unread tail.
func readUvarint(src []byte) (uint64, []byte, error) {

	v, n := binary.Uvarint(src)
	if n <= 0 {
		return 0, nil, fmt.Errorf("%w: bad uvarint", ErrCorrupt)
	}

	return v, src[n:], nil
}

// readLenString decodes a uvarint-prefixed string bounded by maxLen.
func readLenString(src []byte, maxLen int) (string, []byte, error) {

	length, rest, err := readUvarint(src)
	if err != nil {
		return "", nil, err
	}

	if length > uint64(maxLen) || length > uint64(len(rest)) { //nolint:gosec // G115: maxLen is positive
		return "", nil, fmt.Errorf("%w: string length %d exceeds %d", ErrCorrupt, length, len(rest))
	}

	return string(rest[:length]), rest[length:], nil
}
