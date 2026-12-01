package packet

import (
	"encoding/binary"
	"fmt"
)

// cursor reads big-endian fields from a packet body. The first failure
// sticks: later reads return zero values, and err reports the first
// field that didn't fit. Slices it returns alias data, with their capacity
// capped so an append can't overwrite the octets after them.
type cursor struct {
	// data is the body being read.
	data []byte
	// off is the offset of the next unread octet.
	off int
	// err is the first error, or nil.
	err error
}

// Field sizes the cursor reads.
const (
	// uint16Size is the size of a 2-octet field.
	uint16Size = 2
	// uint32Size is the size of a 4-octet field.
	uint32Size = 4
	// bitsPerOctet converts an MPI bit count to octets.
	bitsPerOctet = 8
)

// newCursor returns a cursor at the start of data.
func newCursor(data []byte) *cursor { return &cursor{data: data} }

// fail records err unless an earlier error is already recorded.
func (c *cursor) fail(err error) {

	if c.err == nil {
		c.err = err
	}
}

// remaining returns how many octets are left to read.
func (c *cursor) remaining() int { return len(c.data) - c.off }

// bytes reads the next n octets of the field named what.
func (c *cursor) bytes(n int, what string) []byte {

	if c.err != nil {
		return nil
	}

	if n < 0 || n > c.remaining() {
		c.fail(fmt.Errorf("%w: %s needs %d octets, %d left", ErrMalformed, what, n, c.remaining()))

		return nil
	}

	b := c.data[c.off : c.off+n : c.off+n]
	c.off += n

	return b
}

// rest reads every octet left.
func (c *cursor) rest() []byte { return c.bytes(c.remaining(), "rest") }

// u8 reads a 1-octet field named what.
func (c *cursor) u8(what string) uint8 {

	b := c.bytes(1, what)
	if b == nil {
		return 0
	}

	return b[0]
}

// u16 reads a 2-octet big-endian field named what.
func (c *cursor) u16(what string) uint16 {

	b := c.bytes(uint16Size, what)
	if b == nil {
		return 0
	}

	return binary.BigEndian.Uint16(b)
}

// u32 reads a 4-octet big-endian field named what.
func (c *cursor) u32(what string) uint32 {

	b := c.bytes(uint32Size, what)
	if b == nil {
		return 0
	}

	return binary.BigEndian.Uint32(b)
}

// mpi reads a multiprecision integer named what.
func (c *cursor) mpi(what string) MPI {

	bits := c.u16(what + " bit count")
	b := c.bytes((int(bits)+bitsPerOctet-1)/bitsPerOctet, what)

	return MPI{Bits: bits, Bytes: b}
}

// prefixed reads a field that starts with a 1-octet length, returning the
// field without its length.
func (c *cursor) prefixed(what string) []byte {

	n := c.u8(what + " length")

	return c.bytes(int(n), what)
}

// done returns the first error, or [ErrMalformed] if octets are left over
// in the packet named what.
func (c *cursor) done(what string) error {

	if c.err != nil {
		return fmt.Errorf("%s: %w", what, c.err)
	}

	if c.remaining() != 0 {
		return fmt.Errorf("%w: %s: %d trailing octets", ErrMalformed, what, c.remaining())
	}

	return nil
}
