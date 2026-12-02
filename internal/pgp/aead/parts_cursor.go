package aead

// partsCursor reads the concatenation of byte slices in order without
// joining them or changing the caller's slice.
type partsCursor struct {
	// parts are the slices not yet fully read.
	parts [][]byte
	// off is how much of parts[0] has been read.
	off int
}

// read fills dst with the next len(dst) octets. The parts must hold at
// least that many.
func (c *partsCursor) read(dst []byte) {

	for len(dst) > 0 {
		n := copy(dst, c.parts[0][c.off:])
		dst = dst[n:]
		c.off += n

		if c.off == len(c.parts[0]) {
			c.parts, c.off = c.parts[1:], 0
		}
	}
}
