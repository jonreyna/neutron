package packet

// Compressed is a Compressed Data packet (RFC 9580 §5.6). Its Data holds
// further packets once decompressed.
type Compressed struct {
	// Algorithm is the compression algorithm.
	Algorithm CompressionAlgorithm
	// Data is the compressed data.
	Data []byte
}

// parseCompressed parses a Compressed Data packet body.
func parseCompressed(body []byte) (*Compressed, error) {

	c := newCursor(body)
	p := &Compressed{Algorithm: CompressionAlgorithm(c.u8("algorithm"))}
	p.Data = c.rest()

	if err := c.done("compressed data"); err != nil {
		return nil, err
	}

	return p, nil
}

// Tag returns [TagCompressed].
func (*Compressed) Tag() Tag { return TagCompressed }

// AppendBody appends the packet body to b.
func (p *Compressed) AppendBody(b []byte) ([]byte, error) {
	return append(append(b, byte(p.Algorithm)), p.Data...), nil
}
