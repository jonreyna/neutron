package packet

// Padding is a Padding packet (RFC 9580 §5.14), which hides the size of
// the data around it. Readers ignore it.
type Padding struct {
	// Data is the padding, normally random octets.
	Data []byte
}

// Tag returns [TagPadding].
func (*Padding) Tag() Tag { return TagPadding }

// AppendBody appends the packet body to b.
func (p *Padding) AppendBody(b []byte) ([]byte, error) { return append(b, p.Data...), nil }
