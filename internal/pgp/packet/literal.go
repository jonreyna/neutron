package packet

import "encoding/binary"

// Literal is a Literal Data packet (RFC 9580 §5.9).
type Literal struct {
	// Format says how the data is formatted: 'b' for binary, 'u' for
	// UTF-8 text, or the deprecated 't' and 'l'.
	Format byte
	// FileName is the file name, at most 255 octets and possibly empty.
	// It isn't necessarily valid UTF-8.
	FileName []byte
	// Date is a date for the data in seconds since the Unix epoch, often
	// the file's modification time, or 0 for none.
	Date uint32
	// Data is the literal data.
	Data []byte
}

// literalFieldsSize is the size of a Literal Data body before the file
// name and data: the format, file name length and date octets.
const literalFieldsSize = 1 + 1 + 4

// parseLiteral parses a Literal Data packet body.
func parseLiteral(body []byte) (*Literal, error) {

	c := newCursor(body)
	l := &Literal{Format: c.u8("format")}
	l.FileName = c.prefixed("file name")
	l.Date = c.u32("date")
	l.Data = c.rest()

	if err := c.done("literal data"); err != nil {
		return nil, err
	}

	return l, nil
}

// Tag returns [TagLiteral].
func (*Literal) Tag() Tag { return TagLiteral }

// AppendBody appends the packet body to b.
func (l *Literal) AppendBody(b []byte) ([]byte, error) {

	n, err := narrow[uint8](len(l.FileName), "file name")
	if err != nil {
		return nil, err
	}

	b = append(b, l.Format, n)
	b = append(b, l.FileName...)
	b = binary.BigEndian.AppendUint32(b, l.Date)

	return append(b, l.Data...), nil
}

// bodyLen returns the length of the packet body.
func (l *Literal) bodyLen() int { return literalFieldsSize + len(l.FileName) + len(l.Data) }
