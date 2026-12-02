package packet

import (
	"encoding/binary"
	"fmt"
)

// frame is one packet as framed on the wire: its header fields, its
// body with any partial lengths joined, and its size.
type frame struct {
	// tag is the Packet Type ID.
	tag Tag
	// format is the header format.
	format Format
	// partial is true if the body used Partial Body Lengths.
	partial bool
	// body is the packet body. It aliases the input unless partial is
	// true, when it is a new slice.
	body []byte
	// size is how many input octets the packet took, headers included.
	size int
}

// bodyLength is one decoded OpenPGP format length.
type bodyLength struct {
	// n is the length, or the size of this part for a partial length.
	n int
	// partial is true for a Partial Body Length.
	partial bool
	// size is how many octets the length took.
	size int
}

// Header octet layout and length encodings (RFC 9580 §4.2).
const (
	// headerAlwaysOne is bit 7 of the first header octet, always set.
	headerAlwaysOne = 0x80
	// headerOpenPGP is bit 6 of the first header octet, set for the
	// OpenPGP format.
	headerOpenPGP = 0x40
	// tagMaskOpenPGP extracts the tag from an OpenPGP format header.
	tagMaskOpenPGP = 0x3F
	// tagMaskLegacy extracts the tag from a legacy header after a shift
	// right by legacyTagShift.
	tagMaskLegacy = 0x0F
	// legacyTagShift is where the tag starts in a legacy header.
	legacyTagShift = 2
	// legacyLengthTypeMask extracts a legacy header's length type.
	legacyLengthTypeMask = 0x03
	// legacyTagLimit is the first tag a legacy header can't encode.
	legacyTagLimit = 16
	// oneOctetLimit is the first length that needs two octets.
	oneOctetLimit = 192
	// twoOctetLimit is the first length that needs five octets.
	twoOctetLimit = 8384
	// twoOctetBase is added to a 2-octet length, less oneOctetLimit, to
	// encode it: the first octet then falls in 192 to 223.
	twoOctetBase = 0xC000
	// partialFirst is the lowest first octet of a partial length.
	partialFirst = 224
	// partialExponentMask extracts a partial length's power of two.
	partialExponentMask = 0x1F
	// fiveOctetMarker is the first octet of a 5-octet length.
	fiveOctetMarker = 255
	// twoOctetLengthSize is the size of a 2-octet length.
	twoOctetLengthSize = 2
	// fiveOctetLengthSize is the size of a 5-octet length.
	fiveOctetLengthSize = 5
	// minFirstPartial is the smallest allowed first partial length.
	minFirstPartial = 512
	// maxPartialExponent is the largest allowed partial length exponent.
	maxPartialExponent = 30
)

// Legacy format length types (RFC 9580 §4.2.2).
const (
	// legacyLengthOne is a 1-octet length.
	legacyLengthOne = 0
	// legacyLengthTwo is a 2-octet length.
	legacyLengthTwo = 1
	// legacyLengthFour is a 4-octet length.
	legacyLengthFour = 2
	// legacyLengthIndeterminate means the packet runs to the end.
	legacyLengthIndeterminate = 3
)

// readFrame reads the packet at the start of data.
func readFrame(data []byte) (frame, error) {

	if len(data) == 0 {
		return frame{}, fmt.Errorf("%w: missing packet header", ErrMalformed)
	}

	first := data[0]
	if first&headerAlwaysOne == 0 {
		return frame{}, fmt.Errorf("%w: header octet %#02x lacks bit 7", ErrMalformed, first)
	}

	var (
		f   frame
		err error
	)

	if first&headerOpenPGP != 0 {
		f, err = readOpenPGPFrame(data)
	} else {
		f, err = readLegacyFrame(data)
	}

	if err != nil {
		return frame{}, err
	}

	if f.tag == TagReserved {
		return frame{}, fmt.Errorf("%w: reserved packet tag 0", ErrMalformed)
	}

	return f, nil
}

// readOpenPGPFrame reads a packet with an OpenPGP format header.
func readOpenPGPFrame(data []byte) (frame, error) {

	f := frame{tag: Tag(data[0] & tagMaskOpenPGP), format: FormatOpenPGP}

	l, err := readBodyLength(data[1:])
	if err != nil {
		return frame{}, err
	}

	off := 1 + l.size
	if !l.partial {
		if l.n > len(data)-off {
			return frame{}, fmt.Errorf("%w: %s body of %d octets, %d left", ErrMalformed, f.tag, l.n, len(data)-off)
		}

		f.body = data[off : off+l.n : off+l.n]
		f.size = off + l.n

		return f, nil
	}

	if !f.tag.isData() {
		return frame{}, fmt.Errorf("%w: partial body length on a %s packet", ErrMalformed, f.tag)
	}

	if l.n < minFirstPartial {
		return frame{}, fmt.Errorf("%w: first partial body length %d is under %d", ErrMalformed, l.n, minFirstPartial)
	}

	return readPartialBody(f, data, off, l)
}

// readPartialBody joins the parts of a body that starts with the partial
// length l, whose data begins at off.
func readPartialBody(f frame, data []byte, off int, l bodyLength) (frame, error) {

	var body []byte

	for {
		if l.n > len(data)-off {
			return frame{}, fmt.Errorf("%w: %s body part of %d octets, %d left",
				ErrMalformed, f.tag, l.n, len(data)-off)
		}

		body = append(body, data[off:off+l.n]...)
		off += l.n

		if !l.partial {
			break
		}

		var err error

		l, err = readBodyLength(data[off:])
		if err != nil {
			return frame{}, err
		}

		off += l.size
	}

	f.body, f.partial, f.size = body, true, off

	return f, nil
}

// readBodyLength decodes the OpenPGP format length at the start of b.
func readBodyLength(b []byte) (bodyLength, error) {

	if len(b) == 0 {
		return bodyLength{}, fmt.Errorf("%w: missing body length", ErrMalformed)
	}

	switch first := int(b[0]); {
	case first < oneOctetLimit:
		return bodyLength{n: first, size: 1}, nil
	case first < partialFirst:
		if len(b) < twoOctetLengthSize {
			return bodyLength{}, fmt.Errorf("%w: truncated 2-octet body length", ErrMalformed)
		}

		n := int(binary.BigEndian.Uint16(b)) - twoOctetBase + oneOctetLimit

		return bodyLength{n: n, size: twoOctetLengthSize}, nil
	case first < fiveOctetMarker:
		return bodyLength{n: 1 << (first & partialExponentMask), partial: true, size: 1}, nil
	default:
		if len(b) < fiveOctetLengthSize {
			return bodyLength{}, fmt.Errorf("%w: truncated 5-octet body length", ErrMalformed)
		}

		return bodyLength{n: int(binary.BigEndian.Uint32(b[1:])), size: fiveOctetLengthSize}, nil
	}
}

// readLegacyFrame reads a packet with a legacy format header.
func readLegacyFrame(data []byte) (frame, error) {

	f := frame{tag: Tag(data[0] >> legacyTagShift & tagMaskLegacy), format: FormatLegacy}

	lengthType := data[0] & legacyLengthTypeMask
	if lengthType == legacyLengthIndeterminate {
		if !f.tag.isData() {
			return frame{}, fmt.Errorf("%w: indeterminate length on a %s packet", ErrMalformed, f.tag)
		}

		f.body, f.size = data[1:len(data):len(data)], len(data)

		return f, nil
	}

	// Length types 0, 1 and 2 give 1, 2 and 4 length octets.
	off := 1 + 1<<lengthType
	if len(data) < off {
		return frame{}, fmt.Errorf("%w: truncated legacy length", ErrMalformed)
	}

	n := 0
	for _, b := range data[1:off] {
		n = n<<bitsPerOctet | int(b)
	}

	if n > len(data)-off {
		return frame{}, fmt.Errorf("%w: %s body of %d octets, %d left", ErrMalformed, f.tag, n, len(data)-off)
	}

	f.body = data[off : off+n : off+n]
	f.size = off + n

	return f, nil
}

// appendFormatHeader appends a header for a body of n octets in format.
func appendFormatHeader(b []byte, tag Tag, n int, format Format) ([]byte, error) {

	length, err := narrow[uint32](n, tag.String()+" body")
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrUnsupported, err)
	}

	switch format {
	case FormatOpenPGP:
		if tag > tagMaskOpenPGP {
			return nil, fmt.Errorf("%w: tag %d", ErrUnsupported, tag)
		}

		b = append(b, headerAlwaysOne|headerOpenPGP|byte(tag))

		return appendBodyLength(b, length), nil
	case FormatLegacy:
		return appendLegacyHeader(b, tag, length)
	default:
		return nil, fmt.Errorf("%w: header format %s", ErrUnsupported, format)
	}
}

// appendLegacyHeader appends a legacy header with the shortest definite
// length type for n.
func appendLegacyHeader(b []byte, tag Tag, n uint32) ([]byte, error) {

	if tag >= legacyTagLimit {
		return nil, fmt.Errorf("%w: tag %d in a legacy header", ErrUnsupported, tag)
	}

	first := headerAlwaysOne | byte(tag)<<legacyTagShift

	if n8, err := narrow[uint8](int(n), "length"); err == nil {
		return append(b, first|legacyLengthOne, n8), nil
	}

	if n16, err := narrow[uint16](int(n), "length"); err == nil {
		return binary.BigEndian.AppendUint16(append(b, first|legacyLengthTwo), n16), nil
	}

	return binary.BigEndian.AppendUint32(append(b, first|legacyLengthFour), n), nil
}

// appendBodyLength appends the shortest OpenPGP format encoding of n.
func appendBodyLength(b []byte, n uint32) []byte {

	switch {
	case n < oneOctetLimit:
		return append(b, byte(n))
	case n < twoOctetLimit:
		return binary.BigEndian.AppendUint16(b, uint16(n-oneOctetLimit+twoOctetBase))
	default:
		return binary.BigEndian.AppendUint32(append(b, fiveOctetMarker), n)
	}
}
