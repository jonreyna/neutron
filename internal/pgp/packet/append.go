package packet

import (
	"fmt"
	"math/bits"
	"slices"
)

// MaxHeaderSize is the most octets a definite-length header takes: one
// tag octet and a 5-octet length. Writers that append a body in place
// after [AppendHeader] reserve it with the body.
const MaxHeaderSize = 1 + fiveOctetLengthSize

// Append appends p to b with an OpenPGP format header and a definite
// length, the form writers should use.
func Append(b []byte, p Interface) ([]byte, error) {
	return AppendFormat(b, p, FormatOpenPGP)
}

// AppendHeader appends an OpenPGP format header for a packet of type
// tag with an n-octet definite-length body. It is for writers that append
// a large body in place instead of building it apart; the caller must
// follow it with exactly n octets.
func AppendHeader(b []byte, tag Tag, n int) ([]byte, error) {
	return appendFormatHeader(b, tag, n, FormatOpenPGP)
}

// AppendFormat appends p to b with a header in format and a definite
// length. The legacy format can only encode tags below 16. A packet that
// knows its body length, such as a Literal Data or SEIPD packet, has its
// body appended in place after the header, so its data is copied once.
func AppendFormat(b []byte, p Interface, format Format) ([]byte, error) {

	if s, ok := p.(bodySizer); ok {
		return appendSized(b, p, s.bodyLen(), format)
	}

	body, err := p.AppendBody(nil)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", p.Tag(), err)
	}

	b, err = appendFormatHeader(b, p.Tag(), len(body), format)
	if err != nil {
		return nil, err
	}

	return append(b, body...), nil
}

// appendSized appends p, whose body is n octets, with a header in format,
// growing b once and appending the body straight after the header.
func appendSized(b []byte, p Interface, n int, format Format) ([]byte, error) {

	b, err := appendFormatHeader(slices.Grow(b, MaxHeaderSize+n), p.Tag(), n, format)
	if err != nil {
		return nil, err
	}

	start := len(b)
	if b, err = p.AppendBody(b); err != nil {
		return nil, fmt.Errorf("%s: %w", p.Tag(), err)
	}

	if got := len(b) - start; got != n {
		return nil, fmt.Errorf("%w: %s body of %d octets, sized as %d", ErrMalformed, p.Tag(), got, n)
	}

	return b, nil
}

// AppendPartial appends the data packet p to b with an OpenPGP format
// header, splitting its body into Partial Body Lengths of chunkSize
// octets and a final definite length. chunkSize must be a power of two
// from 512 to 2^30. A body no longer than chunkSize gets a definite
// length alone.
func AppendPartial(b []byte, p Interface, chunkSize int) ([]byte, error) {

	tag := p.Tag()
	if !tag.isData() {
		return nil, fmt.Errorf("%w: partial body lengths on a %s packet", ErrUnsupported, tag)
	}

	if chunkSize < minFirstPartial || chunkSize > 1<<maxPartialExponent || chunkSize&(chunkSize-1) != 0 {
		return nil, fmt.Errorf("%w: partial chunk size %d", ErrUnsupported, chunkSize)
	}

	body, err := p.AppendBody(nil)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", tag, err)
	}

	exponent, err := narrow[uint8](bits.TrailingZeros(uint(chunkSize)), "partial exponent")
	if err != nil {
		return nil, err
	}

	b = append(b, headerAlwaysOne|headerOpenPGP|byte(tag))

	for len(body) > chunkSize {
		b = append(b, partialFirst|exponent)
		b = append(b, body[:chunkSize]...)
		body = body[chunkSize:]
	}

	last, err := narrow[uint32](len(body), "last body part")
	if err != nil {
		return nil, err
	}

	b = appendBodyLength(b, last)

	return append(b, body...), nil
}
