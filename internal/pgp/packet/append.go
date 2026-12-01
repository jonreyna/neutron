package packet

import (
	"fmt"
	"math/bits"
)

// Append appends p to b with an OpenPGP format header and a definite
// length, the form writers should use.
func Append(b []byte, p Interface) ([]byte, error) {
	return AppendFormat(b, p, FormatOpenPGP)
}

// AppendFormat appends p to b with a header in format and a definite
// length. The legacy format can only encode tags below 16.
func AppendFormat(b []byte, p Interface, format Format) ([]byte, error) {

	body, err := p.AppendBody(nil)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", p.Tag(), err)
	}

	b, err = appendHeader(b, p.Tag(), len(body), format)
	if err != nil {
		return nil, err
	}

	return append(b, body...), nil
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
