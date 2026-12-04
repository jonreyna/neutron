package dbus

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"math"
	"unicode/utf8"
)

// decodeState reads D-Bus values from data, starting at pos. Alignment is
// relative to the start of data, so data must start at an 8-aligned offset
// of its message.
type decodeState struct {
	data  []byte
	pos   int
	order binary.ByteOrder
	// depth counts the arrays, structs and variants that enclose the
	// value being read.
	depth int
}

// align skips the padding to a multiple of n, which must be zeros.
func (d *decodeState) align(n int) error {

	next := (d.pos + n - 1) / n * n
	if next > len(d.data) {
		return fmt.Errorf("%w: padding past the end", ErrMalformed)
	}

	for _, b := range d.data[d.pos:next] {
		if b != 0 {
			return fmt.Errorf("%w: nonzero padding", ErrMalformed)
		}
	}

	d.pos = next

	return nil
}

// take returns the next n octets.
func (d *decodeState) take(n int) ([]byte, error) {

	if n < 0 || n > len(d.data)-d.pos {
		return nil, fmt.Errorf("%w: %d octets past the end", ErrMalformed, n)
	}

	b := d.data[d.pos : d.pos+n]
	d.pos += n

	return b, nil
}

// value reads one value of the single complete type sig.
func (d *decodeState) value(sig string) (any, error) {

	switch sig[0] {
	case 'a', '(', 'v':
		if d.depth >= maxValueDepth {
			return nil, fmt.Errorf("%w: values nested over %d deep", ErrTooLarge, maxValueDepth)
		}

		d.depth++
		defer func() { d.depth-- }()
	default:
	}

	switch sig[0] {
	case 'a':
		return d.array(sig[1:])
	case '(':
		return d.structValue(sig[1 : len(sig)-1])
	case 'v':
		return d.variant()
	default:
		return d.basic(sig[0])
	}
}

// basic reads one value of the basic type whose code is c.
func (d *decodeState) basic(c byte) (any, error) {

	if err := d.align(alignOf(c)); err != nil {
		return nil, err
	}

	switch c {
	case 's':
		return d.str()
	case 'o':
		s, err := d.str()
		if err != nil {
			return nil, err
		}

		if p := ObjectPath(s); p.Valid() {
			return p, nil
		}

		return nil, fmt.Errorf("%w: object path %q", ErrMalformed, s)
	case 'g':
		return d.signature()
	default:
		return d.fixed(c)
	}
}

// fixed reads one value of the fixed-size type whose code is c.
func (d *decodeState) fixed(c byte) (any, error) {

	size := alignOf(c)

	b, err := d.take(size)
	if err != nil {
		return nil, err
	}

	var bits uint64

	switch size {
	case 1:
		bits = uint64(b[0])
	case align16:
		bits = uint64(d.order.Uint16(b))
	case align32:
		bits = uint64(d.order.Uint32(b))
	default:
		bits = d.order.Uint64(b)
	}

	if c == 'b' && bits > 1 {
		return nil, fmt.Errorf("%w: boolean %d", ErrMalformed, bits)
	}

	return fixedValue(c, bits), nil
}

// fixedValue returns bits, read for the fixed-size type whose code is c,
// as that type's Go value.
//
//nolint:gosec // G115: bits holds exactly the octets of type c, in two's complement for signed types
func fixedValue(c byte, bits uint64) any {

	switch c {
	case 'y':
		return byte(bits)
	case 'b':
		return bits == 1
	case 'n':
		return int16(bits)
	case 'q':
		return uint16(bits)
	case 'i':
		return int32(bits)
	case 'u':
		return uint32(bits)
	case 'x':
		return int64(bits)
	case 'd':
		return math.Float64frombits(bits)
	default: // The code is t.
		return bits
	}
}

// str reads a string or object path: a length, the octets and a NUL.
func (d *decodeState) str() (string, error) {

	lb, err := d.take(align32)
	if err != nil {
		return "", err
	}

	n := d.order.Uint32(lb)
	if int64(n) >= int64(len(d.data)-d.pos) {
		return "", fmt.Errorf("%w: string of %d bytes past the end", ErrMalformed, n)
	}

	b, err := d.take(int(n) + 1)
	if err != nil {
		return "", err
	}

	s := b[:n]
	if b[n] != 0 || !utf8.Valid(s) || bytes.IndexByte(s, 0) >= 0 {
		return "", fmt.Errorf("%w: string isn't NUL-terminated UTF-8", ErrMalformed)
	}

	return string(s), nil
}

// signature reads a signature: a length octet, the octets and a NUL.
func (d *decodeState) signature() (Signature, error) {

	lb, err := d.take(1)
	if err != nil {
		return "", err
	}

	b, err := d.take(int(lb[0]) + 1)
	if err != nil {
		return "", err
	}

	s := Signature(b[:lb[0]])
	if b[lb[0]] != 0 {
		return "", fmt.Errorf("%w: signature isn't NUL-terminated", ErrMalformed)
	}

	if _, err := s.Types(); err != nil {
		return "", fmt.Errorf("%w: %w", ErrMalformed, err)
	}

	return s, nil
}

// variant reads a value of type v.
func (d *decodeState) variant() (Variant, error) {

	sig, err := d.signature()
	if err != nil {
		return Variant{}, err
	}

	if !sig.single() {
		return Variant{}, fmt.Errorf("%w: variant signature %q isn't one type", ErrMalformed, sig)
	}

	v, err := d.value(string(sig))
	if err != nil {
		return Variant{}, err
	}

	return Variant{Signature: sig, Value: v}, nil
}

// structValue reads a struct whose field types are fields, as an []any.
func (d *decodeState) structValue(fields string) ([]any, error) {

	if err := d.align(align64); err != nil {
		return nil, err
	}

	types, err := Signature(fields).Types()
	if err != nil {
		return nil, err
	}

	out := make([]any, 0, len(types))

	for _, t := range types {
		v, err := d.value(t)
		if err != nil {
			return nil, err
		}

		out = append(out, v)
	}

	return out, nil
}

// array reads an array whose elements have type elem: a []byte for
// bytes, a map[any]any for dictionary entries, and an []any otherwise.
func (d *decodeState) array(elem string) (any, error) {

	if err := d.align(align32); err != nil {
		return nil, err
	}

	lb, err := d.take(align32)
	if err != nil {
		return nil, err
	}

	n := d.order.Uint32(lb)
	if n > maxArrayLen {
		return nil, fmt.Errorf("%w: array of %d bytes", ErrTooLarge, n)
	}

	if err := d.align(alignOf(elem[0])); err != nil {
		return nil, err
	}

	if int64(n) > int64(len(d.data)-d.pos) {
		return nil, fmt.Errorf("%w: array of %d bytes past the end", ErrMalformed, n)
	}

	end := d.pos + int(n)

	switch {
	case elem == "y":
		b, err := d.take(int(n))
		if err != nil {
			return nil, err
		}

		return append([]byte(nil), b...), nil
	case elem[0] == '{':
		return d.dict(elem[1:len(elem)-1], end)
	default:
		return d.elements(elem, end)
	}
}

// elements reads array elements of type elem up to end.
func (d *decodeState) elements(elem string, end int) ([]any, error) {

	var out []any

	for d.pos < end {
		v, err := d.value(elem)
		if err != nil {
			return nil, err
		}

		out = append(out, v)
	}

	if d.pos != end {
		return nil, fmt.Errorf("%w: array elements overrun its length", ErrMalformed)
	}

	return out, nil
}

// dict reads dictionary entries whose key and value types are kv, up to
// end.
func (d *decodeState) dict(kv string, end int) (map[any]any, error) {

	out := map[any]any{}

	for d.pos < end {
		if err := d.align(align64); err != nil {
			return nil, err
		}

		k, err := d.value(kv[:1])
		if err != nil {
			return nil, err
		}

		v, err := d.value(kv[1:])
		if err != nil {
			return nil, err
		}

		out[k] = v
	}

	if d.pos != end {
		return nil, fmt.Errorf("%w: dictionary entries overrun its length", ErrMalformed)
	}

	return out, nil
}
