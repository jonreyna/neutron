package dbus

import (
	"cmp"
	"encoding/binary"
	"fmt"
	"maps"
	"math"
	"slices"
	"strings"
	"unicode/utf8"
)

// encodeState appends little-endian D-Bus values to buf. Alignment is
// relative to the start of buf, so buf must start at an 8-aligned offset
// of its message.
type encodeState struct {
	buf []byte
}

// maxArrayLen is the most octets an array's elements may take.
const maxArrayLen = 64 << 20

// align pads buf with zeros to a multiple of n.
func (e *encodeState) align(n int) {

	for len(e.buf)%n != 0 {
		e.buf = append(e.buf, 0)
	}
}

// value appends v as the single complete type sig.
func (e *encodeState) value(sig string, v any) error {

	switch sig[0] {
	case 'a':
		return e.array(sig[1:], v)
	case '(':
		return e.structValue(sig[1:len(sig)-1], v)
	case 'v':
		return e.variant(v)
	case 's', 'o', 'g':
		return e.text(sig[0], v)
	default:
		return e.fixed(sig[0], v)
	}
}

// text appends v as a string, object path or signature.
func (e *encodeState) text(c byte, v any) error {

	s, ok := textValue(c, v)
	if !ok || len(s) > math.MaxUint32 || !utf8.ValidString(s) || strings.IndexByte(s, 0) >= 0 {
		return mismatch(c, v)
	}

	if c == 'g' {
		e.buf = append(e.buf, byte(len(s))) //nolint:gosec // G115: at most maxSignatureLen, checked above
	} else {
		e.align(align32)
		e.buf = binary.LittleEndian.AppendUint32(e.buf, uint32(len(s))) //nolint:gosec // G115: checked above
	}

	e.buf = append(append(e.buf, s...), 0)

	return nil
}

// textValue returns v as the text of a string, object path or signature,
// or false if v isn't one, or isn't a valid one.
func textValue(c byte, v any) (string, bool) {

	switch c {
	case 's':
		s, ok := v.(string)

		return s, ok
	case 'o':
		p, ok := v.(ObjectPath)

		return string(p), ok && p.Valid()
	default: // The code is g.
		g, ok := v.(Signature)

		return string(g), ok && len(g) <= maxSignatureLen
	}
}

// fixed appends v as the fixed-size type whose code is c.
//
//nolint:gosec // G115: bits holds a value of exactly the size it's narrowed to
func (e *encodeState) fixed(c byte, v any) error {

	code, bits, ok := fixedBits(v)
	if !ok || code != c {
		return mismatch(c, v)
	}

	size := alignOf(c)
	e.align(size)

	switch size {
	case 1:
		e.buf = append(e.buf, byte(bits))
	case align16:
		e.buf = binary.LittleEndian.AppendUint16(e.buf, uint16(bits))
	case align32:
		e.buf = binary.LittleEndian.AppendUint32(e.buf, uint32(bits))
	default:
		e.buf = binary.LittleEndian.AppendUint64(e.buf, bits)
	}

	return nil
}

// fixedBits returns the type code a fixed-size Go value encodes as and its
// unsigned or IEEE 754 bits, or false for any other value.
func fixedBits(v any) (byte, uint64, bool) {

	switch x := v.(type) {
	case byte:
		return 'y', uint64(x), true
	case bool:
		return 'b', uint64(boolBits(x)), true
	case uint16:
		return 'q', uint64(x), true
	case uint32:
		return 'u', uint64(x), true
	case uint64:
		return 't', x, true
	case float64:
		return 'd', math.Float64bits(x), true
	default:
		return signedBits(v)
	}
}

// signedBits returns the type code a signed integer encodes as and its
// two's complement bits, or false for any other value.
//
//nolint:gosec // G115: each conversion keeps every bit of a value of its own size
func signedBits(v any) (byte, uint64, bool) {

	switch x := v.(type) {
	case int16:
		return 'n', uint64(uint16(x)), true
	case int32:
		return 'i', uint64(uint32(x)), true
	case int64:
		return 'x', uint64(x), true
	default:
		return 0, 0, false
	}
}

// variant appends v, which must be a [Variant], as type v.
func (e *encodeState) variant(v any) error {

	x, ok := v.(Variant)
	if !ok || !x.Signature.single() {
		return mismatch('v', v)
	}

	if err := e.text('g', x.Signature); err != nil {
		return err
	}

	return e.value(string(x.Signature), x.Value)
}

// structValue appends v, which must be an []any with one value per field,
// as the struct whose field types are fields.
func (e *encodeState) structValue(fields string, v any) error {

	values, ok := v.([]any)
	if !ok {
		return mismatch('(', v)
	}

	types, err := Signature(fields).Types()
	if err != nil {
		return err
	}

	if len(types) != len(values) {
		return fmt.Errorf("%w: struct (%s) given %d values", ErrTypeMismatch, fields, len(values))
	}

	e.align(align64)

	for i, t := range types {
		if err := e.value(t, values[i]); err != nil {
			return err
		}
	}

	return nil
}

// array appends v as an array whose elements have type elem.
func (e *encodeState) array(elem string, v any) error {

	e.align(align32)
	at := len(e.buf)
	e.buf = append(e.buf, 0, 0, 0, 0)
	e.align(alignOf(elem[0]))
	start := len(e.buf)

	if err := e.elements(elem, v); err != nil {
		return err
	}

	n := len(e.buf) - start
	if n > maxArrayLen {
		return fmt.Errorf("%w: array of %d bytes", ErrTooLarge, n)
	}

	binary.LittleEndian.PutUint32(e.buf[at:], uint32(n)) //nolint:gosec // G115: at most maxArrayLen, checked above

	return nil
}

// elements appends the elements of v, an array whose elements have type
// elem.
func (e *encodeState) elements(elem string, v any) error {

	if elem[0] == '{' {
		return e.dict(elem[1:len(elem)-1], v)
	}

	switch x := v.(type) {
	case []byte:
		if elem != "y" {
			return mismatch('a', v)
		}

		e.buf = append(e.buf, x...)

		return nil
	case []string:
		return eachValue(e, elem, x)
	case []ObjectPath:
		return eachValue(e, elem, x)
	case []any:
		return eachValue(e, elem, x)
	default:
		return mismatch('a', v)
	}
}

// eachValue appends every value in values as type elem.
func eachValue[T any](e *encodeState, elem string, values []T) error {

	for _, x := range values {
		if err := e.value(elem, x); err != nil {
			return err
		}
	}

	return nil
}

// dict appends v, a map, as dictionary entries whose key and value types
// are kv. Entries are sorted by key so the encoding is deterministic.
func (e *encodeState) dict(kv string, v any) error {

	keySig, valueSig := kv[:1], kv[1:]

	switch m := v.(type) {
	case map[string]string:
		return dictEntries(e, keySig, valueSig, m)
	case map[string]Variant:
		return dictEntries(e, keySig, valueSig, m)
	case map[any]any:
		keys := slices.SortedFunc(maps.Keys(m), compareKeys)

		for _, k := range keys {
			if err := e.dictEntry(keySig, valueSig, k, m[k]); err != nil {
				return err
			}
		}

		return nil
	default:
		return mismatch('{', v)
	}
}

// compareKeys orders dictionary keys of one basic type: doubles by their
// bits, which tells apart NaNs that print alike, and every other type by
// its printed form, which is unique within the type.
func compareKeys(a, b any) int {

	x, okA := a.(float64)
	y, okB := b.(float64)

	if okA && okB {
		return cmp.Compare(math.Float64bits(x), math.Float64bits(y))
	}

	return cmp.Compare(fmt.Sprint(a), fmt.Sprint(b))
}

// dictEntries appends the entries of m, sorted by key.
func dictEntries[V any](e *encodeState, keySig, valueSig string, m map[string]V) error {

	for _, k := range slices.Sorted(maps.Keys(m)) {
		if err := e.dictEntry(keySig, valueSig, k, m[k]); err != nil {
			return err
		}
	}

	return nil
}

// dictEntry appends one dictionary entry.
func (e *encodeState) dictEntry(keySig, valueSig string, k, v any) error {

	e.align(align64)

	if err := e.value(keySig, k); err != nil {
		return err
	}

	return e.value(valueSig, v)
}

// mismatch reports that v can't be encoded as the type whose code is c.
func mismatch(c byte, v any) error {
	return fmt.Errorf("%w: %T as %q", ErrTypeMismatch, v, c)
}

// boolBits returns a D-Bus boolean's value: 1 for true, 0 for false.
//
//nolint:revive // flag-parameter: converting a bool is this function's whole job
func boolBits(b bool) uint32 {

	if b {
		return 1
	}

	return 0
}
