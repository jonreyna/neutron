package dbus

import "fmt"

// Signature is a D-Bus type signature: zero or more complete types, such
// as "s", "a{sv}" or "(oayays)".
type Signature string

const (
	// maxSignatureLen is the longest signature the specification allows.
	maxSignatureLen = 255
	// maxArrayDepth bounds the nesting of arrays in one signature.
	maxArrayDepth = 32
	// maxStructDepth bounds the nesting of structs in one signature;
	// dictionary entries count as structs.
	maxStructDepth = 32
	// maxValueDepth bounds the nesting of a decoded value, variants
	// included, as the specification bounds a whole message.
	maxValueDepth = 64
	// align16 is the alignment, in octets, of 16-bit values.
	align16 = 2
	// align32 is the alignment of 32-bit values, lengths among them.
	align32 = 4
	// align64 is the alignment of 64-bit values, and where structs and
	// dictionary entries start.
	align64 = 8
	// dictKeyStart is where a dictionary entry type's value type starts,
	// after "{" and the one-character key type.
	dictKeyStart = 2
)

// Types returns the complete types in s, in order, or [ErrBadSignature]
// if s isn't a valid signature.
func (s Signature) Types() ([]string, error) {

	if len(s) > maxSignatureLen {
		return nil, fmt.Errorf("%w: %d bytes, over %d", ErrBadSignature, len(s), maxSignatureLen)
	}

	var out []string

	for rest := string(s); rest != ""; {
		n, err := typeLen(rest, 0, 0)
		if err != nil {
			return nil, fmt.Errorf("signature %q: %w", s, err)
		}

		out = append(out, rest[:n])
		rest = rest[n:]
	}

	return out, nil
}

// single reports whether s is exactly one complete type.
func (s Signature) single() bool {

	types, err := s.Types()

	return err == nil && len(types) == 1
}

// typeLen returns the length of the complete type at the start of sig,
// given how many arrays and structs enclose it.
func typeLen(sig string, arrays, structs int) (int, error) {

	if sig == "" {
		return 0, fmt.Errorf("%w: missing type", ErrBadSignature)
	}

	switch c := sig[0]; c {
	case 'y', 'b', 'n', 'q', 'i', 'u', 'x', 't', 'd', 's', 'o', 'g', 'v':
		return 1, nil
	case 'a':
		return arrayTypeLen(sig, arrays+1, structs)
	case '(':
		return structTypeLen(sig, arrays, structs+1)
	default:
		return 0, fmt.Errorf("%w: type code %q", ErrBadSignature, c)
	}
}

// arrayTypeLen returns the length of the array type at the start of sig,
// which starts with 'a'.
func arrayTypeLen(sig string, arrays, structs int) (int, error) {

	if arrays > maxArrayDepth {
		return 0, fmt.Errorf("%w: arrays nested over %d deep", ErrBadSignature, maxArrayDepth)
	}

	var (
		n   int
		err error
	)

	if len(sig) > 1 && sig[1] == '{' {
		n, err = dictEntryTypeLen(sig[1:], arrays, structs+1)
	} else {
		n, err = typeLen(sig[1:], arrays, structs)
	}

	return 1 + n, err
}

// structTypeLen returns the length of the struct type at the start of sig,
// which starts with '('.
func structTypeLen(sig string, arrays, structs int) (int, error) {

	if structs > maxStructDepth {
		return 0, fmt.Errorf("%w: structs nested over %d deep", ErrBadSignature, maxStructDepth)
	}

	for i := 1; i < len(sig); {
		if sig[i] == ')' {
			if i == 1 {
				return 0, fmt.Errorf("%w: empty struct", ErrBadSignature)
			}

			return i + 1, nil
		}

		n, err := typeLen(sig[i:], arrays, structs)
		if err != nil {
			return 0, err
		}

		i += n
	}

	return 0, fmt.Errorf("%w: unclosed struct", ErrBadSignature)
}

// dictEntryTypeLen returns the length of the dictionary entry type at the
// start of sig, which starts with '{': a basic key type and one value
// type.
func dictEntryTypeLen(sig string, arrays, structs int) (int, error) {

	if structs > maxStructDepth {
		return 0, fmt.Errorf("%w: structs nested over %d deep", ErrBadSignature, maxStructDepth)
	}

	if len(sig) < 2 || !basicType(sig[1]) {
		return 0, fmt.Errorf("%w: dictionary key isn't a basic type", ErrBadSignature)
	}

	n, err := typeLen(sig[dictKeyStart:], arrays, structs)
	if err != nil {
		return 0, err
	}

	end := dictKeyStart + n
	if end >= len(sig) || sig[end] != '}' {
		return 0, fmt.Errorf("%w: dictionary entry isn't one key and one value", ErrBadSignature)
	}

	return end + 1, nil
}

// basicType reports whether c is a basic type code, one that can be a
// dictionary key.
func basicType(c byte) bool {

	switch c {
	case 'y', 'b', 'n', 'q', 'i', 'u', 'x', 't', 'd', 's', 'o', 'g':
		return true
	default:
		return false
	}
}

// alignOf returns the alignment of the type whose code is c.
func alignOf(c byte) int {

	switch c {
	case 'n', 'q':
		return align16
	case 'b', 'i', 'u', 's', 'o', 'a':
		return align32
	case 'x', 't', 'd', '(', '{':
		return align64
	default: // y, g and v.
		return 1
	}
}
