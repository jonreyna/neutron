package packet

import "fmt"

// narrow converts the length n to the wire integer type T, returning
// [ErrMalformed] if it doesn't fit. Every length this package writes
// passes through here, so the range check lives in one place.
func narrow[T ~uint8 | ~uint16 | ~uint32](n int, what string) (T, error) {

	if n < 0 || uint64(n) > uint64(^T(0)) {
		return 0, fmt.Errorf("%w: %s of %d octets", ErrMalformed, what, n)
	}

	return T(n), nil
}
