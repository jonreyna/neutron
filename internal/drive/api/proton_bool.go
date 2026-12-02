package api

import (
	"bytes"
	"errors"
	"fmt"
)

// ProtonBool decodes Proton's integer boolean representation (0 or 1) as
// well as native JSON booleans, and encodes as 0 or 1.
type ProtonBool bool

// errInvalidProtonBool reports a JSON value other than 0, 1, false, or true.
var errInvalidProtonBool = errors.New("invalid proton bool")

// UnmarshalJSON accepts JSON 0, 1, false, or true.
func (b *ProtonBool) UnmarshalJSON(data []byte) error {

	trimmed := bytes.TrimSpace(data)
	switch {
	case bytes.Equal(trimmed, []byte("1")), bytes.Equal(trimmed, []byte("true")):
		*b = true

		return nil
	case bytes.Equal(trimmed, []byte("0")), bytes.Equal(trimmed, []byte("false")):
		*b = false

		return nil
	default:
		return fmt.Errorf("%w: %s", errInvalidProtonBool, string(trimmed))
	}
}

// MarshalJSON encodes b as 1 for true and 0 for false.
//
//nolint:unparam // implements json.Marshaler
func (b ProtonBool) MarshalJSON() ([]byte, error) {

	if b {
		return []byte("1"), nil
	}

	return []byte("0"), nil
}
