package bcrypt

import (
	"crypto/subtle"
	"errors"
	"fmt"
)

// ErrMismatch reports a password that doesn't match a bcrypt hash.
var ErrMismatch = errors.New("mismatch")

// Compare checks password against a 60-byte bcrypt hash in constant time,
// returning nil on a match, [ErrMismatch] when the password doesn't match,
// or an error from [Hash] if hash isn't a valid bcrypt hash.
func Compare(hash, password []byte) error {

	if len(hash) != HashSize {
		return fmt.Errorf("%w: bcrypt hash of %d bytes", ErrMalformed, len(hash))
	}

	computed, err := Hash(password, hash)
	if err != nil {
		return err
	}

	defer clear(computed)

	if subtle.ConstantTimeCompare(computed, hash) != 1 {
		return ErrMismatch
	}

	return nil
}
