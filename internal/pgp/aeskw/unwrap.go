package aeskw

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
)

// ErrIntegrity reports wrapped data whose integrity check failed: the
// wrong key, or data that was changed.
var ErrIntegrity = errors.New("integrity")

// Unwrap unwraps data that [Wrap] produced under kek (RFC 3394 §2.2.2),
// returning [ErrIntegrity] if the recovered initial value is not the
// default one. It never returns key data that failed the check.
func Unwrap(kek, wrapped []byte) ([]byte, error) {

	if len(wrapped) < semiblock+minKeyData || len(wrapped)%semiblock != 0 {
		return nil, fmt.Errorf("%w: %d octets of wrapped data", ErrMalformed, len(wrapped))
	}

	block, err := aes.NewCipher(kek)
	if err != nil {
		return nil, fmt.Errorf("key encryption key: %w", err)
	}

	out := make([]byte, len(wrapped)-semiblock)
	copy(out, wrapped[semiblock:])

	var got, want [semiblock]byte

	binary.BigEndian.PutUint64(got[:], unwrapRounds(block, binary.BigEndian.Uint64(wrapped[:semiblock]), out))
	binary.BigEndian.PutUint64(want[:], defaultIV)

	if subtle.ConstantTimeCompare(got[:], want[:]) != 1 {
		clear(out)

		return nil, ErrIntegrity
	}

	return out, nil
}

// unwrapRounds runs the six passes of RFC 3394 §2.2.2 backward over the
// registers r in place, starting from the integrity register a, and
// returns the recovered initial value.
func unwrapRounds(block cipher.Block, a uint64, r []byte) uint64 {

	n := len(r) / semiblock
	t := uint64(rounds) * uint64(n)

	var b [aes.BlockSize]byte

	for range rounds {
		for i := n; i >= 1; i-- {
			ri := r[(i-1)*semiblock : i*semiblock]

			binary.BigEndian.PutUint64(b[:semiblock], a^t)
			copy(b[semiblock:], ri)
			block.Decrypt(b[:], b[:])

			t--
			a = binary.BigEndian.Uint64(b[:semiblock])
			copy(ri, b[semiblock:])
		}
	}

	return a
}
