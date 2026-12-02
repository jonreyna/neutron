package aeskw

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"
	"errors"
	"fmt"
)

// RFC 3394 sizes.
const (
	// semiblock is the size of one 64-bit register.
	semiblock = 8
	// minKeyData is the smallest key data RFC 3394 wraps: two registers.
	minKeyData = 2 * semiblock
	// rounds is the number of passes over the registers (j = 0 to 5).
	rounds = 6
)

// defaultIV is the default initial value of RFC 3394 §2.2.3.1.
const defaultIV uint64 = 0xA6A6A6A6A6A6A6A6

// ErrMalformed reports key data or wrapped data of a length RFC 3394
// can't process.
var ErrMalformed = errors.New("malformed")

// Wrap wraps keyData under kek (RFC 3394 §2.2.1). keyData must be a
// multiple of 8 octets and at least 16; kek must be 16, 24 or 32 octets.
// The result is 8 octets longer than keyData.
func Wrap(kek, keyData []byte) ([]byte, error) {

	if len(keyData) < minKeyData || len(keyData)%semiblock != 0 {
		return nil, fmt.Errorf("%w: %d octets of key data", ErrMalformed, len(keyData))
	}

	block, err := aes.NewCipher(kek)
	if err != nil {
		return nil, fmt.Errorf("key encryption key: %w", err)
	}

	out := make([]byte, semiblock+len(keyData))
	copy(out[semiblock:], keyData)
	binary.BigEndian.PutUint64(out[:semiblock], wrapRounds(block, out[semiblock:]))

	return out, nil
}

// wrapRounds runs the six passes of RFC 3394 §2.2.1 over the registers r
// in place, starting from the default initial value, and returns the
// final integrity register A.
func wrapRounds(block cipher.Block, r []byte) uint64 {

	a := defaultIV
	n := len(r) / semiblock

	var (
		b [aes.BlockSize]byte
		t uint64
	)

	for range rounds {
		for i := range n {
			ri := r[i*semiblock : (i+1)*semiblock]

			binary.BigEndian.PutUint64(b[:semiblock], a)
			copy(b[semiblock:], ri)
			block.Encrypt(b[:], b[:])

			t++
			a = binary.BigEndian.Uint64(b[:semiblock]) ^ t
			copy(ri, b[semiblock:])
		}
	}

	return a
}
