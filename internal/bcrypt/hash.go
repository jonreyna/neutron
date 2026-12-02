package bcrypt

import (
	"encoding/binary"
	"errors"
	"fmt"
)

// Bcrypt sizes and limits.
const (
	// MinCost is the smallest bcrypt cost factor allowed (2^4 rounds).
	MinCost = 4
	// MaxCost is the largest bcrypt cost factor allowed (2^31 rounds).
	MaxCost = 31
	// SaltSize is the raw salt length in bytes (128 bits).
	SaltSize = 16
	// EncodedSaltSize is the length of a bcrypt base64-encoded salt.
	EncodedSaltSize = 22
	// DigestOffset is the byte offset where the 31-character digest starts
	// in a 60-byte bcrypt hash string.
	DigestOffset = 29
	// DigestSize is the length of the bcrypt base64-encoded digest.
	DigestSize = 31
	// HashSize is the total length of a formatted bcrypt hash string.
	HashSize = DigestOffset + DigestSize
	// maxPasswordSize is the maximum number of password bytes bcrypt uses.
	maxPasswordSize = 72
	// magicEncryptRounds is the number of ECB encryption passes over the
	// 24-byte bcrypt magic plaintext.
	magicEncryptRounds = 64
	// magicBytes is the size of bcryptMagic in bytes (6 words * 4 bytes).
	magicBytes = 24
	// blockBytes is the Blowfish block size in bytes (two 32-bit words).
	blockBytes = 8
	// digestRawBytes is the number of encrypted bytes encoded into the
	// 31-character digest (184 bits; the 24th byte is dropped per spec).
	digestRawBytes = 23
)

// ErrMalformed reports a bcrypt setting, salt or base64 string that breaks
// the format.
var ErrMalformed = errors.New("malformed")

// ErrInvalidCost reports a bcrypt cost factor outside [MinCost, MaxCost].
var ErrInvalidCost = errors.New("invalid cost")

// ErrUnsupported reports a bcrypt version prefix this package doesn't
// implement (anything other than $2a$, $2b$ and $2y$).
var ErrUnsupported = errors.New("unsupported")

// Hash computes the 60-byte bcrypt hash of password using setting. setting
// may be a 29-byte prefix ("$2y$10$<22-char-salt>") or an existing 60-byte
// hash, whose first 29 bytes supply the version, cost and salt.
//
// Passwords longer than 72 bytes are truncated to 72 bytes; shorter
// passwords include a single trailing NUL byte during Eksblowfish key
// expansion, matching OpenBSD $2b$, Openwall $2y$ and Proton's bcrypt.
func Hash(password, setting []byte) ([]byte, error) {

	parsed, err := parseSetting(setting)
	if err != nil {
		return nil, err
	}

	key := preparePassword(password)
	defer clear(key)

	state := newEksBlowfish(parsed.cost, parsed.salt[:], key)
	defer state.clear()

	raw := encryptMagic(state)
	defer clear(raw[:])

	digest := EncodeBase64(raw[:digestRawBytes])
	out := make([]byte, 0, HashSize)
	out = fmt.Appendf(out, "$2%c$%02d$%s%s", parsed.minor, parsed.cost, parsed.encodedSalt, digest)

	return out, nil
}

// preparePassword copies up to 72 bytes of password, appending a trailing
// NUL byte when password is shorter than 72 bytes.
func preparePassword(password []byte) []byte {

	if len(password) >= maxPasswordSize {
		key := make([]byte, maxPasswordSize)
		copy(key, password[:maxPasswordSize])

		return key
	}

	key := make([]byte, len(password)+1)
	copy(key, password)

	return key
}

// encryptMagic encrypts bcryptMagic 64 times under state in ECB mode and
// returns the 24-byte big-endian result.
func encryptMagic(state *blowfish) [magicBytes]byte {

	blocks := [3][2]uint32{
		{bcryptMagic[0], bcryptMagic[1]},
		{bcryptMagic[2], bcryptMagic[3]},
		{bcryptMagic[4], bcryptMagic[5]},
	}

	for range magicEncryptRounds {
		for i := range blocks {
			state.encrypt(&blocks[i])
		}
	}

	var out [magicBytes]byte
	for i, b := range blocks {
		off := i * blockBytes
		binary.BigEndian.PutUint32(out[off:], b[0])
		binary.BigEndian.PutUint32(out[off+wordBytes:], b[1])
	}

	return out
}
