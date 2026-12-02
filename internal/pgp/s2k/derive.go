package s2k

import (
	"fmt"
	"hash"

	"github.com/jonreyna/neutron/internal/pgp/packet"
)

// Derivation limits.
const (
	// maxKeySize is the largest key Derive produces, twice the largest
	// cipher key OpenPGP defines.
	maxKeySize = 64
	// minChunk is the least that Derive hands to the hash at once while
	// iterating, so that a short passphrase doesn't mean millions of tiny
	// writes.
	minChunk = 4096
)

// Derive returns size octets of key derived from passphrase as spec
// says. It returns [packet.ErrUnsupported] for Argon2, unknown types and
// unsupported hashes, and [packet.ErrMalformed] for a salt of the wrong
// size or a size outside 1 to 64.
func Derive(spec *packet.S2K, passphrase []byte, size int) ([]byte, error) {

	if size < 1 || size > maxKeySize {
		return nil, fmt.Errorf("%w: S2K key size %d", packet.ErrMalformed, size)
	}

	switch spec.Type {
	case packet.S2KSimple:
		return expand(spec.Hash, nil, passphrase, 0, size)
	case packet.S2KSalted:
		if err := checkSalt(spec); err != nil {
			return nil, err
		}

		return expand(spec.Hash, spec.Salt, passphrase, 0, size)
	case packet.S2KIteratedSalted:
		if err := checkSalt(spec); err != nil {
			return nil, err
		}

		return expand(spec.Hash, spec.Salt, passphrase, spec.OctetCount(), size)
	case packet.S2KArgon2:
		return nil, fmt.Errorf("%w: Argon2 S2K (behind the plan's Argon2 gate)", packet.ErrUnsupported)
	default:
		return nil, fmt.Errorf("%w: S2K type %s", packet.ErrUnsupported, spec.Type)
	}
}

// checkSalt returns [packet.ErrMalformed] unless spec has an 8-octet
// salt.
func checkSalt(spec *packet.S2K) error {

	const saltSize = 8

	if len(spec.Salt) != saltSize {
		return fmt.Errorf("%w: S2K salt of %d octets", packet.ErrMalformed, len(spec.Salt))
	}

	return nil
}

// expand runs as many hash contexts as size needs, the i-th preloaded
// with i zero octets, each hashing salt and passphrase repeated to count
// octets (at least once), and concatenates their digests.
func expand(alg packet.HashAlgorithm, salt, passphrase []byte, count, size int) ([]byte, error) {

	unit := append(append(make([]byte, 0, len(salt)+len(passphrase)), salt...), passphrase...)
	input := repeat(unit, count)
	key := make([]byte, 0, size)

	for zeros := 0; len(key) < size; zeros++ {
		h, err := alg.New()
		if err != nil {
			return nil, fmt.Errorf("S2K: %w", err)
		}

		h.Write(make([]byte, zeros))
		feed(h, input, max(count, len(unit)))
		key = h.Sum(key)
	}

	clear(unit)
	clear(input)

	return key[:size], nil
}

// repeat returns unit repeated until it is at least min(count, minChunk)
// octets long, and at least once. Any prefix of it continues the
// repetition correctly.
func repeat(unit []byte, count int) []byte {

	if len(unit) == 0 {
		return unit
	}

	n := max(1, min(count, minChunk)/len(unit)+1)
	out := make([]byte, 0, n*len(unit))

	for range n {
		out = append(out, unit...)
	}

	return out
}

// feed writes total octets of the periodic input to h.
func feed(h hash.Hash, input []byte, total int) {

	if len(input) == 0 {
		return
	}

	period := len(input)

	for total > 0 {
		n := min(total, period)
		h.Write(input[:n])
		total -= n
	}
}
