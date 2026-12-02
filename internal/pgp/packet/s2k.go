package packet

import (
	"fmt"
	"math/bits"
)

// S2K is a String-to-Key Specifier (RFC 9580 §3.7.1): how a passphrase
// becomes a symmetric key. This type is only the wire form; package s2k
// derives keys from it.
type S2K struct {
	// Type is the specifier type.
	Type S2KType
	// Hash is the hash algorithm of the Simple, Salted and Iterated and
	// Salted types.
	Hash HashAlgorithm
	// Salt is 8 octets for Salted and Iterated and Salted, and 16 for
	// Argon2.
	Salt []byte
	// Count is the coded octet count of Iterated and Salted S2K.
	// [S2K.OctetCount] decodes it.
	Count uint8
	// Passes is Argon2's number of passes t, at least 1.
	Passes uint8
	// Parallelism is Argon2's degree of parallelism p, at least 1.
	Parallelism uint8
	// MemoryExponent is Argon2's encoded_m: the memory size is
	// 2^MemoryExponent KiB.
	MemoryExponent uint8
}

// S2K field sizes and limits (RFC 9580 §3.7.1).
const (
	// saltSize is the salt size of Salted and Iterated and Salted S2K.
	saltSize = 8
	// argon2SaltSize is the salt size of Argon2 S2K.
	argon2SaltSize = 16
	// argon2MaxMemoryExponent is the largest Argon2 encoded_m.
	argon2MaxMemoryExponent = 31
	// argon2MinMemoryBase is added to ceil(log2(p)) for the smallest
	// Argon2 encoded_m.
	argon2MinMemoryBase = 3
	// countMantissaMask extracts the mantissa of a coded octet count.
	countMantissaMask = 15
	// countMantissaBase is added to the coded count's mantissa.
	countMantissaBase = 16
	// countExponentShift extracts the exponent of a coded octet count.
	countExponentShift = 4
	// countExponentBias is EXPBIAS in RFC 9580 §3.7.1.3.
	countExponentBias = 6
)

// readS2K reads an S2K Specifier from c.
func readS2K(c *cursor) S2K {

	s := S2K{Type: S2KType(c.u8("S2K type"))}

	switch s.Type {
	case S2KSimple:
		s.Hash = HashAlgorithm(c.u8("S2K hash"))
	case S2KSalted:
		s.Hash = HashAlgorithm(c.u8("S2K hash"))
		s.Salt = c.bytes(saltSize, "S2K salt")
	case S2KIteratedSalted:
		s.Hash = HashAlgorithm(c.u8("S2K hash"))
		s.Salt = c.bytes(saltSize, "S2K salt")
		s.Count = c.u8("S2K count")
	case S2KArgon2:
		s.Salt = c.bytes(argon2SaltSize, "S2K salt")
		s.Passes = c.u8("Argon2 passes")
		s.Parallelism = c.u8("Argon2 parallelism")
		s.MemoryExponent = c.u8("Argon2 memory exponent")

		if c.err == nil {
			c.fail(s.checkArgon2())
		}
	default:
		c.fail(fmt.Errorf("%w: S2K type %s", ErrUnsupported, s.Type))
	}

	return s
}

// ParseS2K parses the S2K Specifier at the start of data and returns it
// with its length in octets.
func ParseS2K(data []byte) (S2K, int, error) {

	c := newCursor(data)
	s := readS2K(c)

	if c.err != nil {
		return S2K{}, 0, c.err
	}

	return s, c.off, nil
}

// OctetCount decodes Count: the number of octets Iterated and Salted S2K
// hashes (RFC 9580 §3.7.1.3).
func (s *S2K) OctetCount() int {

	mantissa := countMantissaBase + int(s.Count&countMantissaMask)

	return mantissa << (int(s.Count>>countExponentShift) + countExponentBias)
}

// checkArgon2 returns [ErrMalformed] if the Argon2 parameters break the
// limits in RFC 9580 §3.7.1.4.
func (s *S2K) checkArgon2() error {

	if s.Passes == 0 || s.Parallelism == 0 {
		return fmt.Errorf("%w: Argon2 passes %d and parallelism %d must be nonzero",
			ErrMalformed, s.Passes, s.Parallelism)
	}

	minExp := argon2MinMemoryBase + bits.Len8(s.Parallelism-1)
	if int(s.MemoryExponent) < minExp || s.MemoryExponent > argon2MaxMemoryExponent {
		return fmt.Errorf("%w: Argon2 memory exponent %d outside %d to %d",
			ErrMalformed, s.MemoryExponent, minExp, argon2MaxMemoryExponent)
	}

	return nil
}

// appendTo appends the specifier's wire form to b.
func (s *S2K) appendTo(b []byte) ([]byte, error) {

	b = append(b, byte(s.Type))

	switch s.Type {
	case S2KSimple:
		return append(b, byte(s.Hash)), nil
	case S2KSalted, S2KIteratedSalted:
		if len(s.Salt) != saltSize {
			return nil, fmt.Errorf("%w: S2K salt of %d octets", ErrMalformed, len(s.Salt))
		}

		b = append(append(b, byte(s.Hash)), s.Salt...)
		if s.Type == S2KIteratedSalted {
			b = append(b, s.Count)
		}

		return b, nil
	case S2KArgon2:
		if len(s.Salt) != argon2SaltSize {
			return nil, fmt.Errorf("%w: Argon2 salt of %d octets", ErrMalformed, len(s.Salt))
		}

		if err := s.checkArgon2(); err != nil {
			return nil, err
		}

		return append(append(b, s.Salt...), s.Passes, s.Parallelism, s.MemoryExponent), nil
	default:
		return nil, fmt.Errorf("%w: S2K type %s", ErrUnsupported, s.Type)
	}
}
