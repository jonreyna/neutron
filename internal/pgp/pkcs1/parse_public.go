package pkcs1

import (
	"crypto/rsa"
	"fmt"
	"math/big"

	"github.com/jonreyna/neutron/internal/pgp/packet"
)

// Key size limits, in bits.
const (
	// minBits is the smallest modulus accepted.
	minBits = 2048
	// maxBits is the largest modulus accepted.
	maxBits = 8192
	// maxExponentBits bounds e so it fits crypto/rsa's int exponent.
	maxExponentBits = 31
	// minExponent is the smallest public exponent RSA allows.
	minExponent = 3
)

// ParsePublic returns the RSA public key with modulus n and public
// exponent e, both big-endian magnitudes. It returns
// [packet.ErrUnsupported] for a modulus outside 2,048 to 8,192 bits, and
// [packet.ErrMalformed] for an even or out-of-range exponent.
func ParsePublic(n, e []byte) (*rsa.PublicKey, error) {

	nInt := new(big.Int).SetBytes(n)
	if bits := nInt.BitLen(); bits < minBits || bits > maxBits {
		return nil, fmt.Errorf("%w: %d-bit RSA modulus", packet.ErrUnsupported, bits)
	}

	eInt := new(big.Int).SetBytes(e)
	if eInt.BitLen() > maxExponentBits || eInt.Int64() < minExponent || eInt.Bit(0) == 0 {
		return nil, fmt.Errorf("%w: RSA exponent %s", packet.ErrMalformed, eInt)
	}

	return &rsa.PublicKey{N: nInt, E: int(eInt.Int64())}, nil
}
