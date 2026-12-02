package x25519

import (
	"crypto/ecdh"
	"fmt"
	"io"
	"slices"
)

// Key is a Curve25519Legacy key pair in its wire forms.
type Key struct {
	// Secret is the secret key's MPI magnitude: the clamped scalar with
	// its octets reversed from RFC 7748's little-endian form.
	Secret []byte
	// Point is the public point: 0x40 and the native u-coordinate.
	Point []byte
}

// Clamping masks for a Curve25519 scalar (RFC 7748 §5, RFC 9580
// §5.5.5.6.1.1).
const (
	// clearLow clears the three low bits of the first native octet.
	clearLow = 248
	// clearHigh clears the top bit of the last native octet.
	clearHigh = 127
	// setHigh sets the second-highest bit of the last native octet.
	setHigh = 64
)

// GenerateKey returns a new key pair. Randomness comes from rand, which
// should be [crypto/rand.Reader].
func GenerateKey(rand io.Reader) (*Key, error) {

	native := make([]byte, pointSize)
	if _, err := io.ReadFull(rand, native); err != nil {
		return nil, fmt.Errorf("read secret key: %w", err)
	}

	defer clear(native)

	native[0] &= clearLow
	native[pointSize-1] &= clearHigh
	native[pointSize-1] |= setHigh

	priv, err := ecdh.X25519().NewPrivateKey(native)
	if err != nil {
		return nil, fmt.Errorf("secret key: %w", err)
	}

	secret := slices.Clone(native)
	slices.Reverse(secret)

	return &Key{Secret: secret, Point: append([]byte{pointPrefix}, priv.PublicKey().Bytes()...)}, nil
}
