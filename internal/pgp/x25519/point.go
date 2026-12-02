package x25519

import (
	"crypto/ecdh"
	"fmt"
	"slices"

	"github.com/jonreyna/neutron/internal/pgp/packet"
)

// Point returns the public point (0x40 and the native u-coordinate) of
// the secret key in its MPI form. It returns [packet.ErrMalformed] for a
// secret key that isn't 1 to 32 octets long.
func Point(secret []byte) ([]byte, error) {

	if len(secret) == 0 || len(secret) > pointSize {
		return nil, fmt.Errorf("%w: Curve25519 secret key of %d octets", packet.ErrMalformed, len(secret))
	}

	native := make([]byte, pointSize)
	copy(native[pointSize-len(secret):], secret)
	slices.Reverse(native)

	defer clear(native)

	priv, err := ecdh.X25519().NewPrivateKey(native)
	if err != nil {
		return nil, fmt.Errorf("%w: Curve25519 secret key: %w", packet.ErrMalformed, err)
	}

	return append([]byte{pointPrefix}, priv.PublicKey().Bytes()...), nil
}
