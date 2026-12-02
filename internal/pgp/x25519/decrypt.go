package x25519

import (
	"crypto/ecdh"
	"fmt"
	"slices"

	"github.com/jonreyna/neutron/internal/pgp/aeskw"
	"github.com/jonreyna/neutron/internal/pgp/packet"
)

// Decrypt recovers m from c with the recipient's secret key: the MPI
// magnitude from its secret key material. It undoes the padding and
// returns what [Encrypt] was given. A wrong key or changed data returns
// an error wrapping [aeskw.ErrIntegrity].
func Decrypt(secret []byte, c *Ciphertext, p *Params) ([]byte, error) {

	pub, err := publicKey(c.Ephemeral)
	if err != nil {
		return nil, err
	}

	shared, err := sharedSecret(secret, pub)
	if err != nil {
		return nil, err
	}

	defer clear(shared)

	kek, err := p.kek(shared)
	if err != nil {
		return nil, err
	}

	defer clear(kek)

	padded, err := aeskw.Unwrap(kek, c.Wrapped)
	if err != nil {
		return nil, fmt.Errorf("unwrap session key: %w", err)
	}

	return unpad(padded)
}

// sharedSecret computes the X25519 shared secret of the secret key in
// its MPI form and a public key.
func sharedSecret(secret []byte, pub *ecdh.PublicKey) ([]byte, error) {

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

	shared, err := priv.ECDH(pub)
	if err != nil {
		return nil, fmt.Errorf("shared secret: %w", err)
	}

	return shared, nil
}

// unpad removes the padding [pad] added, returning [packet.ErrMalformed]
// if it isn't well formed.
func unpad(padded []byte) ([]byte, error) {

	if len(padded) == 0 {
		return nil, fmt.Errorf("%w: empty session key data", packet.ErrMalformed)
	}

	n := int(padded[len(padded)-1])
	if n == 0 || n > padBlock || n > len(padded) {
		return nil, fmt.Errorf("%w: session key padding %d", packet.ErrMalformed, n)
	}

	for _, b := range padded[len(padded)-n:] {
		if int(b) != n {
			return nil, fmt.Errorf("%w: session key padding", packet.ErrMalformed)
		}
	}

	return padded[:len(padded)-n], nil
}
