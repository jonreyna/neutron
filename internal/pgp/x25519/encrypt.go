package x25519

import (
	"crypto/ecdh"
	"fmt"
	"io"

	"github.com/jonreyna/neutron/internal/pgp/aeskw"
	"github.com/jonreyna/neutron/internal/pgp/packet"
)

// padBlock is the granularity the session key is padded to before key
// wrapping (RFC 9580 §11.5, padding as in RFC 8018).
const padBlock = 8

// Encrypt encrypts m to the recipient's public point (0x40 and 32
// octets). m is what the PKESK carries before padding: for v3 the cipher
// ID, the session key and its 2-octet checksum; for v6 the same without
// the cipher ID. The ephemeral key comes from rand, which should be
// [crypto/rand.Reader].
func Encrypt(rand io.Reader, point []byte, p *Params, m []byte) (*Ciphertext, error) {

	recipient, err := publicKey(point)
	if err != nil {
		return nil, err
	}

	scalar := make([]byte, pointSize)
	if _, err = io.ReadFull(rand, scalar); err != nil {
		return nil, fmt.Errorf("read ephemeral key: %w", err)
	}

	defer clear(scalar)

	priv, err := ecdh.X25519().NewPrivateKey(scalar)
	if err != nil {
		return nil, fmt.Errorf("ephemeral key: %w", err)
	}

	shared, err := priv.ECDH(recipient)
	if err != nil {
		return nil, fmt.Errorf("shared secret: %w", err)
	}

	defer clear(shared)

	kek, err := p.kek(shared)
	if err != nil {
		return nil, err
	}

	defer clear(kek)

	padded := pad(m)
	defer clear(padded)

	wrapped, err := aeskw.Wrap(kek, padded)
	if err != nil {
		return nil, fmt.Errorf("wrap session key: %w", err)
	}

	return &Ciphertext{Ephemeral: append([]byte{pointPrefix}, priv.PublicKey().Bytes()...), Wrapped: wrapped}, nil
}

// publicKey reads a public point in its wire form: 0x40 and the native
// u-coordinate.
func publicKey(point []byte) (*ecdh.PublicKey, error) {

	if len(point) != 1+pointSize || point[0] != pointPrefix {
		return nil, fmt.Errorf("%w: Curve25519 point of %d octets", packet.ErrMalformed, len(point))
	}

	pub, err := ecdh.X25519().NewPublicKey(point[1:])
	if err != nil {
		return nil, fmt.Errorf("%w: Curve25519 point: %w", packet.ErrMalformed, err)
	}

	return pub, nil
}

// pad appends 1 to 8 octets, each holding the number of octets added, to
// a copy of m so its length is a multiple of 8.
func pad(m []byte) []byte {

	n := padBlock - len(m)%padBlock
	out := make([]byte, len(m), len(m)+n)
	copy(out, m)

	for range n {
		out = append(out, byte(n))
	}

	return out
}
