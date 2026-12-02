package eddsa

import (
	"crypto/ed25519"
	"fmt"
	"io"
)

// Key is an Ed25519Legacy key pair in its wire forms.
type Key struct {
	// Seed is the 32-octet secret seed of RFC 8032. As the secret key's
	// MPI magnitude it loses any leading zero octets; build that MPI with
	// [packet.NewMPI].
	Seed []byte
	// Point is the public point: 0x40 and the 32-octet public key.
	Point []byte
}

// GenerateKey returns a new key pair. Randomness comes from rand, which
// should be [crypto/rand.Reader].
func GenerateKey(rand io.Reader) (*Key, error) {

	pub, priv, err := ed25519.GenerateKey(rand)
	if err != nil {
		return nil, fmt.Errorf("generate Ed25519 key: %w", err)
	}

	defer clear(priv)

	return &Key{Seed: append([]byte(nil), priv.Seed()...), Point: append([]byte{pointPrefix}, pub...)}, nil
}
