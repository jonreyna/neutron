package eddsa

import (
	"crypto/ed25519"
	"fmt"

	"github.com/jonreyna/neutron/internal/pgp/packet"
)

// Wire sizes.
const (
	// halfSize is the size of R, of S, of a seed and of a public key.
	halfSize = 32
	// pointPrefix marks the native point form of a public key MPI.
	pointPrefix = 0x40
)

// Sign signs digest, the hash of the signed data and the signature's
// trailer, with the secret key seed (its MPI magnitude). Ed25519 is
// deterministic, so the same seed and digest always give the same
// signature.
func Sign(seed, digest []byte) (*Signature, error) {

	full, err := pad(seed, "seed")
	if err != nil {
		return nil, err
	}

	defer clear(full)

	priv := ed25519.NewKeyFromSeed(full)
	defer clear(priv)

	sig := ed25519.Sign(priv, digest)

	r, err := packet.NewMPI(sig[:halfSize])
	if err != nil {
		return nil, fmt.Errorf("signature R: %w", err)
	}

	s, err := packet.NewMPI(sig[halfSize:])
	if err != nil {
		return nil, fmt.Errorf("signature S: %w", err)
	}

	return &Signature{R: r, S: s}, nil
}

// pad returns b left-padded with zeros to 32 octets, the form an MPI
// magnitude loses when its value has leading zero octets. It returns
// [packet.ErrMalformed] if b is longer than 32 octets.
func pad(b []byte, what string) ([]byte, error) {

	if len(b) > halfSize {
		return nil, fmt.Errorf("%w: Ed25519 %s of %d octets", packet.ErrMalformed, what, len(b))
	}

	out := make([]byte, halfSize)
	copy(out[halfSize-len(b):], b)

	return out, nil
}
