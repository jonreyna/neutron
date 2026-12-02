package eddsa

import (
	"crypto/ed25519"
	"errors"
	"fmt"

	"github.com/jonreyna/neutron/internal/pgp/packet"
)

// ErrBadSignature reports a signature that doesn't verify.
var ErrBadSignature = errors.New("bad signature")

// Verify checks sig over digest against the public point (0x40 and the
// 32-octet public key). It returns [ErrBadSignature] if the signature
// doesn't verify, and [packet.ErrMalformed] for a point, R or S of the
// wrong size.
func Verify(point, digest []byte, sig *Signature) error {

	if len(point) != 1+halfSize || point[0] != pointPrefix {
		return fmt.Errorf("%w: Ed25519 point of %d octets", packet.ErrMalformed, len(point))
	}

	rb, err := pad(sig.R.Bytes, "R")
	if err != nil {
		return err
	}

	sb, err := pad(sig.S.Bytes, "S")
	if err != nil {
		return err
	}

	if !ed25519.Verify(ed25519.PublicKey(point[1:]), digest, append(rb, sb...)) {
		return ErrBadSignature
	}

	return nil
}
