package srp

import (
	"crypto/subtle"
	"errors"
)

// Proofs holds the client ephemeral and proofs computed by [Prove].
type Proofs struct {
	// ClientEphemeral is the 256-byte little-endian client ephemeral A sent
	// to /auth/v4.
	ClientEphemeral []byte
	// ClientProof is the 256-byte client proof M1 sent to /auth/v4.
	ClientProof []byte
	// ExpectedServerProof is the 256-byte server proof M2 expected back from
	// /auth/v4.
	ExpectedServerProof []byte
}

// ErrServerProofMismatch reports a server SRP proof that doesn't match the
// expected proof computed during [Prove].
var ErrServerProofMismatch = errors.New("server proof mismatch")

// VerifyServer compares serverProof against [Proofs.ExpectedServerProof] in
// constant time and returns [ErrServerProofMismatch] if they differ or
// either is empty.
func (p *Proofs) VerifyServer(serverProof []byte) error {

	if len(p.ExpectedServerProof) == 0 || subtle.ConstantTimeCompare(p.ExpectedServerProof, serverProof) != 1 {
		return ErrServerProofMismatch
	}

	return nil
}
