package cryptomodel

import "github.com/jonreyna/neutron/internal/pgp"

// DecryptedContentKey holds the recovered file content session key and
// best-effort signature verification status.
type DecryptedContentKey struct {
	// SessionKey is the symmetric content key recovered from the PKESK
	// packet (preserving v6 AEAD vs v3 legacy format).
	SessionKey *pgp.SessionKey
	// VerifyErr is nil when ArmoredSignature verified (or was omitted), or
	// the verification error otherwise.
	VerifyErr error
}
