package cryptomodel

import "github.com/jonreyna/neutron/internal/pgp"

// DecryptedNodeKey holds the unlocked node key, decrypted passphrase,
// passphrase session key, and best-effort passphrase signature status.
type DecryptedNodeKey struct {
	// Key is the unlocked OpenPGP node private key.
	Key *pgp.Key
	// Passphrase is the decrypted node passphrase string.
	Passphrase string
	// PassphraseSessionKey is the session key recovered from
	// ArmoredPassphrase, retained for re-encryption on move.
	PassphraseSessionKey *pgp.SessionKey
	// VerifyErr is nil when ArmoredPassphraseSignature verified against
	// VerifyKeys, or the verification error otherwise.
	VerifyErr error
}
