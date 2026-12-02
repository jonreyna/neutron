package cryptomodel

import "github.com/jonreyna/neutron/internal/pgp"

// EncryptBlockInput configures [BlockHandler.EncryptBlock].
type EncryptBlockInput struct {
	// Plaintext is the raw file chunk bytes (up to 4 MiB).
	Plaintext []byte
	// NodeKey is the file's unlocked node key, used to encrypt the detached
	// block signature (non-AEAD).
	NodeKey *pgp.Key
	// ContentKey is the file's content session key (AEAD or legacy).
	ContentKey *pgp.SessionKey
	// SigningKey is the unlocked address key signing Plaintext.
	SigningKey *pgp.Key
	// VerificationCode is the optional 32-byte server challenge from the
	// revision verification endpoint. When non-empty, VerifierToken is
	// computed and returned on [EncryptedBlock].
	VerificationCode []byte
}
