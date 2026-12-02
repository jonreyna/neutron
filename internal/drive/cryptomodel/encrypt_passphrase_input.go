package cryptomodel

import "github.com/jonreyna/neutron/internal/pgp"

// EncryptPassphraseInput configures [NodeKeyHandler.EncryptNodePassphrase].
type EncryptPassphraseInput struct {
	// Passphrase is the plaintext node passphrase to encrypt.
	Passphrase string
	// SessionKey is the non-AEAD session key to reuse (or nil to generate a
	// fresh non-AEAD AES-256 session key).
	SessionKey *pgp.SessionKey
	// ParentKey is the destination parent folder or share key.
	ParentKey *pgp.Key
	// SigningKey is the unlocked address key signing Passphrase.
	SigningKey *pgp.Key
}
