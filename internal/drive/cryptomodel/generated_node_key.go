package cryptomodel

import "github.com/jonreyna/neutron/internal/pgp"

// GeneratedNodeKey holds both the armored wire fields and decrypted key
// material produced by [NodeKeyHandler.GenerateNodeKey].
type GeneratedNodeKey struct {
	// ArmoredKey is the locked armored PGP PRIVATE KEY BLOCK sent on node
	// creation.
	ArmoredKey string
	// ArmoredPassphrase is the armored PGP MESSAGE encrypting Passphrase to
	// the parent key (non-AEAD).
	ArmoredPassphrase string
	// ArmoredPassphraseSignature is the armored detached PGP SIGNATURE over
	// Passphrase signed by the address key.
	ArmoredPassphraseSignature string
	// Passphrase is the random 32-byte base64 node passphrase.
	Passphrase string
	// Key is the unlocked OpenPGP node private key.
	Key *pgp.Key
	// PassphraseSessionKey is the non-AEAD session key that encrypted
	// ArmoredPassphrase, retained for re-encryption on move.
	PassphraseSessionKey *pgp.SessionKey
}
