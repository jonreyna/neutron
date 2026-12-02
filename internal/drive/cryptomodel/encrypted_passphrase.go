package cryptomodel

import "github.com/jonreyna/neutron/internal/pgp"

// EncryptedPassphrase holds the armored encrypted node passphrase, its
// detached signature, and the non-AEAD session key used.
type EncryptedPassphrase struct {
	// ArmoredPassphrase is the armored PGP MESSAGE encrypting the node
	// passphrase to the parent key.
	ArmoredPassphrase string
	// ArmoredPassphraseSignature is the armored detached PGP SIGNATURE over
	// the node passphrase.
	ArmoredPassphraseSignature string
	// SessionKey is the non-AEAD session key that encrypted the passphrase.
	SessionKey *pgp.SessionKey
}
