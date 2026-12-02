package cryptomodel

import "github.com/jonreyna/neutron/internal/pgp"

// DecryptNodeKeyInput supplies the armored node key, encrypted passphrase,
// optional detached passphrase signature, and parent/verifier keyrings for
// [NodeKeyHandler.DecryptNodeKey].
type DecryptNodeKeyInput struct {
	// ArmoredKey is the locked armored PGP PRIVATE KEY BLOCK.
	ArmoredKey string
	// ArmoredPassphrase is the armored PGP MESSAGE encrypting the node
	// passphrase to the parent key.
	ArmoredPassphrase string
	// ArmoredPassphraseSignature is the optional armored detached signature
	// over the decrypted node passphrase.
	ArmoredPassphraseSignature string
	// ParentKeys holds the unlocked parent folder or share decryption keys.
	ParentKeys *pgp.Keyring
	// VerifyKeys optionally holds the public/unlocked keys used to verify
	// ArmoredPassphraseSignature.
	VerifyKeys *pgp.Keyring
}
