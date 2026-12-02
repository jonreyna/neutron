package cryptomodel

import "github.com/jonreyna/neutron/internal/pgp"

// DecryptContentKeyInput configures [ContentKeyHandler.DecryptContentKey].
type DecryptContentKeyInput struct {
	// Base64Packet is the standard base64-encoded PKESK packet from the
	// file link or revision verification response.
	Base64Packet string
	// ArmoredSignature is the optional armored detached signature over the
	// raw session key bytes.
	ArmoredSignature string
	// NodeKey is the unlocked file node private key.
	NodeKey *pgp.Key
	// VerifyKeys optionally supplies additional fallback verification keys
	// (such as the file author's address keyring) alongside NodeKey.
	VerifyKeys *pgp.Keyring
}
