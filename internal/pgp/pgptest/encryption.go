package pgptest

import (
	"github.com/jonreyna/neutron/internal/pgp"
	"github.com/jonreyna/neutron/internal/pgp/packet"
)

// Encryption is what [Encrypter.Encrypt] writes.
type Encryption struct {
	// Data is the plaintext.
	Data []byte
	// Recipient is the key to encrypt the session key to, or nil for a
	// message without a PKESK.
	Recipient []byte
	// SessionKey is the session key to use, or nil for a new one.
	SessionKey *pgp.SessionKey
	// AEAD makes a new session key use GCM and the message v2 SEIPD.
	AEAD bool
	// Signer is the key to sign the data inline with, or nil.
	Signer []byte
	// SignerPassphrase unlocks Signer, or is nil if it is unprotected.
	SignerPassphrase []byte
	// Text marks the data as text, signed with a text signature.
	Text bool
	// Compression compresses the message's contents, or is
	// [packet.CompressionUncompressed] for none.
	Compression packet.CompressionAlgorithm
}
