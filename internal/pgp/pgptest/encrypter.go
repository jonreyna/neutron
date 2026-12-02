package pgptest

import "github.com/jonreyna/neutron/internal/pgp"

// Encrypter writes messages and PKESK packets.
type Encrypter interface {
	// Encrypt writes a binary message as e says.
	Encrypt(e *Encryption) ([]byte, error)
	// EncryptSessionKey encrypts sk to publicKey and returns the binary
	// PKESK packet.
	EncryptSessionKey(publicKey []byte, sk *pgp.SessionKey) ([]byte, error)
}
