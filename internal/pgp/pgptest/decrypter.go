package pgptest

import "github.com/jonreyna/neutron/internal/pgp"

// Decrypter reads messages and PKESK packets.
type Decrypter interface {
	// Decrypt reads a message as d says.
	Decrypt(d *Decryption) (*Decrypted, error)
	// DecryptSessionKey decrypts the session key in pkesks, one or more
	// PKESK packets, with key unlocked by passphrase (nil for an
	// unprotected key).
	DecryptSessionKey(key, passphrase, pkesks []byte) (*pgp.SessionKey, error)
}
