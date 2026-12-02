package pgptest

import "github.com/jonreyna/neutron/internal/pgp/packet"

// SignatureHandler makes and checks signatures.
type SignatureHandler interface {
	// SignDetached signs data with key unlocked by passphrase and
	// returns the binary signature, of type t.
	SignDetached(key, passphrase, data []byte, t packet.SignatureType) ([]byte, error)
	// VerifyDetached checks signature over data with key.
	VerifyDetached(key, data, signature []byte) error
	// VerifyCleartext checks a cleartext signed message with key and
	// returns its text.
	VerifyCleartext(key, message []byte) ([]byte, error)
}
