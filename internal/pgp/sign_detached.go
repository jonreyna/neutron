package pgp

import (
	"time"

	"github.com/jonreyna/neutron/internal/pgp/packet"
)

// SignDetached signs data with signer's signing key, which must be
// unlocked, and returns the binary Signature packet. t is
// [packet.SignatureBinary] or [packet.SignatureText]; a text signature
// covers data with CR LF line endings. now is the signature's creation
// time and the time the signing key must be valid at.
func SignDetached(signer *Key, data []byte, t packet.SignatureType, now time.Time) ([]byte, error) {

	c, err := signer.SigningKey(now)
	if err != nil {
		return nil, err
	}

	sig, err := signData(c, t, data, now)
	if err != nil {
		return nil, err
	}

	return appendPacket(nil, sig)
}

// signData returns c's signature of type t over data, made at now.
func signData(c *KeyComponent, t packet.SignatureType, data []byte, now time.Time) (*packet.Signature, error) {

	created, err := unixTime(now)
	if err != nil {
		return nil, err
	}

	signed, err := signedData(t, data)
	if err != nil {
		return nil, err
	}

	sig := newSignature(c, t, created)
	if err := signSignature(c, sig, signed); err != nil {
		return nil, err
	}

	return sig, nil
}
