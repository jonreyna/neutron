package pgp

import (
	"encoding/binary"
	"slices"

	"github.com/jonreyna/neutron/internal/pgp/packet"
)

// signatureHash is the hash this package signs with.
const signatureHash = packet.HashSHA256

// newSignature returns an unsigned v4 signature of type t by c, created
// at created: its hashed area holds the creation time, the issuer
// fingerprint and extra, and its unhashed area the issuer Key ID.
// [signSignature] completes it.
func newSignature(
	c *KeyComponent, t packet.SignatureType, created uint32, extra ...packet.Subpacket,
) *packet.Signature {

	hashed := []packet.Subpacket{
		{Type: packet.SubpacketCreationTime, Data: binary.BigEndian.AppendUint32(nil, created)},
		{Type: packet.SubpacketIssuerFingerprint, Data: append([]byte{c.Public.Version}, c.fingerprint...)},
	}

	return &packet.Signature{
		Version:   sigV4,
		Type:      t,
		Algorithm: c.Public.Algorithm,
		Hash:      signatureHash,
		Hashed:    slices.Concat(hashed, extra),
		Unhashed:  []packet.Subpacket{{Type: packet.SubpacketIssuerKeyID, Data: slices.Clone(c.keyID)}},
	}
}
