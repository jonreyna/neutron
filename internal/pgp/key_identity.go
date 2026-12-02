package pgp

import "github.com/jonreyna/neutron/internal/pgp/packet"

// KeyIdentity is a User ID on a key, with the signatures over it.
// [ReadKey] fills in every field; treat them as read-only.
type KeyIdentity struct {
	// UserID is the User ID packet.
	UserID *packet.UserID
	// Signatures are the signatures over the User ID as read: self
	// certifications, revocations and any third-party certifications.
	Signatures []*packet.Signature
	// Valid is true if a self-certification verified and no newer valid
	// revocation covers it.
	Valid bool
	// Primary is true if the newest valid self-certification marks this
	// the primary User ID.
	Primary bool
	// binding is the newest valid self-certification, or nil.
	binding *packet.Signature
}

// appendPackets appends the User ID packet and its signatures to b.
func (id *KeyIdentity) appendPackets(b []byte) ([]byte, error) {

	b, err := appendPacket(b, id.UserID)
	if err != nil {
		return nil, err
	}

	return appendSignatures(b, id.Signatures)
}
