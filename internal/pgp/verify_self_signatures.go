package pgp

import (
	"encoding/binary"
	"slices"
	"time"

	"github.com/jonreyna/neutron/internal/pgp/packet"
)

// verifySelfSignatures verifies every self-signature on k with its
// primary key and records in each component and identity what the newest
// valid ones say: validity, flags, expiration and revocation.
func verifySelfSignatures(k *Key) {

	p := k.Primary

	primary, err := framedKey(p.Public)
	if err != nil {
		return
	}

	direct := newestValid(p, p.Signatures, isType(packet.SignatureDirectKey), primary)
	p.Revoked = newestValid(p, p.Signatures, isType(packet.SignatureKeyRevocation), primary) != nil

	for _, id := range k.Identities {
		verifyIdentity(p, id, primary)
	}

	applyBinding(p, primaryBinding(k, direct))

	for _, sub := range k.Subkeys {
		verifySubkey(p, sub, primary)
	}
}

// verifyIdentity finds the newest valid self-certification of id and
// whether a newer valid revocation covers it.
func verifyIdentity(p *KeyComponent, id *KeyIdentity, primary []byte) {

	signed := slices.Concat(primary, framedUserID(id.UserID))
	id.binding = newestValid(p, id.Signatures, isCertification, signed)
	id.Valid, id.Primary = false, false

	if id.binding == nil {
		return
	}

	revocation := newestValid(p, id.Signatures, isType(packet.SignatureCertificationRevocation), signed)
	id.Valid = revocation == nil || signedAt(revocation) < signedAt(id.binding)

	data, ok := hashedSubpacket(id.binding, packet.SubpacketPrimaryUserID)
	id.Primary = id.Valid && ok && len(data) > 0 && data[0] != 0
}

// verifySubkey finds the newest valid binding of sub and whether a valid
// revocation covers it. A signing subkey keeps its sign flag only if its
// embedded primary key binding signature verifies.
func verifySubkey(p, sub *KeyComponent, primary []byte) {

	framed, err := framedKey(sub.Public)
	if err != nil {
		return
	}

	signed := slices.Concat(primary, framed)
	binding := newestValid(p, sub.Signatures, isType(packet.SignatureSubkeyBinding), signed)

	applyBinding(sub, binding)
	sub.Valid = sub.Valid && p.Valid
	revocation := newestValid(p, sub.Signatures, isType(packet.SignatureSubkeyRevocation), signed)
	sub.Revoked = p.Revoked || revocation != nil

	if sub.Flags&KeyFlagsSign != 0 && !backSigned(sub, binding, signed) {
		sub.Flags &^= KeyFlagsSign
	}
}

// primaryBinding returns the self-signature whose flags and expiration
// apply to the primary key: the binding of the valid identity marked
// primary, or else the newest valid identity binding, or else the
// newest valid direct-key signature.
func primaryBinding(k *Key, direct *packet.Signature) *packet.Signature {

	var best *KeyIdentity

	for _, id := range k.Identities {
		switch {
		case !id.Valid:
		case best == nil, id.Primary && !best.Primary:
			best = id
		case id.Primary == best.Primary && signedAt(id.binding) > signedAt(best.binding):
			best = id
		default:
		}
	}

	if best == nil {
		return direct
	}

	return best.binding
}

// applyBinding records in c what its binding signature says, or marks c
// invalid if there is none.
func applyBinding(c *KeyComponent, binding *packet.Signature) {

	if binding == nil {
		c.Valid = false

		return
	}

	c.Valid = true
	c.Flags = defaultKeyFlags(c.Public.Algorithm)

	if data, ok := hashedSubpacket(binding, packet.SubpacketKeyFlags); ok && len(data) > 0 {
		c.Flags = KeyFlags(data[0])
	}

	c.Expiration = time.Time{}

	data, ok := hashedSubpacket(binding, packet.SubpacketKeyExpirationTime)
	if ok && len(data) == creationTimeSize {
		if seconds := binary.BigEndian.Uint32(data); seconds != 0 {
			c.Expiration = time.Unix(int64(c.Public.Created)+int64(seconds), 0)
		}
	}
}

// backSigned reports whether binding carries an embedded primary key
// binding signature made by sub over signed.
func backSigned(sub *KeyComponent, binding *packet.Signature, signed []byte) bool {

	data, ok := anySubpacket(binding, packet.SubpacketEmbeddedSignature)
	if !ok {
		return false
	}

	framed, err := appendPacket(nil, &packet.Opaque{PacketTag: packet.TagSignature, Body: data})
	if err != nil {
		return false
	}

	p, _, err := packet.ParseFirst(framed)
	if err != nil {
		return false
	}

	back, ok := p.(*packet.Signature)

	return ok && back.Type == packet.SignaturePrimaryKeyBinding && verifySignature(sub, back, signed) == nil
}

// newestValid returns the newest of sigs that match accepts and that c
// made over signed, or nil.
func newestValid(c *KeyComponent, sigs []*packet.Signature, accept func(*packet.Signature) bool,
	signed []byte) *packet.Signature {

	var best *packet.Signature

	for _, s := range sigs {
		if !accept(s) || verifySignature(c, s, signed) != nil {
			continue
		}

		if best == nil || signedAt(s) >= signedAt(best) {
			best = s
		}
	}

	return best
}

// isType returns a filter for signatures of type t.
func isType(t packet.SignatureType) func(*packet.Signature) bool {
	return func(s *packet.Signature) bool { return s.Type == t }
}

// isCertification reports whether s certifies a User ID.
func isCertification(s *packet.Signature) bool {

	switch s.Type {
	case packet.SignatureGenericCertification, packet.SignaturePersonaCertification,
		packet.SignatureCasualCertification, packet.SignaturePositiveCertification:
		return true
	case packet.SignatureBinary, packet.SignatureText, packet.SignatureStandalone, packet.SignatureSubkeyBinding,
		packet.SignaturePrimaryKeyBinding, packet.SignatureDirectKey, packet.SignatureKeyRevocation,
		packet.SignatureSubkeyRevocation, packet.SignatureCertificationRevocation, packet.SignatureTimestamp,
		packet.SignatureThirdPartyConfirmation:
		return false
	default:
		return false
	}
}

// signedAt returns s's creation time, or 0 if it has none.
func signedAt(s *packet.Signature) uint32 {

	t, _ := creationTime(s)

	return t
}
