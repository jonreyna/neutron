package cryptomodel

import (
	"github.com/jonreyna/neutron/internal/pgp"
	"github.com/jonreyna/neutron/internal/pgp/packet"
)

// featureSEIPDv2 is RFC 9580 §5.2.3.32 Features bit 3 advertising SEIPDv2
// (AEAD) support on a key's self-signature.
const featureSEIPDv2 byte = 0x08

// KeySupportsAEAD reports whether k advertises RFC 9580 SEIPDv2 (AEAD) in
// its User ID certification or primary key self-signatures. File node keys
// advertise AEAD; folder keys and legacy file keys do not.
func KeySupportsAEAD(k *pgp.Key) bool {

	if k == nil {
		return false
	}

	for _, id := range k.Identities {
		if signaturesAdvertiseAEAD(id.Signatures) {
			return true
		}
	}

	if k.Primary != nil && signaturesAdvertiseAEAD(k.Primary.Signatures) {
		return true
	}

	return false
}

// signaturesAdvertiseAEAD reports whether any signature in sigs carries a
// Features subpacket with the SEIPDv2 bit set.
func signaturesAdvertiseAEAD(sigs []*packet.Signature) bool {

	for _, sig := range sigs {
		for _, sub := range sig.Hashed {
			if sub.Type == packet.SubpacketFeatures && len(sub.Data) > 0 && sub.Data[0]&featureSEIPDv2 != 0 {
				return true
			}
		}
	}

	return false
}
