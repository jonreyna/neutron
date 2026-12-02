package pgp

import (
	"encoding/binary"

	"github.com/jonreyna/neutron/internal/pgp/packet"
)

// creationTimeSize is the size of a Signature Creation Time subpacket.
const creationTimeSize = 4

// hashedSubpacket returns the data of the first subpacket of type typ in
// sig's hashed area, the only one that can be trusted.
func hashedSubpacket(sig *packet.Signature, typ packet.SubpacketType) ([]byte, bool) {
	return findSubpacket(sig.Hashed, typ)
}

// anySubpacket returns the data of the first subpacket of type typ in
// sig's hashed area or, failing that, its unhashed area, where the
// issuer may be.
func anySubpacket(sig *packet.Signature, typ packet.SubpacketType) ([]byte, bool) {

	if data, ok := findSubpacket(sig.Hashed, typ); ok {
		return data, true
	}

	return findSubpacket(sig.Unhashed, typ)
}

// findSubpacket returns the data of the first of subs of type typ.
func findSubpacket(subs []packet.Subpacket, typ packet.SubpacketType) ([]byte, bool) {

	for _, sub := range subs {
		if sub.Type == typ {
			return sub.Data, true
		}
	}

	return nil, false
}

// creationTime returns the time in sig's hashed Signature Creation Time
// subpacket, which every signature must have.
func creationTime(sig *packet.Signature) (uint32, bool) {

	data, ok := hashedSubpacket(sig, packet.SubpacketCreationTime)
	if !ok || len(data) != creationTimeSize {
		return 0, false
	}

	return binary.BigEndian.Uint32(data), true
}
