package pgp

import (
	"encoding/binary"
	"fmt"

	"github.com/jonreyna/neutron/internal/pgp/packet"
)

// Framing of hashed keys and User IDs (RFC 9580 §5.2.4).
const (
	// framedKeyV4 starts a hashed v4 key, followed by a 2-octet length.
	framedKeyV4 = 0x99
	// framedKeyV6 starts a hashed v6 key, followed by a 4-octet length.
	framedKeyV6 = 0x9B
	// framedUserIDTag starts a hashed User ID, followed by a 4-octet
	// length.
	framedUserIDTag = 0xB4
	// keyV6 is the key version that frames with a 4-octet length.
	keyV6 = 6
	// maxV4KeyBody is the longest v4 key body a 2-octet length frames.
	maxV4KeyBody = 0xFFFF
)

// framedKey returns a public key as a signature hashes it: a marker
// octet, the body length and the body.
func framedKey(pub *packet.PublicKey) ([]byte, error) {

	body, err := pub.AppendBody(nil)
	if err != nil {
		return nil, fmt.Errorf("frame key: %w", err)
	}

	if pub.Version == keyV6 {
		// G115: the packet layer framed this body, so its length fits 4 octets.
		b := binary.BigEndian.AppendUint32([]byte{framedKeyV6}, uint32(len(body))) //nolint:gosec // G115: see above

		return append(b, body...), nil
	}

	if len(body) > maxV4KeyBody {
		return nil, fmt.Errorf("%w: v4 key body of %d octets", ErrMalformed, len(body))
	}

	b := binary.BigEndian.AppendUint16([]byte{framedKeyV4}, uint16(len(body))) //nolint:gosec // G115: checked above

	return append(b, body...), nil
}

// framedUserID returns a User ID as a certification hashes it: 0xB4,
// the 4-octet length and the ID.
func framedUserID(uid *packet.UserID) []byte {

	// G115: a User ID packet's body length fits 4 octets.
	b := binary.BigEndian.AppendUint32([]byte{framedUserIDTag}, uint32(len(uid.ID))) //nolint:gosec // G115: see above

	return append(b, uid.ID...)
}
