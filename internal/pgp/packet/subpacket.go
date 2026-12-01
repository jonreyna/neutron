package packet

import (
	"encoding/binary"
	"fmt"
	"time"
)

// Subpacket is one signature subpacket (RFC 9580 §5.2.3.7).
type Subpacket struct {
	// Type is the Subpacket Type ID, without the critical bit.
	Type SubpacketType
	// Critical is true if an evaluator that doesn't recognize Type must
	// treat the signature as invalid.
	Critical bool
	// Data is the subpacket-specific data.
	Data []byte
	// lengthSize is the number of octets the length took on the wire (1,
	// 2 or 5), or 0 for the shortest encoding. A v4 signature hashes its
	// subpackets as encoded, so a parsed subpacket keeps its encoding.
	lengthSize int
}

// Subpacket header layout (RFC 9580 §5.2.3.7).
const (
	// subpacketCritical is the critical bit of the encoded type.
	subpacketCritical = 0x80
	// subpacketTypeMask extracts the type from the encoded type.
	subpacketTypeMask = 0x7F
	// subpacketLengthFive is the size of a 5-octet subpacket length.
	subpacketLengthFive = 5
)

// parseSubpackets parses a subpacket data set.
func parseSubpackets(data []byte, what string) ([]Subpacket, error) {

	var subs []Subpacket

	for off := 0; off < len(data); {
		l, err := readBodyLength(data[off:])
		if err != nil {
			return nil, fmt.Errorf("%s subpacket %d: %w", what, len(subs), err)
		}

		if l.partial {
			return nil, fmt.Errorf("%w: %s subpacket %d: reserved length octet", ErrMalformed, what, len(subs))
		}

		off += l.size
		if l.n == 0 || l.n > len(data)-off {
			return nil, fmt.Errorf("%w: %s subpacket %d: length %d, %d octets left",
				ErrMalformed, what, len(subs), l.n, len(data)-off)
		}

		encoded := data[off]
		subs = append(subs, Subpacket{
			Type:       SubpacketType(encoded & subpacketTypeMask),
			Critical:   encoded&subpacketCritical != 0,
			Data:       data[off+1 : off+l.n : off+l.n],
			lengthSize: l.size,
		})
		off += l.n
	}

	return subs, nil
}

// appendSubpackets appends the wire form of subs to b.
func appendSubpackets(b []byte, subs []Subpacket) ([]byte, error) {

	for i := range subs {
		var err error

		b, err = subs[i].appendTo(b)
		if err != nil {
			return nil, err
		}
	}

	return b, nil
}

// appendTo appends the subpacket's wire form to b.
func (s *Subpacket) appendTo(b []byte) ([]byte, error) {

	n, err := narrow[uint32](len(s.Data)+1, "subpacket")
	if err != nil {
		return nil, err
	}

	if s.lengthSize == subpacketLengthFive && n < twoOctetLimit {
		b = binary.BigEndian.AppendUint32(append(b, fiveOctetMarker), n)
	} else {
		b = appendBodyLength(b, n)
	}

	encoded := byte(s.Type) & subpacketTypeMask
	if s.Critical {
		encoded |= subpacketCritical
	}

	return append(append(b, encoded), s.Data...), nil
}

// subpacketText returns the "Label: value" line Dump prints for s.
func subpacketText(s *Subpacket) string {

	const timeSize = 4

	switch s.Type {
	case SubpacketCreationTime:
		if len(s.Data) == timeSize {
			t := time.Unix(int64(binary.BigEndian.Uint32(s.Data)), 0).UTC()

			return "Signature creation time: " + t.Format(dumpTimeLayout)
		}
	case SubpacketExpirationTime, SubpacketKeyExpirationTime:
		if len(s.Data) == timeSize {
			return fmt.Sprintf("%s: %d seconds", s.Type, binary.BigEndian.Uint32(s.Data))
		}
	case SubpacketIssuerKeyID:
		return fmt.Sprintf("Issuer: %X", s.Data)
	case SubpacketIssuerFingerprint, SubpacketIntendedRecipient:
		if len(s.Data) > 1 {
			return fmt.Sprintf("%s: %X", s.Type, s.Data[1:])
		}
	case SubpacketExportableCertification, SubpacketTrustSignature, SubpacketRegularExpression,
		SubpacketRevocable, SubpacketPreferredCiphers, SubpacketRevocationKey, SubpacketNotationData,
		SubpacketPreferredHashes, SubpacketPreferredCompression, SubpacketKeyServerPreferences,
		SubpacketPreferredKeyServer, SubpacketPrimaryUserID, SubpacketPolicyURI, SubpacketKeyFlags,
		SubpacketSignersUserID, SubpacketReasonForRevocation, SubpacketFeatures, SubpacketSignatureTarget,
		SubpacketEmbeddedSignature, SubpacketPreferredAEADCiphersuites:
	default:
	}

	return fmt.Sprintf("%s: %X", s.Type, s.Data)
}
