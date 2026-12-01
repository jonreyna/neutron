package packet

import "fmt"

// PKESK is a Public Key Encrypted Session Key packet (RFC 9580 §5.1),
// version 3 or 6.
type PKESK struct {
	// Version is the packet version: 3 before a v1 SEIPD packet, 6 before
	// a v2 one.
	Version uint8
	// KeyID is the recipient's 8-octet Key ID in v3, all zeros for an
	// anonymous recipient. It is nil in v6.
	KeyID []byte
	// KeyVersion is the recipient key's version in v6, or 0 for an
	// anonymous recipient.
	KeyVersion uint8
	// Fingerprint is the recipient's fingerprint in v6: 20 octets for a
	// v4 key, 32 for a v6 key. It is nil, with KeyVersion 0, for an
	// anonymous recipient.
	Fingerprint []byte
	// Algorithm is the recipient's public key algorithm.
	Algorithm PublicKeyAlgorithm
	// Fields holds the algorithm-specific encrypted session key fields.
	Fields []byte
}

// parsePKESK parses a PKESK packet body.
func parsePKESK(body []byte) (*PKESK, error) {

	c := newCursor(body)
	p := &PKESK{Version: c.u8("version")}

	switch p.Version {
	case version3:
		p.KeyID = c.bytes(keyIDSize, "key ID")
	case version6:
		if n := int(c.u8("recipient length")); n > 0 {
			p.KeyVersion = c.u8("key version")
			p.Fingerprint = c.bytes(n-1, "fingerprint")
		}
	default:
		return nil, fmt.Errorf("%w: PKESK version %d", ErrUnsupported, p.Version)
	}

	p.Algorithm = PublicKeyAlgorithm(c.u8("algorithm"))
	p.Fields = c.rest()

	if err := c.done("PKESK"); err != nil {
		return nil, err
	}

	return p, nil
}

// Tag returns [TagPKESK].
func (*PKESK) Tag() Tag { return TagPKESK }

// AppendBody appends the packet body to b.
func (p *PKESK) AppendBody(b []byte) ([]byte, error) {

	b = append(b, p.Version)

	switch p.Version {
	case version3:
		if len(p.KeyID) != keyIDSize {
			return nil, fmt.Errorf("%w: key ID of %d octets", ErrMalformed, len(p.KeyID))
		}

		b = append(b, p.KeyID...)
	case version6:
		if p.KeyVersion == 0 && p.Fingerprint == nil {
			b = append(b, 0)

			break
		}

		n, err := narrow[uint8](len(p.Fingerprint)+1, "recipient")
		if err != nil {
			return nil, err
		}

		b = append(append(b, n, p.KeyVersion), p.Fingerprint...)
	default:
		return nil, fmt.Errorf("%w: PKESK version %d", ErrUnsupported, p.Version)
	}

	b = append(b, byte(p.Algorithm))

	return append(b, p.Fields...), nil
}
