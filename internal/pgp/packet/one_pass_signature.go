package packet

import "fmt"

// OnePassSignature is a One-Pass Signature packet (RFC 9580 §5.4),
// version 3 (for v4 keys) or 6.
type OnePassSignature struct {
	// Version is the packet version, 3 or 6.
	Version uint8
	// Type is the Signature Type ID of the signature that follows the
	// data.
	Type SignatureType
	// Hash is the hash algorithm.
	Hash HashAlgorithm
	// Algorithm is the signer's public key algorithm.
	Algorithm PublicKeyAlgorithm
	// Salt is the v6 salt, which must match the signature's. It is nil in
	// v3.
	Salt []byte
	// KeyID is the signer's 8-octet Key ID in v3. It is nil in v6.
	KeyID []byte
	// Fingerprint is the signer's 32-octet fingerprint in v6. It is nil in
	// v3.
	Fingerprint []byte
	// Nested is the nested flag as stored: 0 means another One-Pass
	// Signature packet follows for the same data.
	Nested uint8
}

// v6FingerprintSize is the size of a v6 key fingerprint.
const v6FingerprintSize = 32

// parseOnePassSignature parses a One-Pass Signature packet body.
func parseOnePassSignature(body []byte) (*OnePassSignature, error) {

	c := newCursor(body)
	o := &OnePassSignature{Version: c.u8("version")}

	if o.Version != version3 && o.Version != version6 {
		return nil, fmt.Errorf("%w: one-pass signature version %d", ErrUnsupported, o.Version)
	}

	o.Type = SignatureType(c.u8("signature type"))
	o.Hash = HashAlgorithm(c.u8("hash"))
	o.Algorithm = PublicKeyAlgorithm(c.u8("algorithm"))

	if o.Version == version3 {
		o.KeyID = c.bytes(keyIDSize, "key ID")
	} else {
		o.Salt = c.prefixed("salt")
		o.Fingerprint = c.bytes(v6FingerprintSize, "fingerprint")
	}

	o.Nested = c.u8("nested flag")

	if err := c.done("one-pass signature"); err != nil {
		return nil, err
	}

	return o, nil
}

// Tag returns [TagOnePassSignature].
func (*OnePassSignature) Tag() Tag { return TagOnePassSignature }

// AppendBody appends the packet body to b.
func (o *OnePassSignature) AppendBody(b []byte) ([]byte, error) {

	b = append(b, o.Version, byte(o.Type), byte(o.Hash), byte(o.Algorithm))

	switch o.Version {
	case version3:
		if len(o.KeyID) != keyIDSize {
			return nil, fmt.Errorf("%w: key ID of %d octets", ErrMalformed, len(o.KeyID))
		}

		b = append(b, o.KeyID...)
	case version6:
		if len(o.Fingerprint) != v6FingerprintSize {
			return nil, fmt.Errorf("%w: fingerprint of %d octets", ErrMalformed, len(o.Fingerprint))
		}

		n, err := narrow[uint8](len(o.Salt), "salt")
		if err != nil {
			return nil, err
		}

		b = append(append(b, n), o.Salt...)
		b = append(b, o.Fingerprint...)
	default:
		return nil, fmt.Errorf("%w: one-pass signature version %d", ErrUnsupported, o.Version)
	}

	return append(b, o.Nested), nil
}
