package packet

import (
	"crypto/sha1" //nolint:gosec // G505: RFC 9580 §5.5.4.2 defines v4 fingerprints with SHA-1
	"crypto/sha256"
	"encoding/binary"
	"fmt"
)

// PublicKey is a Public Key or Public Subkey packet (RFC 9580 §5.5.2),
// version 4 or 6.
type PublicKey struct {
	// Subkey is true for a Public Subkey packet and false for a primary
	// Public Key packet.
	Subkey bool
	// Version is the key version, 4 or 6.
	Version uint8
	// Created is the key creation time in seconds since the Unix epoch.
	Created uint32
	// Algorithm is the public key algorithm.
	Algorithm PublicKeyAlgorithm
	// Material is the algorithm-specific public key material, which
	// [ParseKeyMaterial] splits into fields.
	Material []byte
}

// Fingerprint framing (RFC 9580 §5.5.4).
const (
	// fingerprintPrefixV4 starts the data hashed for a v4 fingerprint.
	fingerprintPrefixV4 = 0x99
	// fingerprintPrefixV6 starts the data hashed for a v6 fingerprint.
	fingerprintPrefixV6 = 0x9B
	// keyIDSize is the size of a Key ID.
	keyIDSize = 8
)

// parsePublicKey parses a Public Key or Public Subkey packet body.
func parsePublicKey(body []byte, subkey bool) (*PublicKey, error) {

	c := newCursor(body)
	k := readPublicHead(c, subkey)

	if k.Version == version4 {
		k.Material = c.rest()
	}

	if err := c.done("public key"); err != nil {
		return nil, err
	}

	return &k, nil
}

// readPublicHead reads a key's version, creation time and algorithm, and
// a v6 key's counted material. It leaves a v4 key's material to the
// caller, since only a Public Key packet's runs to the end.
func readPublicHead(c *cursor, subkey bool) PublicKey {

	k := PublicKey{Subkey: subkey, Version: c.u8("version")}

	if k.Version != version4 && k.Version != version6 {
		c.fail(fmt.Errorf("%w: key version %d", ErrUnsupported, k.Version))

		return k
	}

	k.Created = c.u32("creation time")
	k.Algorithm = PublicKeyAlgorithm(c.u8("algorithm"))

	if k.Version == version6 {
		k.Material = c.bytes(int(c.u32("public key material length")), "public key material")
	}

	return k
}

// Tag returns [TagPublicSubkey] for a subkey and [TagPublicKey]
// otherwise.
func (k *PublicKey) Tag() Tag {

	if k.Subkey {
		return TagPublicSubkey
	}

	return TagPublicKey
}

// AppendBody appends the packet body to b.
func (k *PublicKey) AppendBody(b []byte) ([]byte, error) {

	switch k.Version {
	case version4:
		b = append(b, version4)
		b = binary.BigEndian.AppendUint32(b, k.Created)
		b = append(b, byte(k.Algorithm))

		return append(b, k.Material...), nil
	case version6:
		n, err := narrow[uint32](len(k.Material), "public key material")
		if err != nil {
			return nil, err
		}

		b = append(b, version6)
		b = binary.BigEndian.AppendUint32(b, k.Created)
		b = append(b, byte(k.Algorithm))
		b = binary.BigEndian.AppendUint32(b, n)

		return append(b, k.Material...), nil
	default:
		return nil, fmt.Errorf("%w: key version %d", ErrUnsupported, k.Version)
	}
}

// Fingerprint returns the key's fingerprint (RFC 9580 §5.5.4): the
// SHA-1 of the framed body for v4 and the SHA2-256 for v6.
func (k *PublicKey) Fingerprint() ([]byte, error) {

	body, err := k.AppendBody(nil)
	if err != nil {
		return nil, err
	}

	switch k.Version {
	case version4:
		n, err := narrow[uint16](len(body), "v4 key body")
		if err != nil {
			return nil, err
		}

		framed := binary.BigEndian.AppendUint16([]byte{fingerprintPrefixV4}, n)
		// G401: RFC 9580 §5.5.4.2 defines v4 fingerprints with SHA-1.
		sum := sha1.Sum(append(framed, body...)) //nolint:gosec // G401: see above

		return sum[:], nil
	default:
		n, err := narrow[uint32](len(body), "v6 key body")
		if err != nil {
			return nil, err
		}

		framed := binary.BigEndian.AppendUint32([]byte{fingerprintPrefixV6}, n)
		sum := sha256.Sum256(append(framed, body...))

		return sum[:], nil
	}
}

// KeyID returns the key's 8-octet Key ID: the low 64 bits of a v4
// fingerprint, or the high 64 bits of a v6 one.
func (k *PublicKey) KeyID() ([]byte, error) {

	fp, err := k.Fingerprint()
	if err != nil {
		return nil, err
	}

	if k.Version == version4 {
		return fp[len(fp)-keyIDSize:], nil
	}

	return fp[:keyIDSize], nil
}
