package packet

import (
	"encoding/binary"
	"fmt"
)

// Signature is a Signature packet (RFC 9580 §5.2.3), version 4 or 6.
type Signature struct {
	// Version is the signature version, 4 or 6.
	Version uint8
	// Type is the Signature Type ID.
	Type SignatureType
	// Algorithm is the signer's public key algorithm.
	Algorithm PublicKeyAlgorithm
	// Hash is the hash algorithm.
	Hash HashAlgorithm
	// Hashed holds the subpackets the signature covers.
	Hashed []Subpacket
	// Unhashed holds the subpackets outside the signature, which can't be
	// trusted.
	Unhashed []Subpacket
	// HashPrefix is the left 16 bits of the signed hash, a quick check
	// before the real verification.
	HashPrefix [hashPrefixSize]byte
	// Salt is the v6 salt, whose size depends on Hash. It is nil in v4.
	Salt []byte
	// Material is the algorithm-specific signature fields: MPIs for RSA,
	// DSA, ECDSA and EdDSALegacy, and fixed-size values for Ed25519 and
	// Ed448. [Signature.MPIs] splits the MPI forms.
	Material []byte
}

// Signature field sizes and markers.
const (
	// hashPrefixSize is the size of a signature's left 16 bits of the
	// hash.
	hashPrefixSize = 2
	// trailerMarker follows the version in the hash trailer.
	trailerMarker = 0xFF
)

// parseSignature parses a Signature packet body.
func parseSignature(body []byte) (*Signature, error) {

	c := newCursor(body)
	s := &Signature{Version: c.u8("version")}

	var hashedLen, unhashedLen int

	switch s.Version {
	case version4:
		s.Type = SignatureType(c.u8("signature type"))
		s.Algorithm = PublicKeyAlgorithm(c.u8("algorithm"))
		s.Hash = HashAlgorithm(c.u8("hash"))
		hashedLen = int(c.u16("hashed subpackets length"))
	case version6:
		s.Type = SignatureType(c.u8("signature type"))
		s.Algorithm = PublicKeyAlgorithm(c.u8("algorithm"))
		s.Hash = HashAlgorithm(c.u8("hash"))
		hashedLen = int(c.u32("hashed subpackets length"))
	default:
		return nil, fmt.Errorf("%w: signature version %d", ErrUnsupported, s.Version)
	}

	hashed := c.bytes(hashedLen, "hashed subpackets")

	if s.Version == version4 {
		unhashedLen = int(c.u16("unhashed subpackets length"))
	} else {
		unhashedLen = int(c.u32("unhashed subpackets length"))
	}

	unhashed := c.bytes(unhashedLen, "unhashed subpackets")
	copy(s.HashPrefix[:], c.bytes(hashPrefixSize, "hash prefix"))

	if s.Version == version6 {
		s.Salt = c.prefixed("salt")
	}

	s.Material = c.rest()

	if err := c.done("signature"); err != nil {
		return nil, err
	}

	var err error

	if s.Hashed, err = parseSubpackets(hashed, "hashed"); err != nil {
		return nil, err
	}

	if s.Unhashed, err = parseSubpackets(unhashed, "unhashed"); err != nil {
		return nil, err
	}

	return s, nil
}

// Tag returns [TagSignature].
func (*Signature) Tag() Tag { return TagSignature }

// AppendBody appends the packet body to b.
func (s *Signature) AppendBody(b []byte) ([]byte, error) {

	if s.Version != version4 && s.Version != version6 {
		return nil, fmt.Errorf("%w: signature version %d", ErrUnsupported, s.Version)
	}

	b = append(b, s.Version, byte(s.Type), byte(s.Algorithm), byte(s.Hash))

	for _, subs := range [][]Subpacket{s.Hashed, s.Unhashed} {
		area, err := appendSubpackets(nil, subs)
		if err != nil {
			return nil, err
		}

		if b, err = s.appendAreaLength(b, len(area)); err != nil {
			return nil, err
		}

		b = append(b, area...)
	}

	b = append(b, s.HashPrefix[:]...)

	if s.Version == version6 {
		n, err := narrow[uint8](len(s.Salt), "salt")
		if err != nil {
			return nil, err
		}

		b = append(append(b, n), s.Salt...)
	}

	return append(b, s.Material...), nil
}

// AppendHashTrailer appends what a signature hashes after the signed
// data (RFC 9580 §5.2.4): the version, type, algorithm, hash and hashed
// subpackets, then the version, 0xFF and the 4-octet length of those
// fields. A v6 signature also hashes its salt, before the data; that is
// the caller's job.
func (s *Signature) AppendHashTrailer(b []byte) ([]byte, error) {

	if s.Version != version4 && s.Version != version6 {
		return nil, fmt.Errorf("%w: signature version %d", ErrUnsupported, s.Version)
	}

	start := len(b)
	b = append(b, s.Version, byte(s.Type), byte(s.Algorithm), byte(s.Hash))

	area, err := appendSubpackets(nil, s.Hashed)
	if err != nil {
		return nil, err
	}

	if b, err = s.appendAreaLength(b, len(area)); err != nil {
		return nil, err
	}

	b = append(b, area...)

	n, err := narrow[uint32](len(b)-start, "hashed signature fields")
	if err != nil {
		return nil, err
	}

	return binary.BigEndian.AppendUint32(append(b, s.Version, trailerMarker), n), nil
}

// MPIs splits Material into MPIs for the algorithms that encode their
// signatures that way: RSA, DSA, ECDSA and EdDSALegacy. It returns
// [ErrUnsupported] for the others.
func (s *Signature) MPIs() ([]MPI, error) {

	var names []string

	switch s.Algorithm {
	case PublicKeyRSA, PublicKeyRSASignOnly:
		names = []string{"m^d mod n"}
	case PublicKeyDSA, PublicKeyECDSA, PublicKeyEdDSALegacy:
		names = []string{"r", "s"}
	case PublicKeyRSAEncryptOnly, PublicKeyElgamal, PublicKeyECDH, PublicKeyX25519, PublicKeyX448,
		PublicKeyEd25519, PublicKeyEd448:
		return nil, fmt.Errorf("%w: %s signature as MPIs", ErrUnsupported, s.Algorithm)
	default:
		return nil, fmt.Errorf("%w: %s signature as MPIs", ErrUnsupported, s.Algorithm)
	}

	c := newCursor(s.Material)
	mpis := readMPIs(c, names...)

	if err := c.done("signature MPIs"); err != nil {
		return nil, err
	}

	return mpis, nil
}

// appendAreaLength appends a subpacket area length: 2 octets in v4 and 4
// in v6.
func (s *Signature) appendAreaLength(b []byte, n int) ([]byte, error) {

	if s.Version == version4 {
		n16, err := narrow[uint16](n, "v4 subpacket area")
		if err != nil {
			return nil, err
		}

		return binary.BigEndian.AppendUint16(b, n16), nil
	}

	n32, err := narrow[uint32](n, "subpacket area")
	if err != nil {
		return nil, err
	}

	return binary.BigEndian.AppendUint32(b, n32), nil
}
