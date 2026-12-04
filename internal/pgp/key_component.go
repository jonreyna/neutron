package pgp

import (
	"bytes"
	"crypto/rsa"
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/jonreyna/neutron/internal/pgp/eddsa"
	"github.com/jonreyna/neutron/internal/pgp/packet"
	"github.com/jonreyna/neutron/internal/pgp/pkcs1"
	"github.com/jonreyna/neutron/internal/pgp/x25519"
)

// KeyComponent is a primary key or a subkey, with what its newest valid
// self-signature says about it. [ReadKey] fills in every field; treat
// them as read-only.
type KeyComponent struct {
	// Public is the public key packet.
	Public *packet.PublicKey
	// Secret is the secret key packet, or nil when the key was read from
	// a certificate.
	Secret *packet.SecretKey
	// Signatures are the self-signatures on the component as read: for a
	// primary key its direct-key signatures and revocations, and for a
	// subkey its binding signatures and revocations.
	Signatures []*packet.Signature
	// Flags are the key flags of the newest valid binding, or what the
	// algorithm allows when that binding has no Key Flags subpacket. A
	// signing subkey keeps [KeyFlagsSign] only if its embedded primary
	// key binding signature verifies.
	Flags KeyFlags
	// Expiration is when the component expires, or the zero time if it
	// never does.
	Expiration time.Time
	// Revoked is true if a valid revocation covers the component, or for
	// a subkey, its primary key.
	Revoked bool
	// Valid is true if a self-signature binding the component verified.
	// Only valid components encrypt and sign; any component decrypts.
	Valid bool
	// fingerprint is the component's fingerprint.
	fingerprint []byte
	// keyID is the component's Key ID.
	keyID []byte
	// decrypted is the decrypted algorithm-specific secret fields,
	// without a checksum, or nil while the component is locked.
	decrypted []byte
}

// Curve OIDs without their length octet (RFC 9580 §9.2).
const (
	// ed25519LegacyOID is the Ed25519Legacy OID, used with EdDSALegacy.
	ed25519LegacyOID = "\x2B\x06\x01\x04\x01\xDA\x47\x0F\x01"
	// curve25519LegacyOID is the Curve25519Legacy OID, used with ECDH.
	curve25519LegacyOID = "\x2B\x06\x01\x04\x01\x97\x55\x01\x05\x01"
	// mpiLengthSize is the size of an MPI's bit count.
	mpiLengthSize = 2
	// bitsPerOctet converts an MPI's bit count to octets.
	bitsPerOctet = 8
)

// ErrLocked reports a secret key operation on a component that hasn't
// been unlocked, or that has no secret key at all.
var ErrLocked = errors.New("locked")

// newKeyComponent returns the component for a key packet, with its
// fingerprint and Key ID. sec is nil for a public key packet.
func newKeyComponent(pub *packet.PublicKey, sec *packet.SecretKey) (*KeyComponent, error) {

	fp, err := pub.Fingerprint()
	if err != nil {
		return nil, fmt.Errorf("fingerprint: %w", err)
	}

	id, err := pub.KeyID()
	if err != nil {
		return nil, fmt.Errorf("key ID: %w", err)
	}

	return &KeyComponent{Public: pub, Secret: sec, fingerprint: fp, keyID: id}, nil
}

// Fingerprint returns the component's fingerprint: 20 octets for a v4
// key and 32 for v6.
func (c *KeyComponent) Fingerprint() []byte { return slices.Clone(c.fingerprint) }

// KeyID returns the component's 8-octet Key ID.
func (c *KeyComponent) KeyID() []byte { return slices.Clone(c.keyID) }

// Unlocked reports whether the component's secret key is decrypted and
// ready to use.
func (c *KeyComponent) Unlocked() bool { return c.decrypted != nil }

// usable reports whether the component may be used for any of flags at
// now: it is valid, not revoked or expired, and has one of the flags.
func (c *KeyComponent) usable(now time.Time, flags KeyFlags) bool {

	if !c.Valid || c.Revoked || c.Flags&flags == 0 {
		return false
	}

	return c.Expiration.IsZero() || now.Before(c.Expiration)
}

// unlock returns a copy of the component with its secret key decrypted
// with passphrase. A component without a secret key, or one already
// unlocked, is copied as it is.
func (c *KeyComponent) unlock(passphrase []byte) (*KeyComponent, error) {

	out := *c
	if c.Secret == nil || c.decrypted != nil {
		return &out, nil
	}

	fields, err := unlockSecret(c.Secret, passphrase)
	if err != nil {
		return nil, err
	}

	if err := c.checkSecret(fields); err != nil {
		clear(fields)

		return nil, err
	}

	out.decrypted = fields

	return &out, nil
}

// public returns a copy of the component without its secret key.
func (c *KeyComponent) public() *KeyComponent {

	out := *c
	out.Secret, out.decrypted = nil, nil

	return &out
}

// material splits the component's public key material into fields.
func (c *KeyComponent) material() (packet.KeyMaterial, error) {

	m, _, err := packet.ParseKeyMaterial(c.Public.Algorithm, c.Public.Material)
	if err != nil {
		return packet.KeyMaterial{}, fmt.Errorf("key %X: %w", c.fingerprint, err)
	}

	return m, nil
}

// curve returns the component's curve OID if it is a v4 EdDSALegacy or
// ECDH key, and the empty string otherwise.
func (c *KeyComponent) curve() string {

	if c.Public.Version != keyV4 {
		return ""
	}

	switch c.Public.Algorithm {
	case packet.PublicKeyEdDSALegacy, packet.PublicKeyECDH:
	case packet.PublicKeyRSA, packet.PublicKeyRSAEncryptOnly, packet.PublicKeyRSASignOnly, packet.PublicKeyElgamal,
		packet.PublicKeyDSA, packet.PublicKeyECDSA, packet.PublicKeyX25519, packet.PublicKeyX448,
		packet.PublicKeyEd25519, packet.PublicKeyEd448:
		return ""
	default:
		return ""
	}

	m, err := c.material()
	if err != nil {
		return ""
	}

	return string(m.OID)
}

// isRSA reports whether the component is a v4 RSA key (algorithm 1),
// which this package decrypts and verifies with but never writes.
func (c *KeyComponent) isRSA() bool {
	return c.Public.Version == keyV4 && c.Public.Algorithm == packet.PublicKeyRSA
}

// canVerify reports whether the component's algorithm is one this package
// verifies signatures from: EdDSALegacy over Ed25519Legacy, or RSA.
func (c *KeyComponent) canVerify() bool { return c.canSign() || c.isRSA() }

// rsaPublic returns the component's RSA public key.
func (c *KeyComponent) rsaPublic() (*rsa.PublicKey, error) {

	m, err := c.material()
	if err != nil {
		return nil, err
	}

	pub, err := pkcs1.ParsePublic(m.MPIs[0].Bytes, m.MPIs[1].Bytes)
	if err != nil {
		return nil, fmt.Errorf("key %X: %w", c.fingerprint, err)
	}

	return pub, nil
}

// rsaPrivate returns the RSA private key of an unlocked RSA component.
func (c *KeyComponent) rsaPrivate() (*rsa.PrivateKey, error) {

	if c.decrypted == nil {
		return nil, fmt.Errorf("key %X: %w", c.fingerprint, ErrLocked)
	}

	return c.rsaPrivateFrom(c.decrypted)
}

// rsaPrivateFrom returns the RSA private key that the secret fields hold
// for this component's public key.
func (c *KeyComponent) rsaPrivateFrom(fields []byte) (*rsa.PrivateKey, error) {

	pub, err := c.rsaPublic()
	if err != nil {
		return nil, err
	}

	priv, err := pkcs1.ParsePrivate(pub, fields)
	if err != nil {
		return nil, fmt.Errorf("key %X secret: %w", c.fingerprint, err)
	}

	return priv, nil
}

// canSign reports whether the component's algorithm is one this package
// signs and verifies with: v4 EdDSALegacy over Ed25519Legacy.
func (c *KeyComponent) canSign() bool {
	return c.Public.Algorithm == packet.PublicKeyEdDSALegacy && c.curve() == ed25519LegacyOID
}

// canEncrypt reports whether the component's algorithm is one this
// package encrypts and decrypts with: v4 ECDH over Curve25519Legacy.
func (c *KeyComponent) canEncrypt() bool {
	return c.Public.Algorithm == packet.PublicKeyECDH && c.curve() == curve25519LegacyOID
}

// point returns the public point of an EdDSALegacy or ECDH component.
func (c *KeyComponent) point() ([]byte, error) {

	m, err := c.material()
	if err != nil {
		return nil, err
	}

	if len(m.MPIs) != 1 {
		return nil, fmt.Errorf("%w: key %X has no EC point", ErrUnsupported, c.fingerprint)
	}

	return m.MPIs[0].Bytes, nil
}

// secretScalar returns the magnitude of the single secret MPI of an
// unlocked EdDSALegacy or ECDH component.
func (c *KeyComponent) secretScalar() ([]byte, error) {

	if c.decrypted == nil {
		return nil, fmt.Errorf("key %X: %w", c.fingerprint, ErrLocked)
	}

	return singleMPI(c.decrypted)
}

// checkSecret checks that decrypted secret fields belong to the public
// key, for the algorithms this package uses, so a corrupt or swapped
// secret key can't sign or decrypt as this one.
func (c *KeyComponent) checkSecret(fields []byte) error {

	if c.isRSA() {
		_, err := c.rsaPrivateFrom(fields)

		return err
	}

	var derive func([]byte) ([]byte, error)

	switch {
	case c.canSign():
		derive = eddsa.Point
	case c.canEncrypt():
		derive = x25519.Point
	default:
		return nil
	}

	scalar, err := singleMPI(fields)
	if err != nil {
		return fmt.Errorf("key %X secret: %w", c.fingerprint, err)
	}

	got, err := derive(scalar)
	if err != nil {
		return fmt.Errorf("key %X secret: %w", c.fingerprint, err)
	}

	want, err := c.point()
	if err != nil {
		return err
	}

	if !bytes.Equal(got, want) {
		return fmt.Errorf("%w: key %X: the secret key doesn't match the public key", ErrMalformed, c.fingerprint)
	}

	return nil
}

// appendPackets appends the component's key packet, secret if it has
// one, and its signatures to b.
func (c *KeyComponent) appendPackets(b []byte) ([]byte, error) {

	var (
		p   packet.Interface = c.Public
		err error
	)

	if c.Secret != nil {
		p = c.Secret
	}

	if b, err = appendPacket(b, p); err != nil {
		return nil, err
	}

	return appendSignatures(b, c.Signatures)
}

// singleMPI returns the magnitude of the one MPI that makes up fields.
func singleMPI(fields []byte) ([]byte, error) {

	if len(fields) < mpiLengthSize {
		return nil, fmt.Errorf("%w: secret fields of %d octets", ErrMalformed, len(fields))
	}

	n := (int(binary.BigEndian.Uint16(fields)) + bitsPerOctet - 1) / bitsPerOctet
	if mpiLengthSize+n != len(fields) {
		return nil, fmt.Errorf("%w: secret MPI of %d octets in %d", ErrMalformed, n, len(fields)-mpiLengthSize)
	}

	return fields[mpiLengthSize:], nil
}

// appendSignatures appends each signature packet to b.
func appendSignatures(b []byte, sigs []*packet.Signature) ([]byte, error) {

	for _, s := range sigs {
		var err error
		if b, err = appendPacket(b, s); err != nil {
			return nil, err
		}
	}

	return b, nil
}
