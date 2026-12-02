package pgp

import (
	"errors"
	"fmt"
	"io"
	"slices"

	"github.com/jonreyna/neutron/internal/pgp/eddsa"
	"github.com/jonreyna/neutron/internal/pgp/packet"
	"github.com/jonreyna/neutron/internal/pgp/x25519"
)

// Node key preferences, in the self-signature over the User ID.
const (
	// featureSEIPDv1 advertises v1 SEIPD (RFC 9580 §5.2.3.32).
	featureSEIPDv1 = 0x01
	// featureSEIPDv2 advertises v2 SEIPD.
	featureSEIPDv2 = 0x08
)

// errNoUserID reports a node key without a User ID.
var errNoUserID = errors.New("no user ID")

// errSelfCheck reports a generated key whose own self-signatures don't
// verify, which only a bug here can cause.
var errSelfCheck = errors.New("self check")

// GenerateNodeKey makes a Drive node key as p says: a v4 EdDSALegacy
// primary key that certifies and signs, with a Curve25519Legacy ECDH
// subkey that encrypts, both locked with p.Passphrase using iterated and
// salted S2K (never Argon2). It returns the key unlocked; [Key.Append]
// writes it locked. Randomness comes from rand, which should be
// [crypto/rand.Reader].
func GenerateNodeKey(rand io.Reader, p *NodeKeyParams) (*Key, error) {

	if p.UserID == "" {
		return nil, errNoUserID
	}

	created, err := unixTime(p.Time)
	if err != nil {
		return nil, err
	}

	primary, err := newPrimaryNodeKey(rand, created)
	if err != nil {
		return nil, err
	}

	sub, err := newNodeSubkey(rand, created)
	if err != nil {
		return nil, err
	}

	k := &Key{Primary: primary, Subkeys: []*KeyComponent{sub}}
	err = certifyNodeKey(k, p, created)
	if err != nil {
		return nil, err
	}

	for _, c := range k.components() {
		if c.Secret, err = lockSecret(rand, c.Public, c.decrypted, p.Passphrase); err != nil {
			return nil, err
		}
	}

	verifySelfSignatures(k)

	if !primary.Valid || !sub.Valid {
		return nil, errSelfCheck
	}

	return k, nil
}

// newPrimaryNodeKey returns an unlocked EdDSALegacy primary key.
func newPrimaryNodeKey(rand io.Reader, created uint32) (*KeyComponent, error) {

	ed, err := eddsa.GenerateKey(rand)
	if err != nil {
		return nil, fmt.Errorf("generate node key: %w", err)
	}

	defer clear(ed.Seed)

	material, err := curveMaterial(ed25519LegacyOID, ed.Point, nil)
	if err != nil {
		return nil, err
	}

	pub := &packet.PublicKey{
		Version:   keyV4,
		Created:   created,
		Algorithm: packet.PublicKeyEdDSALegacy,
		Material:  material,
	}

	return newUnlockedComponent(pub, ed.Seed)
}

// newNodeSubkey returns an unlocked Curve25519Legacy ECDH subkey whose
// KDF uses SHA2-256 and AES-128, as GnuPG, Sequoia and OpenPGP.js write.
func newNodeSubkey(rand io.Reader, created uint32) (*KeyComponent, error) {

	cv, err := x25519.GenerateKey(rand)
	if err != nil {
		return nil, fmt.Errorf("generate node subkey: %w", err)
	}

	defer clear(cv.Secret)

	kdf := []byte{1, byte(packet.HashSHA256), byte(packet.CipherAES128)}

	material, err := curveMaterial(curve25519LegacyOID, cv.Point, kdf)
	if err != nil {
		return nil, err
	}

	pub := &packet.PublicKey{
		Subkey:    true,
		Version:   keyV4,
		Created:   created,
		Algorithm: packet.PublicKeyECDH,
		Material:  material,
	}

	return newUnlockedComponent(pub, cv.Secret)
}

// newUnlockedComponent returns the component for pub with the secret
// scalar as its unlocked secret MPI.
func newUnlockedComponent(pub *packet.PublicKey, scalar []byte) (*KeyComponent, error) {

	c, err := newKeyComponent(pub, nil)
	if err != nil {
		return nil, err
	}

	m, err := packet.NewMPI(scalar)
	if err != nil {
		return nil, fmt.Errorf("secret MPI: %w", err)
	}

	c.decrypted = m.Append(nil)

	return c, nil
}

// certifyNodeKey adds the User ID with its positive certification and
// the subkey binding signature.
func certifyNodeKey(k *Key, p *NodeKeyParams, created uint32) error {

	primary, sub := k.Primary, k.Subkeys[0]

	framedPrimary, err := framedKey(primary.Public)
	if err != nil {
		return err
	}

	framedSub, err := framedKey(sub.Public)
	if err != nil {
		return err
	}

	uid := &packet.UserID{ID: p.UserID}

	cert := newSignature(primary, packet.SignaturePositiveCertification, created, nodeKeyPreferences(p)...)
	if err := signSignature(primary, cert, slices.Concat(framedPrimary, framedUserID(uid))); err != nil {
		return err
	}

	flags := packet.Subpacket{Type: packet.SubpacketKeyFlags, Data: []byte{byte(KeyFlagsEncrypt)}}

	binding := newSignature(primary, packet.SignatureSubkeyBinding, created, flags)
	if err := signSignature(primary, binding, slices.Concat(framedPrimary, framedSub)); err != nil {
		return err
	}

	k.Identities = []*KeyIdentity{{UserID: uid, Signatures: []*packet.Signature{cert}}}
	sub.Signatures = []*packet.Signature{binding}

	return nil
}

// nodeKeyPreferences returns the hashed subpackets of a node key's User
// ID certification: its flags and algorithm preferences, with v2 SEIPD
// and AES-256 with GCM advertised only for a file key.
func nodeKeyPreferences(p *NodeKeyParams) []packet.Subpacket {

	features := []byte{featureSEIPDv1}
	if p.AEAD {
		features[0] |= featureSEIPDv2
	}

	subs := []packet.Subpacket{
		{Type: packet.SubpacketKeyFlags, Data: []byte{byte(KeyFlagsCertify | KeyFlagsSign)}},
		{Type: packet.SubpacketPreferredCiphers, Data: []byte{byte(packet.CipherAES256), byte(packet.CipherAES128)}},
		{Type: packet.SubpacketPreferredHashes, Data: []byte{byte(packet.HashSHA256), byte(packet.HashSHA512)}},
		{Type: packet.SubpacketPreferredCompression, Data: []byte{
			byte(packet.CompressionUncompressed), byte(packet.CompressionZLIB), byte(packet.CompressionZIP),
		}},
		{Type: packet.SubpacketFeatures, Data: features},
		{Type: packet.SubpacketPrimaryUserID, Data: []byte{1}},
	}

	if p.AEAD {
		subs = append(subs, packet.Subpacket{
			Type: packet.SubpacketPreferredAEADCiphersuites,
			Data: []byte{byte(packet.CipherAES256), byte(packet.AEADGCM)},
		})
	}

	return subs
}

// curveMaterial returns the public key material of an EC key: the curve
// OID with its length, the point as an MPI, and for ECDH the KDF
// parameters with their length.
func curveMaterial(oid string, point, kdf []byte) ([]byte, error) {

	m, err := packet.NewMPI(point)
	if err != nil {
		return nil, fmt.Errorf("public point: %w", err)
	}

	// G115: the OID and KDF fields are constants under 255 octets.
	b := append([]byte{byte(len(oid))}, oid...) //nolint:gosec // G115: see above
	b = m.Append(b)

	if kdf != nil {
		b = append(append(b, byte(len(kdf))), kdf...) //nolint:gosec // G115: see above
	}

	return b, nil
}
