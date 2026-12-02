package pgp

import (
	"bytes"
	"fmt"

	"github.com/jonreyna/neutron/internal/pgp/eddsa"
	"github.com/jonreyna/neutron/internal/pgp/packet"
)

// Signature forms this package reads and writes.
const (
	// sigV4 is the signature version this package signs and verifies.
	sigV4 = 4
	// eddsaMPIs is the number of MPIs in an EdDSALegacy signature, R and
	// S.
	eddsaMPIs = 2
)

// verifySignature checks that c made sig over signed, the data that
// precedes the signature's own fields in the hash. It returns
// [ErrBadSignature] if the signature doesn't verify, and
// [ErrUnsupported] for a signature this package can't check.
func verifySignature(c *KeyComponent, sig *packet.Signature, signed []byte) error {

	if err := checkSignature(c, sig); err != nil {
		return err
	}

	digest, err := signatureDigest(sig, signed)
	if err != nil {
		return err
	}

	if !bytes.Equal(digest[:len(sig.HashPrefix)], sig.HashPrefix[:]) {
		return fmt.Errorf("%w: key %X: hash prefix mismatch", ErrBadSignature, c.fingerprint)
	}

	mpis, err := sig.MPIs()
	if err != nil {
		return fmt.Errorf("signature fields: %w", err)
	}

	if len(mpis) != eddsaMPIs {
		return fmt.Errorf("%w: EdDSA signature with %d MPIs", ErrMalformed, len(mpis))
	}

	point, err := c.point()
	if err != nil {
		return err
	}

	if err := eddsa.Verify(point, digest, &eddsa.Signature{R: mpis[0], S: mpis[1]}); err != nil {
		return fmt.Errorf("key %X: %w", c.fingerprint, err)
	}

	return nil
}

// signatureDigest hashes signed and then sig's trailer with sig's hash
// algorithm.
func signatureDigest(sig *packet.Signature, signed []byte) ([]byte, error) {

	h, err := sig.Hash.New()
	if err != nil {
		return nil, fmt.Errorf("signature hash: %w", err)
	}

	trailer, err := sig.AppendHashTrailer(nil)
	if err != nil {
		return nil, fmt.Errorf("signature trailer: %w", err)
	}

	h.Write(signed)
	h.Write(trailer)

	return h.Sum(nil), nil
}

// checkSignature returns an error if sig is a signature this package
// won't check against c: not v4, not EdDSALegacy over Ed25519Legacy, a
// weak hash, no creation time, or an unknown critical subpacket.
func checkSignature(c *KeyComponent, sig *packet.Signature) error {

	if sig.Version != sigV4 {
		return fmt.Errorf("%w: signature version %d", ErrUnsupported, sig.Version)
	}

	if !c.canSign() {
		return fmt.Errorf("%w: key %X: %s signatures", ErrUnsupported, c.fingerprint, c.Public.Algorithm)
	}

	if sig.Algorithm != c.Public.Algorithm {
		return fmt.Errorf("%w: a %s signature from a %s key", ErrBadSignature, sig.Algorithm, c.Public.Algorithm)
	}

	if err := checkHash(sig.Hash); err != nil {
		return err
	}

	if _, ok := creationTime(sig); !ok {
		return fmt.Errorf("%w: signature without a creation time", ErrMalformed)
	}

	return checkCritical(sig)
}

// checkHash returns [ErrUnsupported] for a hash too weak to sign with,
// or too short for EdDSA, which needs at least 256 bits.
func checkHash(h packet.HashAlgorithm) error {

	switch h {
	case packet.HashSHA256, packet.HashSHA384, packet.HashSHA512, packet.HashSHA3256, packet.HashSHA3512:
		return nil
	case packet.HashMD5, packet.HashSHA1, packet.HashRIPEMD160, packet.HashSHA224:
		return fmt.Errorf("%w: signature hash %s", ErrUnsupported, h)
	default:
		return fmt.Errorf("%w: signature hash %s", ErrUnsupported, h)
	}
}

// checkCritical returns [ErrBadSignature] if sig has a critical
// subpacket this package doesn't interpret, as RFC 9580 §5.2.3.7
// requires.
func checkCritical(sig *packet.Signature) error {

	for _, sub := range append(append([]packet.Subpacket(nil), sig.Hashed...), sig.Unhashed...) {
		if sub.Critical && !understood(sub.Type) {
			return fmt.Errorf("%w: unknown critical subpacket %s", ErrBadSignature, sub.Type)
		}
	}

	return nil
}

// understood reports whether this package interprets subpackets of type
// t, so a critical one may stand.
func understood(t packet.SubpacketType) bool {

	switch t {
	case packet.SubpacketCreationTime, packet.SubpacketKeyExpirationTime, packet.SubpacketPreferredCiphers,
		packet.SubpacketIssuerKeyID, packet.SubpacketPreferredHashes, packet.SubpacketPreferredCompression,
		packet.SubpacketKeyServerPreferences, packet.SubpacketPrimaryUserID, packet.SubpacketKeyFlags,
		packet.SubpacketReasonForRevocation, packet.SubpacketFeatures, packet.SubpacketEmbeddedSignature,
		packet.SubpacketIssuerFingerprint, packet.SubpacketPreferredAEADCiphersuites:
		return true
	case packet.SubpacketExpirationTime, packet.SubpacketExportableCertification, packet.SubpacketTrustSignature,
		packet.SubpacketRegularExpression, packet.SubpacketRevocable, packet.SubpacketRevocationKey,
		packet.SubpacketNotationData, packet.SubpacketPreferredKeyServer, packet.SubpacketPolicyURI,
		packet.SubpacketSignersUserID, packet.SubpacketSignatureTarget, packet.SubpacketIntendedRecipient:
		return false
	default:
		return false
	}
}
