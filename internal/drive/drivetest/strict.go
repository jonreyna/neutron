package drivetest

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"

	"github.com/jonreyna/neutron/internal/pgp"
	"github.com/jonreyna/neutron/internal/pgp/armor"
	"github.com/jonreyna/neutron/internal/pgp/packet"
)

const (
	// maxXAttrLength is Proton's hard character limit for armored XAttr.
	maxXAttrLength = 65535
	// verifierTokenLen is the byte length of Proton's block verifier token.
	verifierTokenLen = 32
)

// errStrictValidation reports a strict-mode protocol validation failure.
var errStrictValidation = errors.New("strict validation")

// validateXAttr enforces Proton's 65,535-character limit on XAttr payloads.
func validateXAttr(xattr string) error {

	if len(xattr) > maxXAttrLength {
		return fmt.Errorf(
			"%w: XAttr length %d exceeds %d characters",
			errStrictValidation,
			len(xattr),
			maxXAttrLength,
		)
	}

	return nil
}

// validateVerifierToken checks tokenB64 against
// base64(XOR(code[0..31], zeroPad(ciphertext, 32)[0..31])).
func validateVerifierToken(code [verifierTokenLen]byte, ciphertext []byte, tokenB64 string) error {

	if tokenB64 == "" {
		return fmt.Errorf("%w: missing verifier token", errStrictValidation)
	}

	got, err := base64.StdEncoding.DecodeString(tokenB64)
	if err != nil {
		return fmt.Errorf("%w: decode verifier token: %w", errStrictValidation, err)
	}

	if len(got) != verifierTokenLen {
		return fmt.Errorf("%w: verifier token length %d, want %d", errStrictValidation, len(got), verifierTokenLen)
	}

	var padded [verifierTokenLen]byte
	copy(padded[:], ciphertext)

	var want [verifierTokenLen]byte
	for i := range verifierTokenLen {
		want[i] = code[i] ^ padded[i]
	}

	if !bytes.Equal(got, want[:]) {
		return fmt.Errorf("%w: verifier token mismatch", errStrictValidation)
	}

	return nil
}

// validateBlockHash computes SHA-256(ciphertext) and verifies it against
// expectedB64 when expectedB64 is non-empty.
func validateBlockHash(ciphertext []byte, expectedB64 string) ([sha256.Size]byte, error) {

	sum := sha256.Sum256(ciphertext)
	if expectedB64 == "" {
		return sum, nil
	}

	got, err := base64.StdEncoding.DecodeString(expectedB64)
	if err != nil {
		return [sha256.Size]byte{}, fmt.Errorf("%w: decode block hash: %w", errStrictValidation, err)
	}

	if !bytes.Equal(got, sum[:]) {
		return [sha256.Size]byte{}, fmt.Errorf("%w: block hash does not match ciphertext", errStrictValidation)
	}

	return sum, nil
}

// inspectBlockSEIPDVersion parses ciphertext as OpenPGP packets and returns
// the SEIPD packet version (1 or 2).
func inspectBlockSEIPDVersion(ciphertext []byte) (uint8, error) {

	raw := ciphertext
	if block, err := armor.Decode(ciphertext); err == nil {
		raw = block.Data
	}

	packets, err := packet.Parse(raw)
	if err != nil {
		return 0, fmt.Errorf("%w: parse block OpenPGP packets: %w", errStrictValidation, err)
	}

	for _, pkt := range packets {
		seipd, ok := pkt.(*packet.SEIPD)
		if ok {
			return seipd.Version, nil
		}
	}

	return 0, fmt.Errorf("%w: block ciphertext contains no SEIPD packet", errStrictValidation)
}

// validateContentKeyPacket checks that a non-empty base64 ContentKeyPacket
// parses as at least one OpenPGP PKESK packet.
func validateContentKeyPacket(b64 string) error {

	if b64 == "" {
		return nil
	}

	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return fmt.Errorf("%w: decode content key packet: %w", errStrictValidation, err)
	}

	packets, err := packet.Parse(raw)
	if err != nil {
		return fmt.Errorf("%w: parse content key packet: %w", errStrictValidation, err)
	}

	for _, pkt := range packets {
		if _, ok := pkt.(*packet.PKESK); ok {
			return nil
		}
	}

	return fmt.Errorf("%w: content key packet has no PKESK packet", errStrictValidation)
}

// validateManifestSignature checks that armoredSig is a valid detached
// OpenPGP signature over the concatenated raw 32-byte block digests. When
// kr is non-nil, cryptographic verification runs via [pgp.VerifyDetached].
func validateManifestSignature(kr *pgp.Keyring, digests [][sha256.Size]byte, armoredSig string) error {

	if armoredSig == "" {
		return fmt.Errorf("%w: missing manifest signature", errStrictValidation)
	}

	signed := make([]byte, 0, len(digests)*sha256.Size)
	for _, digest := range digests {
		signed = append(signed, digest[:]...)
	}

	if kr != nil {
		if err := pgp.VerifyDetached(kr, signed, []byte(armoredSig)); err != nil {
			return fmt.Errorf("%w: verify manifest signature: %w", errStrictValidation, err)
		}

		return nil
	}

	block, err := armor.Decode([]byte(armoredSig))
	if err != nil {
		return fmt.Errorf("%w: decode manifest signature armor: %w", errStrictValidation, err)
	}

	packets, err := packet.Parse(block.Data)
	if err != nil {
		return fmt.Errorf("%w: parse manifest signature packets: %w", errStrictValidation, err)
	}

	for _, pkt := range packets {
		if _, ok := pkt.(*packet.Signature); ok {
			return nil
		}
	}

	return fmt.Errorf("%w: manifest signature contains no signature packet", errStrictValidation)
}
