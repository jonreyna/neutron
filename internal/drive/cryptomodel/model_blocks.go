package cryptomodel

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"fmt"

	"github.com/jonreyna/neutron/internal/pgp"
	"github.com/jonreyna/neutron/internal/pgp/armor"
	"github.com/jonreyna/neutron/internal/pgp/packet"
)

// EncryptBlock encrypts one plaintext block with in.ContentKey (v2 SEIPD
// for AEAD session keys, v1 SEIPD for legacy), performs a trial decrypt
// (retrying once on mismatch), computes its SHA-256 digest and optional
// verifier token, and produces the non-AEAD encrypted detached signature.
func (m *Model) EncryptBlock(in *EncryptBlockInput) (*EncryptedBlock, error) {

	if in == nil || in.ContentKey == nil || in.NodeKey == nil || in.SigningKey == nil {
		return nil, fmt.Errorf("%w: content key, node key, and signing key are required", errMissingInput)
	}

	ciphertext, err := m.encryptAndTrialDecrypt(in.Plaintext, in.ContentKey)
	if err != nil {
		return nil, err
	}

	sum := sha256.Sum256(ciphertext)
	digest := sum[:]

	var verifierToken string
	if len(in.VerificationCode) > 0 {
		verifierToken, err = ComputeVerifierToken(in.VerificationCode, ciphertext)
		if err != nil {
			return nil, err
		}
	}

	encSig, err := m.encryptBlockSignature(in.Plaintext, in.NodeKey, in.ContentKey, in.SigningKey)
	if err != nil {
		return nil, err
	}

	return &EncryptedBlock{
		Ciphertext:    ciphertext,
		EncSignature:  encSig,
		Digest:        digest,
		Hash:          base64.StdEncoding.EncodeToString(digest),
		VerifierToken: verifierToken,
	}, nil
}

// DecryptBlock decrypts and integrity-checks one binary SEIPD block (v1 or
// v2) with contentKey. No plaintext is ever returned on integrity failure.
func (*Model) DecryptBlock(ciphertext []byte, contentKey *pgp.SessionKey) ([]byte, error) {

	if contentKey == nil {
		return nil, fmt.Errorf("%w: content key is required", errMissingInput)
	}

	msg, err := pgp.Decrypt(ciphertext, &pgp.Decryption{SessionKey: contentKey})
	if err != nil {
		return nil, fmt.Errorf("decrypt block: %w", err)
	}

	return msg.Literal.Data, nil
}

// VerifierToken computes Proton's base64 XOR verifier token from the
// 32-byte verificationCode and the encrypted block ciphertext.
func (*Model) VerifierToken(verificationCode, ciphertext []byte) (string, error) {
	return ComputeVerifierToken(verificationCode, ciphertext)
}

// SignManifest computes an armored detached binary signature over the
// ordered concatenation of raw 32-byte block SHA-256 digests. An empty
// slice signs an empty buffer for empty-file commits.
func (m *Model) SignManifest(blockDigests [][]byte, signingKey *pgp.Key) (string, error) {

	if signingKey == nil {
		return "", fmt.Errorf("%w: signing key is required", errMissingInput)
	}

	manifest, err := concatBlockDigests(blockDigests)
	if err != nil {
		return "", err
	}

	rawSig, err := pgp.SignDetached(signingKey, manifest, packet.SignatureBinary, m.timestamp())
	if err != nil {
		return "", fmt.Errorf("sign manifest: %w", err)
	}

	return armorBlock(armor.TypeSignature, rawSig)
}

// VerifyManifest verifies armoredSignature against verifyKeys over the
// ordered concatenation of raw 32-byte block SHA-256 digests.
func (*Model) VerifyManifest(blockDigests [][]byte, armoredSignature string, verifyKeys *pgp.Keyring) error {

	if verifyKeys == nil {
		return fmt.Errorf("%w: verification keyring is required", errMissingInput)
	}

	manifest, err := concatBlockDigests(blockDigests)
	if err != nil {
		return err
	}

	if err := pgp.VerifyDetached(verifyKeys, manifest, []byte(armoredSignature)); err != nil {
		return fmt.Errorf("verify manifest: %w", err)
	}

	return nil
}

// encryptAndTrialDecrypt encrypts plaintext with contentKey and verifies
// the ciphertext decrypts back to plaintext, retrying once on mismatch.
func (m *Model) encryptAndTrialDecrypt(plaintext []byte, contentKey *pgp.SessionKey) ([]byte, error) {

	now := m.timestamp()
	for range maxBlockEncryptAttempts {
		ct, err := pgp.Encrypt(m.rand, plaintext, &pgp.Encryption{
			SessionKey: contentKey,
			Time:       now,
		})
		if err != nil {
			return nil, fmt.Errorf("encrypt block: %w", err)
		}

		trial, err := m.DecryptBlock(ct, contentKey)
		if err == nil && bytes.Equal(trial, plaintext) {
			return ct, nil
		}
	}

	return nil, ErrTrialDecryptFailed
}

// encryptBlockSignature signs plaintext with signingKey and encrypts the
// binary signature to nodeKey using a non-AEAD copy of contentKey.
func (m *Model) encryptBlockSignature(
	plaintext []byte,
	nodeKey *pgp.Key,
	contentKey *pgp.SessionKey,
	signingKey *pgp.Key,
) (string, error) {

	now := m.timestamp()
	sigBytes, err := pgp.SignDetached(signingKey, plaintext, packet.SignatureBinary, now)
	if err != nil {
		return "", fmt.Errorf("sign block: %w", err)
	}

	nonAEAD := stripAEAD(contentKey)
	defer clear(nonAEAD.Key)

	encSig, err := pgp.Encrypt(m.rand, sigBytes, &pgp.Encryption{
		Recipients: []*pgp.Key{nodeKey.Public()},
		SessionKey: nonAEAD,
		Time:       now,
	})
	if err != nil {
		return "", fmt.Errorf("encrypt block signature: %w", err)
	}

	return armorBlock(armor.TypeMessage, encSig)
}

// concatBlockDigests validates every digest is 32 bytes and concatenates
// them in index order.
func concatBlockDigests(blockDigests [][]byte) ([]byte, error) {

	manifest := make([]byte, 0, len(blockDigests)*sha256.Size)
	for i, d := range blockDigests {
		if len(d) != sha256.Size {
			return nil, fmt.Errorf("%w: block %d digest is %d bytes, want %d", ErrInvalidDigest, i, len(d), sha256.Size)
		}

		manifest = append(manifest, d...)
	}

	return manifest, nil
}
