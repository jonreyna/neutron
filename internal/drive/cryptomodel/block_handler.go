package cryptomodel

import "github.com/jonreyna/neutron/internal/pgp"

// BlockHandler encrypts, trial-decrypts, verifies, and decrypts file
// content blocks.
type BlockHandler interface {
	// EncryptBlock encrypts one plaintext block, performs a trial decrypt,
	// computes its SHA-256 hash, optional verifier token, and encrypted
	// block signature.
	EncryptBlock(in *EncryptBlockInput) (*EncryptedBlock, error)
	// DecryptBlock decrypts and integrity-checks one binary SEIPD block
	// (v1 or v2) with contentKey.
	DecryptBlock(ciphertext []byte, contentKey *pgp.SessionKey) ([]byte, error)
	// VerifierToken computes Proton's base64 XOR verifier token from the
	// 32-byte verificationCode and the encrypted block ciphertext.
	VerifierToken(verificationCode, ciphertext []byte) (string, error)
}
