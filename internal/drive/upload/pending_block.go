package upload

import "github.com/jonreyna/neutron/internal/drive/cryptomodel"

// pendingBlock is one encrypted block waiting for a storage URL.
type pendingBlock struct {
	// index is the 1-based block index.
	index int
	// size is the plaintext length in bytes.
	size int64
	// block holds the ciphertext, encrypted signature, and digest.
	block *cryptomodel.EncryptedBlock
}
