package main

import "github.com/jonreyna/neutron/internal/drive/cryptomodel"

// captureBlocks bundles downloaded encrypted blocks, concatenated
// plaintext, and the detected SEIPD version for one captured file.
type captureBlocks struct {
	// blocks holds text-encoded ciphertext blocks in index order.
	blocks []cryptomodel.GoldenBlock
	// plain holds the concatenated decrypted file bytes.
	plain []byte
	// seipdVersion is the detected SEIPD version (1 or 2), or 0 if empty.
	seipdVersion uint8
}
