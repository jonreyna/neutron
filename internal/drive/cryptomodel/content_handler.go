package cryptomodel

// ContentHandler groups folder hash-key, file content-key, and file block
// crypto operations.
type ContentHandler interface {
	HashKeyHandler
	ContentKeyHandler
	BlockHandler
}
