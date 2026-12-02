package pgptest

// KeyHandler reads and generates keys.
type KeyHandler interface {
	// ReadKey parses a transferable key, armored or binary, unlocks it
	// with passphrase if passphrase isn't nil, and describes it.
	ReadKey(key, passphrase []byte) (*KeyInfo, error)
	// GenerateNodeKey returns a new Drive node key, binary and locked
	// with passphrase; aead marks a file key.
	GenerateNodeKey(passphrase []byte, aead bool) ([]byte, error)
}
