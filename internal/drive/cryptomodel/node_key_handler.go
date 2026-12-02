package cryptomodel

// NodeKeyHandler generates, decrypts, and re-encrypts Proton Drive node
// keys and passphrases.
type NodeKeyHandler interface {
	// GenerateNodeKey generates a new locked Drive node key and encrypts
	// its random passphrase to params.ParentKey.
	GenerateNodeKey(params *NodeKeyParams) (*GeneratedNodeKey, error)
	// DecryptNodeKey decrypts a node's passphrase and unlocks its private
	// key.
	DecryptNodeKey(in *DecryptNodeKeyInput) (*DecryptedNodeKey, error)
	// EncryptNodePassphrase re-encrypts a node passphrase to a new parent
	// key and signs it with the caller's address key (used by move).
	EncryptNodePassphrase(in *EncryptPassphraseInput) (*EncryptedPassphrase, error)
}
