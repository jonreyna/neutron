package cryptomodel

// GoldenFileExpected holds the expected decrypted properties and packet
// structure versions for a captured Proton Drive golden file vector.
type GoldenFileExpected struct {
	// Model optionally restricts verification to a single crypto model ID.
	Model string `json:"model,omitempty"`
	// Name is the expected decrypted UTF-8 file name.
	Name string `json:"name"`
	// Size is the expected total decrypted plaintext byte length.
	Size int64 `json:"size"`
	// SHA1 is the expected lowercase hex SHA-1 digest of the plaintext.
	SHA1 string `json:"sha1"`
	// ContentKeyPKESKVersion is the expected PKESK version (3 or 6) of
	// ContentKeyPacketBase64.
	ContentKeyPKESKVersion uint8 `json:"content_key_pkesk_version"`
	// BlockSEIPDVersion is the expected SEIPD version (1 or 2) of each
	// block, or 0 for empty files with no blocks.
	BlockSEIPDVersion uint8 `json:"block_seipd_version"`
	// NodeKeySupportsAEAD is whether the file node key advertises SEIPDv2.
	NodeKeySupportsAEAD bool `json:"node_key_supports_aead"`
}
