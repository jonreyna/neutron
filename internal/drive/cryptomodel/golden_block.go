package cryptomodel

// GoldenBlock holds one captured ciphertext block inside a text-only
// Proton Drive golden vector.json (never .bin).
type GoldenBlock struct {
	// Index is the 1-based Proton Drive block index.
	Index int `json:"index"`
	// CiphertextBase64 is the standard base64-encoded binary SEIPD block.
	CiphertextBase64 string `json:"ciphertext_base64"`
	// HashBase64 is the server-reported base64 SHA-256 digest of the
	// encrypted block.
	HashBase64 string `json:"hash_base64"`
	// EncSignature is the optional armored encrypted block signature.
	EncSignature string `json:"enc_signature,omitempty"`
}
