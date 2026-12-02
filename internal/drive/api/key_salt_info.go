package api

// KeySaltInfo is one per-key salt entry returned by GET /core/v4/keys/salts.
type KeySaltInfo struct {
	// ID is the user key identifier the salt belongs to.
	ID string `json:"ID"`
	// KeySalt is the base64-encoded 16-byte salt, or empty for unsalted
	// legacy keys.
	KeySalt string `json:"KeySalt"`
}
