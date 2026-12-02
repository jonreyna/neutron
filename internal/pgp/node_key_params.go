package pgp

import "time"

// NodeKeyParams says what [GenerateNodeKey] makes.
type NodeKeyParams struct {
	// UserID is the key's User ID. It must not be empty.
	UserID string
	// Passphrase locks both secret keys. It must not be empty; Drive
	// uses a random node passphrase.
	Passphrase []byte
	// AEAD marks a file key: its self-signature advertises v2 SEIPD and
	// AES-256 with GCM, so the file's content is encrypted with AEAD.
	// Folder keys leave it false, since the web app can't decrypt nodes
	// whose folder keys advertise AEAD (rclone#9844).
	AEAD bool
	// Time is when the keys and their self-signatures are created.
	Time time.Time
}
