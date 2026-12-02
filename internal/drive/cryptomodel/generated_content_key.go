package cryptomodel

import "github.com/jonreyna/neutron/internal/pgp"

// GeneratedContentKey holds a new file's content session key, its binary
// and base64 PKESK packet, and its armored detached signature.
type GeneratedContentKey struct {
	// SessionKey is the symmetric content key (AES-256-GCM for AEAD file
	// keys, or AES-256-CFB for legacy file keys).
	SessionKey *pgp.SessionKey
	// Packet is the raw binary PKESK packet (v6 for AEAD, v3 for legacy).
	Packet []byte
	// Base64Packet is the standard base64 form of Packet sent to Proton.
	Base64Packet string
	// ArmoredSignature is the armored detached binary signature over
	// SessionKey.Key signed by the file's node key.
	ArmoredSignature string
}
