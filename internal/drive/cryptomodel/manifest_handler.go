package cryptomodel

import "github.com/jonreyna/neutron/internal/pgp"

// ManifestHandler signs and verifies revision block-hash manifests.
type ManifestHandler interface {
	// SignManifest returns an armored detached binary signature over the
	// ordered concatenation of raw 32-byte block SHA-256 digests. An empty
	// slice signs an empty buffer (for empty files).
	SignManifest(blockDigests [][]byte, signingKey *pgp.Key) (string, error)
	// VerifyManifest verifies an armored detached manifest signature over
	// the ordered concatenation of raw 32-byte block SHA-256 digests.
	VerifyManifest(blockDigests [][]byte, armoredSignature string, verifyKeys *pgp.Keyring) error
}
