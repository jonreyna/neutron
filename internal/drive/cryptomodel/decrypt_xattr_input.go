package cryptomodel

import "github.com/jonreyna/neutron/internal/pgp"

// DecryptXAttrInput configures [XAttrHandler.DecryptXAttr].
type DecryptXAttrInput struct {
	// ArmoredXAttr is the armored PGP MESSAGE holding the compressed XAttr.
	ArmoredXAttr string
	// NodeKey is the unlocked file or folder node private key.
	NodeKey *pgp.Key
	// VerifyKeys optionally holds the verification keyring for best-effort
	// inline signature checking.
	VerifyKeys *pgp.Keyring
	// SortLegacyBlockSizes enables descending BlockSizes normalization for
	// nodes created before 2025-01-01 (old Windows client quirk).
	SortLegacyBlockSizes bool
	// RequireCompressed rejects XAttr payloads that were not wrapped in an
	// OpenPGP Compressed Data packet.
	RequireCompressed bool
}
