package cryptomodel

// DecryptedXAttr holds parsed extended attributes, raw decrypted JSON, and
// best-effort inline signature verification status.
type DecryptedXAttr struct {
	// XAttr holds the parsed extended attributes.
	XAttr XAttr
	// RawJSON is the raw decrypted XAttr JSON bytes.
	RawJSON []byte
	// VerifyErr is nil when the inline signature verified against
	// VerifyKeys, or the verification error otherwise.
	VerifyErr error
}
