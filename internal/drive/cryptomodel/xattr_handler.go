package cryptomodel

// XAttrHandler encrypts and decrypts compressed Proton Drive extended
// attributes (XAttr).
type XAttrHandler interface {
	// EncryptXAttr JSON-encodes, ZLIB-compresses, encrypts (non-AEAD), and
	// inline-signs in.XAttr, enforcing Proton's 65,535-character limit.
	EncryptXAttr(in *EncryptXAttrInput) (string, error)
	// DecryptXAttr decrypts, decompresses, and parses an armored XAttr
	// message, returning best-effort signature verification status.
	DecryptXAttr(in *DecryptXAttrInput) (*DecryptedXAttr, error)
}
