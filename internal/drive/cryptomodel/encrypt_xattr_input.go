package cryptomodel

import "github.com/jonreyna/neutron/internal/pgp"

// EncryptXAttrInput configures [XAttrHandler.EncryptXAttr].
type EncryptXAttrInput struct {
	// XAttr holds the file or folder extended attributes to encode.
	XAttr *XAttr
	// NodeKey is the file or folder's node key to encrypt the XAttr to
	// (non-AEAD).
	NodeKey *pgp.Key
	// SigningKey is the unlocked address key that inline-signs the XAttr.
	SigningKey *pgp.Key
}
