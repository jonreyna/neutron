package cryptomodel

import "github.com/jonreyna/neutron/internal/pgp"

// NodeKeyParams configures [NodeKeyHandler.GenerateNodeKey].
type NodeKeyParams struct {
	// ParentKey is the parent folder or root share key used to encrypt the
	// new node's passphrase.
	ParentKey *pgp.Key
	// SigningKey is the unlocked address key used to sign the node
	// passphrase.
	SigningKey *pgp.Key
	// File marks a file node key so its self-signature advertises AEAD
	// (SEIPDv2). Folder keys leave this false.
	File bool
}
