package main

import "github.com/jonreyna/neutron/internal/pgp"

// captureFileKeys bundles the decrypted name, node key, and content session
// key for one captured Proton Drive file.
type captureFileKeys struct {
	// name is the decrypted UTF-8 filename.
	name string
	// nodeKey is the unlocked file node private key.
	nodeKey *pgp.Key
	// contentKey is the recovered content session key.
	contentKey *pgp.SessionKey
}
