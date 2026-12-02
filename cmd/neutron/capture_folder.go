package main

import "github.com/jonreyna/neutron/internal/pgp"

// captureFolder holds the unlocked key material for a Drive folder walked
// by "neutron debug capture".
type captureFolder struct {
	// linkID is the Proton Drive folder link identifier.
	linkID string
	// armoredKey is the folder's locked armored private key block.
	armoredKey string
	// passphrase is the plaintext passphrase unlocking armoredKey.
	passphrase string
	// key is the unlocked folder private key.
	key *pgp.Key
	// hashKey is the decrypted HMAC-SHA256 name lookup key.
	hashKey []byte
}
