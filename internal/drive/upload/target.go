package upload

import (
	"github.com/jonreyna/neutron/internal/drive/account"
	"github.com/jonreyna/neutron/internal/pgp"
)

// target holds the volume, signing address, and file keys one upload writes
// with.
type target struct {
	// volumeID is the Drive volume holding the file.
	volumeID string
	// address signs everything; its ID goes to /drive/blocks and its email
	// to SignatureAddress.
	address account.Address
	// signingKey is the address's primary unlocked key.
	signingKey *pgp.Key
	// fileKey is the file's unlocked node key.
	fileKey *pgp.Key
	// contentKey is the file's content session key (AEAD or legacy).
	contentKey *pgp.SessionKey
}
