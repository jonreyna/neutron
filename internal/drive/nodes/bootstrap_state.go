package nodes

import (
	"github.com/jonreyna/neutron/internal/drive/account"
	"github.com/jonreyna/neutron/internal/pgp"
)

// bootstrapState caches the primary Drive volume identifiers, unlocked root
// share key, and signing address discovered from GET /drive/v2/shares/my-files.
type bootstrapState struct {
	// volumeID is the user's primary Drive volume identifier.
	volumeID string
	// shareID is the root My Files share identifier.
	shareID string
	// rootID is the link identifier of the root My Files folder.
	rootID string
	// shareKey is the unlocked OpenPGP private key for the root share.
	shareKey *pgp.Key
	// signingAddress is the address used to sign newly created nodes.
	signingAddress account.Address
}
