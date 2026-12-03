package drivetest

import (
	"github.com/jonreyna/neutron/internal/drive/api"
	"github.com/jonreyna/neutron/internal/pgp"
)

// accountFixtures bundles the generated throwaway user, address, key salt,
// and unlocked address key material for a fake Proton account.
type accountFixtures struct {
	// user is the UserInfo served on GET /core/v4/users.
	user api.UserInfo
	// addresses is the AddressInfo slice served on GET /core/v4/addresses.
	addresses []api.AddressInfo
	// salts is the KeySaltInfo slice served on GET /core/v4/keys/salts.
	salts []api.KeySaltInfo
	// addressKey is the unlocked primary address key for bootstrapping the
	// fake Drive root share and folder.
	addressKey *pgp.Key
	// keyPassphrase is the salted key passphrase that unlocks the user
	// key, which a session fork hands to the client.
	keyPassphrase []byte
}
