package drivetest

import "github.com/jonreyna/neutron/internal/drive/api"

// accountFixtures bundles the generated throwaway user, address, and key
// salt records for a fake Proton account.
type accountFixtures struct {
	// user is the UserInfo served on GET /core/v4/users.
	user api.UserInfo
	// addresses is the AddressInfo slice served on GET /core/v4/addresses.
	addresses []api.AddressInfo
	// salts is the KeySaltInfo slice served on GET /core/v4/keys/salts.
	salts []api.KeySaltInfo
}
