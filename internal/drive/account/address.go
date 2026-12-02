package account

import "github.com/jonreyna/neutron/internal/pgp"

// Address holds an unlocked Proton email address and its OpenPGP keyring.
type Address struct {
	// ID is Proton's unique address identifier.
	ID string
	// Email is the address's email string.
	Email string
	// DisplayName is the address's display name.
	DisplayName string
	// Order is Proton's display and preference order, lowest first.
	Order int
	// Primary reports whether this is the account's primary enabled address.
	Primary bool
	// Keyring holds the address's unlocked OpenPGP keys, primary key first.
	Keyring *pgp.Keyring
}
