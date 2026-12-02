package account

import (
	"fmt"
	"strings"

	"github.com/jonreyna/neutron/internal/pgp"
)

// Keyrings holds the unlocked OpenPGP keyrings for an authenticated Proton
// account and its email addresses.
type Keyrings struct {
	// UserID is Proton's unique user identifier.
	UserID string
	// UserName is the Proton account name.
	UserName string
	// Email is the user's primary email address.
	Email string
	// UsedSpace is the total account storage used in bytes.
	UsedSpace int64
	// MaxSpace is the total account storage quota in bytes.
	MaxSpace int64
	// User holds the user's unlocked account keys, primary key first.
	User *pgp.Keyring
	// Addresses lists unlocked addresses in Proton's preference order.
	Addresses []Address
}

// PrimaryAddress returns the first address marked primary, or the first
// unlocked address if none is marked primary.
func (k *Keyrings) PrimaryAddress() (Address, error) {

	if k == nil || len(k.Addresses) == 0 {
		return Address{}, fmt.Errorf("%w: no unlocked addresses", ErrNoKeysUnlocked)
	}

	for _, addr := range k.Addresses {
		if addr.Primary {
			return addr, nil
		}
	}

	return k.Addresses[0], nil
}

// AddressByID looks up an unlocked address by its Proton address ID.
func (k *Keyrings) AddressByID(id string) (Address, bool) {

	if k == nil {
		return Address{}, false
	}

	for _, addr := range k.Addresses {
		if addr.ID == id {
			return addr, true
		}
	}

	return Address{}, false
}

// AddressByEmail looks up an unlocked address by case-insensitive email
// match.
func (k *Keyrings) AddressByEmail(email string) (Address, bool) {

	if k == nil {
		return Address{}, false
	}

	for _, addr := range k.Addresses {
		if strings.EqualFold(addr.Email, email) {
			return addr, true
		}
	}

	return Address{}, false
}
