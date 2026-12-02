package cryptomodel

import "github.com/jonreyna/neutron/internal/pgp"

// DecryptNameInput configures [NameHandler.DecryptName].
type DecryptNameInput struct {
	// ArmoredName is the armored PGP MESSAGE holding the encrypted node
	// name.
	ArmoredName string
	// ParentKeys holds the unlocked parent folder decryption keys.
	ParentKeys *pgp.Keyring
	// VerifyKeys optionally holds the verification keyring for best-effort
	// inline signature checking.
	VerifyKeys *pgp.Keyring
}
