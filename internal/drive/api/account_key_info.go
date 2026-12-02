package api

// AccountKeyInfo is one OpenPGP key belonging to a Proton user or address.
type AccountKeyInfo struct {
	// ID is Proton's unique key identifier.
	ID string `json:"ID"`
	// PrivateKey is the armored OpenPGP private key block.
	PrivateKey string `json:"PrivateKey"`
	// Token is the optional armored PGP message holding a migrated address
	// key's passphrase, encrypted to the user's primary keyring.
	Token string `json:"Token,omitempty"`
	// Signature is the optional armored detached signature over the
	// decrypted Token, signed by the user's keyring.
	Signature string `json:"Signature,omitempty"`
	// Primary reports whether this key is the primary key for the user or
	// address.
	Primary ProtonBool `json:"Primary"`
	// Active reports whether this key is active and unlockable.
	Active ProtonBool `json:"Active"`
	// Flags carries Proton's key state bitmask.
	Flags KeyFlags `json:"Flags"`
}
