package api

// ShareInfo is the root share metadata returned by the my-files endpoint.
type ShareInfo struct {
	// ShareID is the root share identifier.
	ShareID string `json:"ShareID"`
	// CreatorEmail is the owner's Proton email address.
	CreatorEmail string `json:"CreatorEmail"`
	// Key is the armored PGP private key for the share.
	Key string `json:"Key"`
	// Passphrase is the armored PGP message encrypting the share passphrase.
	Passphrase string `json:"Passphrase"`
	// PassphraseSignature is the armored PGP signature over the passphrase.
	PassphraseSignature string `json:"PassphraseSignature"`
	// AddressID is the Proton address ID that owns the share key.
	AddressID string `json:"AddressID"`
}
