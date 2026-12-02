package api

// AddressType identifies the category of a Proton email address.
type AddressType int

const (
	// AddressTypeOriginal is the account's original Proton address.
	AddressTypeOriginal AddressType = iota + 1
	// AddressTypeAlias is an additional Proton alias address.
	AddressTypeAlias
	// AddressTypeCustom is a custom-domain address.
	AddressTypeCustom
	// AddressTypePremium is a paid-plan Proton domain address (for example
	// @pm.me).
	AddressTypePremium
	// AddressTypeExternal is an external (non-Proton) address.
	AddressTypeExternal
)
