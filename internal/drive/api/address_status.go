package api

// AddressStatus reports whether a Proton address is disabled, enabled, or
// being deleted.
type AddressStatus int

const (
	// AddressStatusDisabled indicates a disabled address.
	AddressStatusDisabled AddressStatus = iota
	// AddressStatusEnabled indicates an active address.
	AddressStatusEnabled
	// AddressStatusDeleting indicates an address scheduled for deletion.
	AddressStatusDeleting
)
