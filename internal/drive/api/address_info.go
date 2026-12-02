package api

// AddressInfo describes one email address returned by GET /core/v4/addresses.
type AddressInfo struct {
	// ID is Proton's unique address identifier.
	ID string `json:"ID"`
	// Email is the address's email string.
	Email string `json:"Email"`
	// Send reports whether the address can send mail or sign Drive items.
	Send ProtonBool `json:"Send"`
	// Receive reports whether the address can receive mail.
	Receive ProtonBool `json:"Receive"`
	// Status reports whether the address is enabled, disabled, or deleting.
	Status AddressStatus `json:"Status"`
	// Type identifies the address category.
	Type AddressType `json:"Type"`
	// Order sets the user's preferred ordering, lowest first.
	Order int `json:"Order"`
	// DisplayName is the address's display name.
	DisplayName string `json:"DisplayName"`
	// Keys holds the OpenPGP keys belonging to this address.
	Keys []AccountKeyInfo `json:"Keys"`
}
