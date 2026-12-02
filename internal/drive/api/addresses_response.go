package api

// AddressesResponse is the response body for GET /core/v4/addresses.
type AddressesResponse struct {
	// Addresses lists all addresses configured on the account.
	Addresses []AddressInfo `json:"Addresses"`
}
