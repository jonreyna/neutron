package api

// AuthInfoRequest is the request body for POST /auth/v4/info.
type AuthInfoRequest struct {
	// Username is the Proton username or email address.
	Username string `json:"Username"`
}
