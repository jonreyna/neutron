package api

// AuthTwoFAResponse is the response body for POST /auth/v4/2fa.
type AuthTwoFAResponse struct {
	// Scope is the updated space-delimited scope string after 2FA succeeds.
	Scope string `json:"Scope"`
}
