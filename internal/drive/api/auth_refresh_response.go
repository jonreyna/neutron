package api

// AuthRefreshResponse is the response body for POST /auth/v4/refresh.
type AuthRefreshResponse struct {
	// UID is the session identifier.
	UID string `json:"UID"`
	// AccessToken is the newly issued bearer access token.
	AccessToken string `json:"AccessToken"`
	// RefreshToken is the newly rotated refresh token.
	RefreshToken string `json:"RefreshToken"`
	// Scope is the space-delimited list of granted scopes.
	Scope string `json:"Scope"`
}
