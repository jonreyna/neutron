package api

// AuthRefreshRequest is the request body for POST /auth/v4/refresh.
type AuthRefreshRequest struct {
	// UID is the session identifier being refreshed.
	UID string `json:"UID"`
	// RefreshToken is the current single-use refresh token.
	RefreshToken string `json:"RefreshToken"`
	// ResponseType is always "token".
	ResponseType string `json:"ResponseType"`
	// GrantType is always "refresh_token".
	GrantType string `json:"GrantType"`
	// RedirectURI is the OAuth redirect URI expected by Proton's refresh
	// endpoint.
	RedirectURI string `json:"RedirectURI"`
	// State is a random per-request anti-CSRF token.
	State string `json:"State"`
}
