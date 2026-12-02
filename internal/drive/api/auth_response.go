package api

// AuthResponse is the response body for POST /auth/v4.
type AuthResponse struct {
	// UserID is the authenticated Proton user identifier.
	UserID string `json:"UserID"`
	// UID is the session identifier sent in x-pm-uid.
	UID string `json:"UID"`
	// AccessToken is the bearer token for authenticated requests.
	AccessToken string `json:"AccessToken"`
	// RefreshToken is the rotating token used on POST /auth/v4/refresh.
	RefreshToken string `json:"RefreshToken"`
	// ServerProof is the base64-encoded 256-byte server SRP proof M2.
	ServerProof string `json:"ServerProof"`
	// Scope is the space-delimited list of granted token scopes.
	Scope string `json:"Scope"`
	// TwoFA reports which 2FA methods must still be completed.
	TwoFA AuthTwoFAInfo `json:"2FA"` //nolint:tagliatelle // Proton wire field is literally "2FA"
	// PasswordMode reports one-password (1) or two-password (2) mode.
	PasswordMode PasswordMode `json:"PasswordMode"`
}
