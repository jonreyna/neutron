package api

// AuthTwoFARequest is the request body for POST /auth/v4/2fa.
type AuthTwoFARequest struct {
	// TwoFactorCode is the 6-digit TOTP code entered by the user.
	TwoFactorCode string `json:"TwoFactorCode"`
}
