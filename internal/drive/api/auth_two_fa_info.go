package api

// AuthTwoFAInfo carries the 2FA status block returned by /auth/v4/info and
// /auth/v4.
type AuthTwoFAInfo struct {
	// Enabled is the bitmask of 2FA methods enabled on the account.
	Enabled TwoFAStatus `json:"Enabled"`
}
