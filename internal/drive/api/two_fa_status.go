package api

// TwoFAStatus is the bitmask of two-factor authentication methods enabled on
// a Proton account.
type TwoFAStatus int

const (
	// TwoFAStatusTOTP indicates TOTP authenticator app 2FA is enabled.
	TwoFAStatusTOTP TwoFAStatus = 1 << iota
	// TwoFAStatusFIDO2 indicates FIDO2 security key 2FA is enabled.
	TwoFAStatusFIDO2
)

// HasTOTP reports whether TOTP 2FA is enabled on the account.
func (s TwoFAStatus) HasTOTP() bool { return s&TwoFAStatusTOTP != 0 }

// HasFIDO2 reports whether FIDO2 security key 2FA is enabled on the account.
func (s TwoFAStatus) HasFIDO2() bool { return s&TwoFAStatusFIDO2 != 0 }
