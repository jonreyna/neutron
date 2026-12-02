package drivetest

import (
	"time"

	"github.com/jonreyna/neutron/internal/drive/api"
)

// AccountConfig configures the fake Proton account, SRP-6a verifier, 2FA
// policy, and throwaway OpenPGP user/address keys served by [Server].
type AccountConfig struct {
	// Username is the account username or email (defaults to
	// "test@proton.me").
	Username string
	// Password is the SRP login password (defaults to "test-password").
	Password string
	// MailboxPassword is the second password used to lock the user's
	// OpenPGP keys in two-password mode. When non-empty and different from
	// Password (or when TwoPassword is true), POST /auth/v4 reports
	// PasswordModeTwo.
	MailboxPassword string
	// TwoPassword forces two-password mode even when MailboxPassword
	// equals Password.
	TwoPassword bool
	// TOTPCode enables TOTP 2FA when non-empty and sets the expected code
	// accepted by POST /auth/v4/2fa.
	TOTPCode string
	// TwoFAStatus optionally overrides the 2FA bitmask returned by
	// /auth/v4/info and /auth/v4 (for example to simulate FIDO2-only).
	TwoFAStatus api.TwoFAStatus
	// RequireAuth makes /core/v4/* and /drive/* routes reject requests
	// without an active, non-expired session token using HTTP 401.
	RequireAuth bool
	// DisableSaltsWindow makes GET /core/v4/keys/salts fail with HTTP 403
	// to simulate a closed post-login key-salt window.
	DisableSaltsWindow bool
	// TamperServerProof flips a byte in ServerProof returned by /auth/v4
	// so tests can verify server-proof rejection.
	TamperServerProof bool
	// LegacyAddressKey locks the address key directly with the salted key
	// passphrase instead of using a migrated encrypted Token and Signature.
	LegacyAddressKey bool
	// IncludeUnreadableKey adds an inactive and a corrupt active key
	// alongside the valid user and address keys to test key skipping.
	IncludeUnreadableKey bool
	// RefreshDelay pauses POST /auth/v4/refresh for this duration so
	// concurrency tests can observe multiple 401 callers coalescing.
	RefreshDelay time.Duration
}
