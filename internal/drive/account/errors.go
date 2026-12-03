package account

import "errors"

// ErrInvalidSession reports a [Session] missing required UID, token, or
// key passphrase fields.
var ErrInvalidSession = errors.New("invalid session")

// ErrWrongCredentials reports an invalid username or login password
// rejected during SRP authentication.
var ErrWrongCredentials = errors.New("wrong credentials")

// ErrWrongTwoFactorCode reports an invalid TOTP 2FA code rejected by
// /auth/v4/2fa.
var ErrWrongTwoFactorCode = errors.New("wrong two factor code")

// ErrWrongMailboxPassword reports a mailbox or login password that failed
// to unlock the user's OpenPGP private keys.
var ErrWrongMailboxPassword = errors.New("wrong mailbox password")

// ErrTwoFactorRequired reports an account requiring 2FA when no TOTP prompt
// callback was supplied or only unsupported 2FA methods are enabled.
var ErrTwoFactorRequired = errors.New("two factor required")

// ErrMailboxPasswordRequired reports a two-password account when no mailbox
// password prompt callback was supplied.
var ErrMailboxPasswordRequired = errors.New("mailbox password required")

// ErrNoKeysUnlocked reports that no usable user or address OpenPGP keys
// could be unlocked for the account.
var ErrNoKeysUnlocked = errors.New("no keys unlocked")

// ErrSessionExpired reports a refresh token rejected by /auth/v4/refresh,
// requiring the user to log in again.
var ErrSessionExpired = errors.New("session expired")

// ErrBrowserSignInTimedOut reports that nobody finished signing in on
// Proton's account page before [LoginBrowserInput.Timeout] ran out.
var ErrBrowserSignInTimedOut = errors.New("browser sign in timed out")

// ErrForkPayload reports a fork payload from Proton's account page that
// doesn't decrypt with this client's key or holds no key passphrase.
var ErrForkPayload = errors.New("fork payload")
