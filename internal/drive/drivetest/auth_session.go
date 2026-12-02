package drivetest

// authSession tracks one active session issued by the fake Proton auth
// handlers.
type authSession struct {
	// uid is the session identifier expected in x-pm-uid.
	uid string
	// accessToken is the active bearer token.
	accessToken string
	// refreshToken is the single-use rotating refresh token.
	refreshToken string
	// twoFAPending is true until POST /auth/v4/2fa succeeds.
	twoFAPending bool
	// accessExpired simulates an expired bearer token returning HTTP 401.
	accessExpired bool
	// refreshRevoked simulates an invalidated refresh token.
	refreshRevoked bool
	// saltsAllowed tracks whether GET /core/v4/keys/salts is still open.
	saltsAllowed bool
}
