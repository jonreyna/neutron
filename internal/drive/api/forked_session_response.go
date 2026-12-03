package api

// ForkedSessionResponse is the response body for
// GET /auth/v4/sessions/forks/{selector} once the user has signed in on
// Proton's account page: the child session, and the payload the page
// encrypted for this client.
type ForkedSessionResponse struct {
	// UID is the child session's identifier.
	UID string `json:"UID"`
	// AccessToken is the child session's bearer access token.
	AccessToken string `json:"AccessToken"`
	// RefreshToken is the child session's rotating refresh token.
	RefreshToken string `json:"RefreshToken"`
	// Payload is the base64 AES-256-GCM blob (nonce, ciphertext, tag)
	// that holds the salted key passphrase, encrypted with the key this
	// client put in the sign-in URL.
	Payload string `json:"Payload"`
	// UserID is the signed-in user's ID.
	UserID string `json:"UserID"`
}
