package api

// ForkStartResponse is the response body for GET /auth/v4/sessions/forks,
// which starts a session fork: signing in through Proton's account page in
// a browser, which then hands a child session to this client.
type ForkStartResponse struct {
	// Selector names the fork when polling
	// GET /auth/v4/sessions/forks/{selector} for the child session.
	Selector string `json:"Selector"`
	// UserCode goes in the sign-in URL, so the account page knows which
	// fork to complete.
	UserCode string `json:"UserCode"`
}
