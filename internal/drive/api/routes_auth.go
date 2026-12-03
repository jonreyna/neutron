package api

import (
	"context"
	"net/http"
	"net/url"
)

// AuthInfo initiates an SRP-6a login challenge via POST /auth/v4/info.
func (c *Client) AuthInfo(ctx context.Context, username string) (AuthInfoResponse, error) {

	var resp AuthInfoResponse
	err := c.DoJSON(ctx, http.MethodPost, "auth/v4/info", AuthInfoRequest{Username: username}, &resp)

	return resp, err
}

// Auth submits SRP-6a client proofs via POST /auth/v4 and returns the new
// session tokens and server proof.
func (c *Client) Auth(ctx context.Context, req *AuthRequest) (AuthResponse, error) {

	var resp AuthResponse
	err := c.DoJSON(ctx, http.MethodPost, "auth/v4", req, &resp)

	return resp, err
}

// AuthTwoFA submits a TOTP 2FA verification code via POST /auth/v4/2fa.
func (c *Client) AuthTwoFA(ctx context.Context, code string) (AuthTwoFAResponse, error) {

	var resp AuthTwoFAResponse
	err := c.DoJSON(ctx, http.MethodPost, "auth/v4/2fa", AuthTwoFARequest{TwoFactorCode: code}, &resp)

	return resp, err
}

// AuthRefresh exchanges a rotating refresh token for fresh session tokens
// via POST /auth/v4/refresh.
func (c *Client) AuthRefresh(ctx context.Context, req *AuthRefreshRequest) (AuthRefreshResponse, error) {

	var resp AuthRefreshResponse
	err := c.DoJSON(ctx, http.MethodPost, "auth/v4/refresh", req, &resp)

	return resp, err
}

// StartSessionFork starts signing in through a browser via
// GET /auth/v4/sessions/forks. It needs no session.
func (c *Client) StartSessionFork(ctx context.Context) (ForkStartResponse, error) {

	var resp ForkStartResponse
	err := c.DoJSON(ctx, http.MethodGet, "auth/v4/sessions/forks", nil, &resp)

	return resp, err
}

// ForkedSession fetches the child session of the fork named selector via
// GET /auth/v4/sessions/forks/{selector}. Proton answers 422 until the
// user has signed in on the account page, and serves the session once.
func (c *Client) ForkedSession(ctx context.Context, selector string) (ForkedSessionResponse, error) {

	var resp ForkedSessionResponse
	err := c.DoJSON(ctx, http.MethodGet, "auth/v4/sessions/forks/"+url.PathEscape(selector), nil, &resp)

	return resp, err
}

// KeySalts fetches per-key salts via GET /core/v4/keys/salts. Proton only
// permits this endpoint shortly after a password login.
func (c *Client) KeySalts(ctx context.Context) (KeySaltsResponse, error) {

	var resp KeySaltsResponse
	err := c.DoJSON(ctx, http.MethodGet, "core/v4/keys/salts", nil, &resp)

	return resp, err
}

// User fetches the authenticated user profile and account keys via
// GET /core/v4/users.
func (c *Client) User(ctx context.Context) (UserResponse, error) {

	var resp UserResponse
	err := c.DoJSON(ctx, http.MethodGet, "core/v4/users", nil, &resp)

	return resp, err
}

// Addresses fetches the authenticated user's email addresses and their
// OpenPGP keys via GET /core/v4/addresses.
func (c *Client) Addresses(ctx context.Context) (AddressesResponse, error) {

	var resp AddressesResponse
	err := c.DoJSON(ctx, http.MethodGet, "core/v4/addresses", nil, &resp)

	return resp, err
}
