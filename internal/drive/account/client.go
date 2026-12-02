package account

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"sync"
	"time"

	"github.com/jonreyna/neutron/internal/drive/api"
	"github.com/jonreyna/neutron/internal/syncx"
)

// Client owns a live Proton [Session], manages concurrent-safe token
// rotation on HTTP 401 via [syncx.SingleFlight], and exposes a configured
// [*api.Client] for authenticated Drive and Core API requests. Client is
// safe for concurrent use.
type Client struct {
	// apiClient is the authenticated API client wired with
	// RefreshUnauthorized.
	apiClient *api.Client
	// refreshAPI is an unauthenticated sibling API client used solely for
	// POST /auth/v4/refresh so refresh requests never recurse on 401.
	refreshAPI *api.Client
	// refreshHook persists rotated sessions when non-nil.
	refreshHook RefreshHook
	// logger records completed past-tense session milestones.
	logger *slog.Logger

	// mu guards session.
	mu sync.RWMutex
	// session holds the latest UID, tokens, and salted key passphrase.
	session Session
	// refreshFlight deduplicates concurrent token refreshes for the same
	// expired access token.
	refreshFlight syncx.SingleFlight[string, Session]
}

const (
	// refreshResponseType is the OAuth response type expected by Proton's
	// /auth/v4/refresh endpoint.
	refreshResponseType = "token"
	// refreshGrantType is the OAuth grant type expected by Proton's
	// /auth/v4/refresh endpoint.
	refreshGrantType = "refresh_token"
	// refreshRedirectURI is the redirect URI expected by Proton's
	// /auth/v4/refresh endpoint.
	refreshRedirectURI = "https://protonmail.ch"
	// refreshStateBytes is the random byte length of the refresh state
	// nonce.
	refreshStateBytes = 16
	// refreshTimeout bounds an in-flight SingleFlight refresh detached from
	// any single caller's cancellation.
	refreshTimeout = 30 * time.Second
)

// NewClient constructs a [Client] from an authenticated session and
// optional cfg. A nil cfg uses production API defaults.
func NewClient(session Session, cfg *ClientConfig) (*Client, error) {

	if err := session.Validate(); err != nil {
		return nil, err
	}

	var c ClientConfig
	if cfg != nil {
		c = *cfg
	}

	logger := resolveLogger(c.Logger, c.API)

	client := &Client{
		refreshHook: c.RefreshHook,
		logger:      logger,
		session:     session.Clone(),
	}

	var apiCfg api.ClientConfig
	if c.API != nil {
		apiCfg = *c.API
	}

	if apiCfg.Logger == nil {
		apiCfg.Logger = logger
	}

	refreshCfg := apiCfg
	refreshCfg.Credentials = api.Credentials{UID: session.UID}
	refreshCfg.OnUnauthorized = nil
	client.refreshAPI = api.NewClient(&refreshCfg)

	apiCfg.Credentials = session.Credentials()
	apiCfg.OnUnauthorized = client.RefreshUnauthorized
	client.apiClient = api.NewClient(&apiCfg)

	return client, nil
}

// APIClient returns the authenticated [*api.Client] wired to refresh
// session tokens automatically on HTTP 401.
func (c *Client) APIClient() *api.Client { return c.apiClient }

// Session returns a deep copy of the current [Session].
func (c *Client) Session() Session {

	c.mu.RLock()
	out := c.session.Clone()
	c.mu.RUnlock()

	return out
}

// Unlock fetches the user and address records through [Client.APIClient]
// and unlocks the account's OpenPGP keyrings using the session's salted
// key passphrase.
func (c *Client) Unlock(ctx context.Context) (*Keyrings, error) {

	cur := c.Session()
	defer ClearSession(&cur)

	return unlockWithLogger(ctx, c.apiClient, cur.KeyPassphrase, c.logger)
}

// Refresh forces a token refresh for the current session, deduplicated
// through [syncx.SingleFlight].
func (c *Client) Refresh(ctx context.Context) (Session, error) {

	cur := c.Session()
	defer ClearSession(&cur)

	return c.refreshForToken(ctx, cur.AccessToken)
}

// RefreshUnauthorized is an [api.ClientConfig.OnUnauthorized] hook that
// collapses concurrent 401 responses for failedToken into a single
// POST /auth/v4/refresh request.
func (c *Client) RefreshUnauthorized(ctx context.Context, failedToken string) (api.Credentials, error) {

	if cur := c.Session(); cur.AccessToken != "" && cur.AccessToken != failedToken {
		creds := cur.Credentials()
		ClearSession(&cur)

		return creds, nil
	}

	updated, err := c.refreshForToken(ctx, failedToken)
	if err != nil {
		return api.Credentials{}, err
	}

	creds := updated.Credentials()
	ClearSession(&updated)

	return creds, nil
}

// refreshForToken runs at most one refresh for failedToken using
// SingleFlight and detaches the leader's HTTP call from any single caller's
// context cancellation so sibling callers still succeed.
func (c *Client) refreshForToken(ctx context.Context, failedToken string) (Session, error) {

	updated, err := c.refreshFlight.DoContext(ctx, failedToken, func() (Session, error) {

		refreshCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), refreshTimeout)
		defer cancel()

		return c.refreshIfMatching(refreshCtx, failedToken)
	})
	if err != nil {
		return Session{}, fmt.Errorf("refresh session: %w", err)
	}

	return updated.Clone(), nil
}

// refreshIfMatching double-checks that the session still holds failedToken,
// executes POST /auth/v4/refresh, updates the live session and API client
// credentials, and invokes RefreshHook if configured.
func (c *Client) refreshIfMatching(ctx context.Context, failedToken string) (Session, error) {

	cur := c.Session()
	defer ClearSession(&cur)

	if cur.AccessToken != "" && cur.AccessToken != failedToken {
		return cur.Clone(), nil
	}

	state, err := randomHexToken(refreshStateBytes)
	if err != nil {
		return Session{}, fmt.Errorf("generate refresh state: %w", err)
	}

	c.refreshAPI.SetCredentials(api.Credentials{UID: cur.UID})

	resp, err := c.refreshAPI.AuthRefresh(ctx, &api.AuthRefreshRequest{
		UID:          cur.UID,
		RefreshToken: cur.RefreshToken,
		ResponseType: refreshResponseType,
		GrantType:    refreshGrantType,
		RedirectURI:  refreshRedirectURI,
		State:        state,
	})
	if err != nil {
		return Session{}, wrapRefreshError(err)
	}

	updated := cur.Clone()
	if resp.UID != "" {
		updated.UID = resp.UID
	}

	updated.AccessToken = resp.AccessToken
	updated.RefreshToken = resp.RefreshToken

	c.mu.Lock()
	c.session = updated.Clone()
	c.mu.Unlock()

	c.apiClient.SetCredentials(updated.Credentials())
	c.logger.InfoContext(ctx, "refreshed proton session", slog.String(logKeyUID, updated.UID))

	if c.refreshHook != nil {
		if err := c.refreshHook(ctx, updated.Clone()); err != nil {
			return Session{}, fmt.Errorf("run refresh hook: %w", err)
		}
	}

	return updated, nil
}

// randomHexToken returns a lowercase hex string from n crypto/rand bytes.
func randomHexToken(n int) (string, error) {

	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("read random bytes: %w", err)
	}

	return hex.EncodeToString(buf), nil
}

// wrapRefreshError maps invalid/expired refresh token API errors to
// [ErrSessionExpired].
func wrapRefreshError(err error) error {

	if apiErr, ok := errors.AsType[*api.Error](err); ok {
		if apiErr.Code == api.CodeRefreshTokenInvalid ||
			apiErr.Status == http.StatusBadRequest ||
			apiErr.Status == http.StatusUnprocessableEntity {
			return fmt.Errorf("%w: %w", ErrSessionExpired, err)
		}
	}

	return fmt.Errorf("refresh session: %w", err)
}
