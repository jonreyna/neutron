package api

import (
	"context"
	"log/slog"
	"net/http"
)

// ClientConfig configures a Drive API [Client]. Zero fields use defaults
// suitable for talking to Proton's production endpoints.
type ClientConfig struct {
	// BaseURL is the Proton API base URL, without a trailing slash.
	// Defaults to [DefaultBaseURL].
	BaseURL string
	// HTTPClient performs the underlying HTTP round trips. Defaults to a
	// client with a 60-second request timeout.
	HTTPClient *http.Client
	// Gate paces API and storage requests. Defaults to [NewGateDefault].
	Gate GateInterface
	// AppVersion is sent in x-pm-appversion. Defaults to
	// [DefaultAppVersion].
	AppVersion string
	// Credentials supplies the initial x-pm-uid and bearer token.
	Credentials Credentials
	// OnUnauthorized is invoked at most once per request when the server
	// responds with HTTP 401, allowing the caller to refresh credentials
	// and retry. failedToken is the access token that was rejected.
	OnUnauthorized func(ctx context.Context, failedToken string) (Credentials, error)
	// MaxRateLimitRetries bounds consecutive retries on HTTP 429. Defaults
	// to 6.
	MaxRateLimitRetries int
	// MaxTransientRetries bounds consecutive retries on HTTP 5xx and
	// transport errors. Defaults to 3.
	MaxTransientRetries int
	// Logger receives structured past-tense request logs when non-nil.
	Logger *slog.Logger
}
