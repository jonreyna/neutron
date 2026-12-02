package account

import (
	"log/slog"

	"github.com/jonreyna/neutron/internal/drive/api"
)

// ClientConfig configures an authenticated account [Client]. Zero fields
// use defaults suitable for Proton's production API.
type ClientConfig struct {
	// API optionally configures the underlying API client (base URL, HTTP
	// client, gate, app version, retry caps). Credentials and
	// OnUnauthorized are managed by [Client].
	API *api.ClientConfig
	// RefreshHook is invoked whenever session tokens rotate via
	// POST /auth/v4/refresh.
	RefreshHook RefreshHook
	// Logger receives past-tense account logs when non-nil. Never logs
	// secrets.
	Logger *slog.Logger
}
