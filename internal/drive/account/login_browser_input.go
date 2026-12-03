package account

import (
	"context"
	"io"
	"log/slog"
	"time"

	"github.com/jonreyna/neutron/internal/drive/api"
)

// LoginBrowserInput configures [LoginBrowser].
type LoginBrowserInput struct {
	// ShowURL shows the user the sign-in URL to open in a browser, on this
	// device or another. Required. It runs once, before polling starts.
	ShowURL func(ctx context.Context, signInURL string) error
	// AccountURL is the base URL of Proton's account page. Empty means
	// https://account.proton.me.
	AccountURL string
	// PollInterval is the wait between checks for the finished sign-in.
	// Zero means 5 seconds, as Proton's official CLI waits.
	PollInterval time.Duration
	// Timeout bounds the wait for the user to finish signing in. Zero
	// means 10 minutes, as Proton's official CLI waits.
	Timeout time.Duration
	// Rand supplies the key that encrypts the fork payload. Nil means
	// crypto/rand.
	Rand io.Reader
	// ClientConfig optionally configures the underlying API client (base
	// URL, HTTP client, gate, app version). A nil value uses production
	// defaults.
	ClientConfig *api.ClientConfig
	// Logger optionally records completed past-tense auth milestones. It
	// never logs tokens, keys or passphrases.
	Logger *slog.Logger
}
