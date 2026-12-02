package account

import (
	"context"
	"log/slog"

	"github.com/jonreyna/neutron/internal/drive/api"
)

// LoginInput supplies the username, interactive credential prompts, and
// optional API client configuration for [Login].
type LoginInput struct {
	// Username is the Proton username or email address.
	Username string
	// Password prompts for the user's login password. Required.
	Password func(ctx context.Context) ([]byte, error)
	// TOTP prompts for a 6-digit authenticator code when TOTP 2FA is
	// enabled on the account.
	TOTP func(ctx context.Context) (string, error)
	// MailboxPassword prompts for the second password when the account uses
	// two-password mode.
	MailboxPassword func(ctx context.Context) ([]byte, error)
	// ClientConfig optionally configures the underlying API client (base
	// URL, HTTP client, gate, app version). A nil value uses production
	// defaults.
	ClientConfig *api.ClientConfig
	// Logger optionally records completed past-tense auth milestones. Never
	// logs credentials, tokens, or passphrases.
	Logger *slog.Logger
}
