package account_test

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/jonreyna/neutron/internal/drive/account"
	"github.com/jonreyna/neutron/internal/drive/api"
	"github.com/jonreyna/neutron/internal/drive/drivetest"
)

// errNoBrowser is a synthetic ShowURL failure.
var errNoBrowser = errors.New("no browser")

// errNoPayload reports a sign-in URL without a fork payload.
var errNoPayload = errors.New("no payload")

// TestLoginBrowser checks signing in through the account page against the
// fake server: the sign-in URL, the session it returns, and its failures.
func TestLoginBrowser(t *testing.T) {

	t.Parallel()

	cases := []struct {
		name       string
		accountCfg drivetest.AccountConfig
		// approve plays the user in the browser; nil never signs in.
		approve func(srv *drivetest.Server, signInURL string) error
		showErr error
		wantErr error
	}{
		{
			name:       "one password",
			accountCfg: drivetest.AccountConfig{Username: testUserEmail, Password: testLoginPassword, RequireAuth: true},
			approve:    (*drivetest.Server).ApproveSignIn,
		},
		{
			name: "two passwords, two factor and a legacy address key",
			accountCfg: drivetest.AccountConfig{
				Username:         testUserEmail,
				Password:         testLoginPassword,
				MailboxPassword:  testMailboxPassword,
				TOTPCode:         testTOTPCode,
				LegacyAddressKey: true,
				RequireAuth:      true,
			},
			approve: (*drivetest.Server).ApproveSignIn,
		},
		{
			name:       "nobody signs in",
			accountCfg: drivetest.AccountConfig{Username: testUserEmail, Password: testLoginPassword},
			wantErr:    account.ErrBrowserSignInTimedOut,
		},
		{
			name:       "a payload sealed with another key",
			accountCfg: drivetest.AccountConfig{Username: testUserEmail, Password: testLoginPassword},
			approve:    approveWithWrongKey,
			wantErr:    account.ErrForkPayload,
		},
		{
			name:       "the URL can't be shown",
			accountCfg: drivetest.AccountConfig{Username: testUserEmail, Password: testLoginPassword},
			showErr:    errNoBrowser,
			wantErr:    errNoBrowser,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {

			t.Parallel()

			srv := drivetest.New(nil)
			t.Cleanup(srv.Close)

			cfg := tc.accountCfg
			if err := srv.ConfigureAccount(&cfg); err != nil {
				t.Fatalf("ConfigureAccount: %v", err)
			}

			var shown string
			sess, err := account.LoginBrowser(t.Context(), account.LoginBrowserInput{
				ShowURL: func(_ context.Context, signInURL string) error {
					shown = signInURL
					if tc.showErr != nil {
						return tc.showErr
					}

					if tc.approve == nil {
						return nil
					}

					return tc.approve(srv, signInURL)
				},
				PollInterval: time.Millisecond,
				Timeout:      50 * time.Millisecond,
				ClientConfig: &api.ClientConfig{BaseURL: srv.URL()},
			})

			const wantPrefix = "https://account.proton.me/desktop/login?app=drive&pv=3#payload=0%3A"
			if !strings.HasPrefix(shown, wantPrefix) || !strings.HasSuffix(shown, "%3Aexternal-drive") {
				t.Errorf("sign-in URL = %q, want %s...%%3Aexternal-drive", shown, wantPrefix)
			}

			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("LoginBrowser err = %v, want %v", err, tc.wantErr)
				}

				return
			}

			if err != nil {
				t.Fatalf("LoginBrowser: %v", err)
			}

			if err = sess.Validate(); err != nil {
				t.Fatalf("Session.Validate: %v", err)
			}

			kr, err := account.Unlock(t.Context(), api.NewClient(&api.ClientConfig{
				BaseURL:     srv.URL(),
				Credentials: sess.Credentials(),
			}), sess.KeyPassphrase)
			if err != nil {
				t.Fatalf("Unlock with the forked session: %v", err)
			}

			if len(kr.Addresses) != 1 {
				t.Errorf("unlocked %d addresses, want 1", len(kr.Addresses))
			}
		})
	}
}

// approveWithWrongKey approves the fork in signInURL with a key other
// than the one the URL carries.
func approveWithWrongKey(srv *drivetest.Server, signInURL string) error {

	_, payload, found := strings.Cut(signInURL, "#payload=0%3A")
	if !found {
		return fmt.Errorf("%w: %q", errNoPayload, signInURL)
	}

	userCode, _, found := strings.Cut(payload, "%3A")
	if !found {
		return fmt.Errorf("%w: %q", errNoPayload, signInURL)
	}

	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return fmt.Errorf("generate key: %w", err)
	}

	if err := srv.ApproveFork(userCode, key); err != nil {
		return fmt.Errorf("approve fork: %w", err)
	}

	return nil
}
