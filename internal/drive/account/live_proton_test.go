//go:build live_proton

package account_test

import (
	"context"
	"encoding/json"
	"os"
	"testing"
	"time"

	"github.com/jonreyna/neutron/internal/drive/account"
	"github.com/jonreyna/neutron/internal/drive/api"
)

// TestLiveProtonLogin authenticates against Proton using throwaway account
// credentials from environment variables, round-trips the Session JSON,
// and unlocks the account's user and address OpenPGP keyrings.
func TestLiveProtonLogin(t *testing.T) {

	t.Parallel()

	username := os.Getenv("NEUTRON_TEST_USERNAME")
	password := os.Getenv("NEUTRON_TEST_PASSWORD")
	if username == "" || password == "" {
		t.Skip("set NEUTRON_TEST_USERNAME and NEUTRON_TEST_PASSWORD to run live Proton login")
	}

	var totpPrompt func(context.Context) (string, error)
	if totp := os.Getenv("NEUTRON_TEST_TOTP"); totp != "" {
		totpPrompt = func(context.Context) (string, error) {
			return totp, nil
		}
	}

	var mailboxPrompt func(context.Context) ([]byte, error)
	if mailboxPass := os.Getenv("NEUTRON_TEST_MAILBOX_PASSWORD"); mailboxPass != "" {
		mailboxPrompt = func(context.Context) ([]byte, error) {
			return []byte(mailboxPass), nil
		}
	}

	var apiCfg *api.ClientConfig
	if baseURL := os.Getenv("NEUTRON_TEST_API_URL"); baseURL != "" {
		apiCfg = &api.ClientConfig{BaseURL: baseURL}
	}

	sess, err := account.Login(t.Context(), account.LoginInput{
		Username:        username,
		Password:        func(context.Context) ([]byte, error) { return []byte(password), nil },
		TOTP:            totpPrompt,
		MailboxPassword: mailboxPrompt,
		ClientConfig:    apiCfg,
	})
	if err != nil {
		t.Fatalf("live Login: %v", err)
	}

	t.Cleanup(func() { account.ClearSession(&sess) })

	//nolint:gosec // G117: Session is explicitly serialized to JSON for 0600 disk storage
	raw, err := json.Marshal(sess)
	if err != nil {
		t.Fatalf("json.Marshal(session): %v", err)
	}

	t.Cleanup(func() { clear(raw) })

	var restored account.Session
	if err = json.Unmarshal(raw, &restored); err != nil {
		t.Fatalf("json.Unmarshal(session): %v", err)
	}

	t.Cleanup(func() { account.ClearSession(&restored) })

	acct, err := account.NewClient(restored, &account.ClientConfig{API: apiCfg})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}

	keyrings, err := acct.Unlock(t.Context())
	if err != nil {
		t.Fatalf("Unlock: %v", err)
	}

	if len(keyrings.User.Keys) == 0 {
		t.Fatal("unlocked user keyring is empty")
	}

	primary, err := keyrings.PrimaryAddress()
	if err != nil {
		t.Fatalf("PrimaryAddress: %v", err)
	}

	now := time.Now().UTC()
	if _, err = primary.Keyring.Keys[0].SigningKey(now); err != nil {
		t.Fatalf("primary address key has no usable signing key: %v", err)
	}

	if _, err = primary.Keyring.Keys[0].EncryptionKey(now); err != nil {
		t.Fatalf("primary address key has no usable encryption key: %v", err)
	}
}
