package account_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jonreyna/neutron/internal/drive/account"
	"github.com/jonreyna/neutron/internal/drive/api"
	"github.com/jonreyna/neutron/internal/drive/drivetest"
	"github.com/jonreyna/neutron/internal/pgp"
	"github.com/jonreyna/neutron/internal/pgp/packet"
	"github.com/jonreyna/neutron/internal/srp"
	"github.com/jonreyna/neutron/internal/testutil"
)

const (
	// testUserEmail is the throwaway username used across offline tests.
	testUserEmail = "throwaway@proton.me"
	// testLoginPassword is the throwaway SRP login password for tests.
	testLoginPassword = "correct-horse-login-pass"
	// testMailboxPassword is the throwaway second password for tests.
	testMailboxPassword = "correct-mailbox-second-pass"
	// testTOTPCode is the throwaway 6-digit TOTP code for tests.
	testTOTPCode = "482913"
	// logKeySession is the slog attribute key used in redaction checks.
	logKeySession = "session"
)

// errDiskFull is a synthetic RefreshHook error for failure tests.
var errDiskFull = errors.New("disk full")

// TestLogin verifies SRP login, TOTP 2FA, two-password mode, migrated and
// legacy address keys, and typed error returns for invalid inputs.
func TestLogin(t *testing.T) {

	t.Parallel()

	cases := []struct {
		name        string
		accountCfg  drivetest.AccountConfig
		loginPass   string
		totp        func(context.Context) (string, error)
		mailboxPass func(context.Context) ([]byte, error)
		wantErr     error
		wantAPIStat int
	}{
		{
			name: "one-password migrated address key",
			accountCfg: drivetest.AccountConfig{
				Username:    testUserEmail,
				Password:    testLoginPassword,
				RequireAuth: true,
			},
			loginPass: testLoginPassword,
		},
		{
			name: "one-password legacy address key",
			accountCfg: drivetest.AccountConfig{
				Username:         testUserEmail,
				Password:         testLoginPassword,
				RequireAuth:      true,
				LegacyAddressKey: true,
			},
			loginPass: testLoginPassword,
		},
		{
			name: "one-password with TOTP 2FA",
			accountCfg: drivetest.AccountConfig{
				Username:    testUserEmail,
				Password:    testLoginPassword,
				TOTPCode:    testTOTPCode,
				RequireAuth: true,
			},
			loginPass: testLoginPassword,
			totp:      staticTOTP(" " + testTOTPCode + " "),
		},
		{
			name: "two-password mode",
			accountCfg: drivetest.AccountConfig{
				Username:        testUserEmail,
				Password:        testLoginPassword,
				MailboxPassword: testMailboxPassword,
				RequireAuth:     true,
			},
			loginPass:   testLoginPassword,
			mailboxPass: staticPassword(testMailboxPassword),
		},
		{
			name: "two-password mode with TOTP and unreadable secondary keys",
			accountCfg: drivetest.AccountConfig{
				Username:             testUserEmail,
				Password:             testLoginPassword,
				MailboxPassword:      testMailboxPassword,
				TOTPCode:             testTOTPCode,
				RequireAuth:          true,
				IncludeUnreadableKey: true,
			},
			loginPass:   testLoginPassword,
			totp:        staticTOTP(testTOTPCode),
			mailboxPass: staticPassword(testMailboxPassword),
		},
		{
			name: "wrong login password returns ErrWrongCredentials",
			accountCfg: drivetest.AccountConfig{
				Username: testUserEmail,
				Password: testLoginPassword,
			},
			loginPass: "wrong-login-password",
			wantErr:   account.ErrWrongCredentials,
		},
		{
			name: "wrong TOTP code returns ErrWrongTwoFactorCode",
			accountCfg: drivetest.AccountConfig{
				Username:    testUserEmail,
				Password:    testLoginPassword,
				TOTPCode:    testTOTPCode,
				RequireAuth: true,
			},
			loginPass: testLoginPassword,
			totp:      staticTOTP("000000"),
			wantErr:   account.ErrWrongTwoFactorCode,
		},
		{
			name: "TOTP required without callback returns ErrTwoFactorRequired",
			accountCfg: drivetest.AccountConfig{
				Username: testUserEmail,
				Password: testLoginPassword,
				TOTPCode: testTOTPCode,
			},
			loginPass: testLoginPassword,
			wantErr:   account.ErrTwoFactorRequired,
		},
		{
			name: "FIDO2-only account returns ErrTwoFactorRequired",
			accountCfg: drivetest.AccountConfig{
				Username:    testUserEmail,
				Password:    testLoginPassword,
				TwoFAStatus: api.TwoFAStatusFIDO2,
			},
			loginPass: testLoginPassword,
			totp:      staticTOTP(testTOTPCode),
			wantErr:   account.ErrTwoFactorRequired,
		},
		{
			name: "two-password mode without mailbox callback returns ErrMailboxPasswordRequired",
			accountCfg: drivetest.AccountConfig{
				Username:        testUserEmail,
				Password:        testLoginPassword,
				MailboxPassword: testMailboxPassword,
			},
			loginPass: testLoginPassword,
			wantErr:   account.ErrMailboxPasswordRequired,
		},
		{
			name: "wrong mailbox password returns ErrWrongMailboxPassword",
			accountCfg: drivetest.AccountConfig{
				Username:        testUserEmail,
				Password:        testLoginPassword,
				MailboxPassword: testMailboxPassword,
				RequireAuth:     true,
			},
			loginPass:   testLoginPassword,
			mailboxPass: staticPassword("wrong-mailbox-password"),
			wantErr:     account.ErrWrongMailboxPassword,
		},
		{
			name: "tampered server proof rejected",
			accountCfg: drivetest.AccountConfig{
				Username:          testUserEmail,
				Password:          testLoginPassword,
				TamperServerProof: true,
			},
			loginPass: testLoginPassword,
			wantErr:   srp.ErrServerProofMismatch,
		},
		{
			name: "closed key-salt window fails login",
			accountCfg: drivetest.AccountConfig{
				Username:           testUserEmail,
				Password:           testLoginPassword,
				DisableSaltsWindow: true,
			},
			loginPass:   testLoginPassword,
			wantAPIStat: 403,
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

			sess, err := account.Login(t.Context(), account.LoginInput{
				Username:        testUserEmail,
				Password:        staticPassword(tc.loginPass),
				TOTP:            tc.totp,
				MailboxPassword: tc.mailboxPass,
				ClientConfig: &api.ClientConfig{
					BaseURL: srv.URL(),
				},
			})

			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("Login err = %v, want %v", err, tc.wantErr)
				}

				if errors.Is(tc.wantErr, account.ErrWrongMailboxPassword) && !errors.Is(err, pgp.ErrBadPassphrase) {
					t.Fatalf("wrong mailbox password error %v should also wrap pgp.ErrBadPassphrase", err)
				}

				return
			}

			if tc.wantAPIStat != 0 {
				var apiErr *api.Error
				if !errors.As(err, &apiErr) || apiErr.Status != tc.wantAPIStat {
					t.Fatalf("Login err = %v, want API status %d", err, tc.wantAPIStat)
				}

				return
			}

			if err != nil {
				t.Fatalf("Login unexpected error: %v", err)
			}

			if err := sess.Validate(); err != nil {
				t.Fatalf("Session.Validate: %v", err)
			}
		})
	}
}

// TestSessionJSONAndUnlock verifies that a persisted Session JSON unlocks
// user and address keyrings after Proton's post-login key-salt window has
// closed, and that the unlocked address key signs and encrypts cleanly.
func TestSessionJSONAndUnlock(t *testing.T) {

	t.Parallel()

	srv := drivetest.New(nil)
	t.Cleanup(srv.Close)

	acctCfg := &drivetest.AccountConfig{
		Username:        testUserEmail,
		Password:        testLoginPassword,
		MailboxPassword: testMailboxPassword,
		RequireAuth:     true,
	}
	if err := srv.ConfigureAccount(acctCfg); err != nil {
		t.Fatalf("ConfigureAccount: %v", err)
	}

	sess, err := account.Login(t.Context(), account.LoginInput{
		Username:        testUserEmail,
		Password:        staticPassword(testLoginPassword),
		MailboxPassword: staticPassword(testMailboxPassword),
		ClientConfig:    &api.ClientConfig{BaseURL: srv.URL()},
	})
	if err != nil {
		t.Fatalf("Login: %v", err)
	}

	// Simulate reopening neutron hours later after /core/v4/keys/salts closes.
	srv.CloseSaltsWindow()

	//nolint:gosec // G117: Session is explicitly serialized to JSON for 0600 disk storage
	encoded, err := json.Marshal(sess)
	if err != nil {
		t.Fatalf("json.Marshal(session): %v", err)
	}

	var restored account.Session
	if err = json.Unmarshal(encoded, &restored); err != nil {
		t.Fatalf("json.Unmarshal(session): %v", err)
	}

	acct, err := account.NewClient(restored, &account.ClientConfig{
		API: &api.ClientConfig{BaseURL: srv.URL()},
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}

	keyrings, err := acct.Unlock(t.Context())
	if err != nil {
		t.Fatalf("Unlock after salts window closed: %v", err)
	}

	primary, err := keyrings.PrimaryAddress()
	if err != nil {
		t.Fatalf("PrimaryAddress: %v", err)
	}

	if primary.Email != testUserEmail {
		t.Fatalf("primary.Email = %q, want %q", primary.Email, testUserEmail)
	}

	if _, ok := keyrings.AddressByID(primary.ID); !ok {
		t.Fatalf("AddressByID(%q) = false, want true", primary.ID)
	}

	if _, ok := keyrings.AddressByEmail(strings.ToUpper(testUserEmail)); !ok {
		t.Fatal("AddressByEmail(upper) = false, want true")
	}

	now := time.Now().UTC().Truncate(time.Second)
	payload := []byte("neutron drive round trip")
	sig, err := pgp.SignDetached(primary.Keyring.Keys[0], payload, packet.SignatureBinary, now)
	if err != nil {
		t.Fatalf("SignDetached with unlocked address key: %v", err)
	}

	if err = pgp.VerifyDetached(primary.Keyring, payload, sig); err != nil {
		t.Fatalf("VerifyDetached with unlocked address key: %v", err)
	}

	ciphertext, err := pgp.Encrypt(rand.Reader, payload, &pgp.Encryption{
		Recipients: []*pgp.Key{primary.Keyring.Keys[0].Public()},
		Time:       now,
	})
	if err != nil {
		t.Fatalf("Encrypt to unlocked address key: %v", err)
	}

	decrypted, err := pgp.Decrypt(ciphertext, &pgp.Decryption{Keys: primary.Keyring})
	if err != nil {
		t.Fatalf("Decrypt with unlocked address key: %v", err)
	}

	if !bytes.Equal(decrypted.Literal.Data, payload) {
		t.Fatalf("decrypted = %q, want %q", decrypted.Literal.Data, payload)
	}

	account.ClearSession(&restored)
	if err = restored.Validate(); !errors.Is(err, account.ErrInvalidSession) {
		t.Fatalf("cleared Session.Validate = %v, want ErrInvalidSession", err)
	}
}

// TestConcurrentUnauthorizedRefresh verifies that 32 concurrent HTTP 401
// responses collapse into a single POST /auth/v4/refresh request, invoke
// RefreshHook once, and allow all 32 callers to retry and succeed without
// leaking goroutines.
//
//nolint:paralleltest // CheckGoroutines inspects the process-wide goroutine count
func TestConcurrentUnauthorizedRefresh(t *testing.T) {

	testutil.CheckGoroutines(t)

	srv := drivetest.New(nil)
	t.Cleanup(srv.Close)

	acctCfg := &drivetest.AccountConfig{
		Username:     testUserEmail,
		Password:     testLoginPassword,
		RequireAuth:  true,
		RefreshDelay: 25 * time.Millisecond,
	}
	if err := srv.ConfigureAccount(acctCfg); err != nil {
		t.Fatalf("ConfigureAccount: %v", err)
	}

	initial, err := account.Login(t.Context(), account.LoginInput{
		Username:     testUserEmail,
		Password:     staticPassword(testLoginPassword),
		ClientConfig: &api.ClientConfig{BaseURL: srv.URL()},
	})
	if err != nil {
		t.Fatalf("Login: %v", err)
	}

	var (
		hookCalls atomic.Int32
		hookMu    sync.Mutex
		hookSess  account.Session
	)

	acct, err := account.NewClient(initial, &account.ClientConfig{
		API: &api.ClientConfig{
			BaseURL: srv.URL(),
			Gate:    api.NewGateDefault(api.GateConfig{APICap: 64}),
		},
		RefreshHook: func(_ context.Context, updated account.Session) error {

			hookCalls.Add(1)
			hookMu.Lock()
			hookSess = updated.Clone()
			hookMu.Unlock()

			return nil
		},
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}

	// Expire the access token so every concurrent request receives HTTP 401.
	srv.ExpireAccessTokens()

	const workers = 32

	start := make(chan struct{})
	errs := make(chan error, workers)

	var wg sync.WaitGroup
	for range workers {
		wg.Go(func() {

			<-start
			_, reqErr := acct.APIClient().User(t.Context())
			errs <- reqErr
		})
	}

	close(start)
	wg.Wait()
	close(errs)

	for reqErr := range errs {
		if reqErr != nil {
			t.Fatalf("concurrent request failed after 401 refresh: %v", reqErr)
		}
	}

	if got := srv.RefreshCount(); got != 1 {
		t.Fatalf("server RefreshCount = %d, want 1", got)
	}

	if got := hookCalls.Load(); got != 1 {
		t.Fatalf("RefreshHook calls = %d, want 1", got)
	}

	rotated := acct.Session()
	if rotated.AccessToken == initial.AccessToken {
		t.Fatal("AccessToken did not rotate")
	}

	if rotated.RefreshToken == initial.RefreshToken {
		t.Fatal("RefreshToken did not rotate")
	}

	hookMu.Lock()
	defer hookMu.Unlock()

	if hookSess.AccessToken != rotated.AccessToken || hookSess.RefreshToken != rotated.RefreshToken {
		t.Fatal("RefreshHook did not receive the rotated tokens")
	}
}

// TestRefreshFailures verifies ErrSessionExpired on a revoked refresh token
// and error propagation from RefreshHook.
func TestRefreshFailures(t *testing.T) {

	t.Parallel()

	cases := []struct {
		name    string
		revoke  bool
		hookErr error
		wantErr error
	}{
		{
			name:    "revoked refresh token returns ErrSessionExpired",
			revoke:  true,
			wantErr: account.ErrSessionExpired,
		},
		{
			name:    "refresh hook error propagates while keeping rotated tokens",
			hookErr: errDiskFull,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {

			t.Parallel()

			srv := drivetest.New(nil)
			t.Cleanup(srv.Close)

			acctCfg := &drivetest.AccountConfig{
				Username:    testUserEmail,
				Password:    testLoginPassword,
				RequireAuth: true,
			}
			if err := srv.ConfigureAccount(acctCfg); err != nil {
				t.Fatalf("ConfigureAccount: %v", err)
			}

			sess, err := account.Login(t.Context(), account.LoginInput{
				Username:     testUserEmail,
				Password:     staticPassword(testLoginPassword),
				ClientConfig: &api.ClientConfig{BaseURL: srv.URL()},
			})
			if err != nil {
				t.Fatalf("Login: %v", err)
			}

			acct, err := account.NewClient(sess, &account.ClientConfig{
				API: &api.ClientConfig{BaseURL: srv.URL()},
				RefreshHook: func(_ context.Context, _ account.Session) error {
					return tc.hookErr
				},
			})
			if err != nil {
				t.Fatalf("NewClient: %v", err)
			}

			if tc.revoke {
				srv.RevokeRefreshTokens()
			}

			_, err = acct.Refresh(t.Context())
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("Refresh err = %v, want %v", err, tc.wantErr)
				}

				return
			}

			if !errors.Is(err, tc.hookErr) {
				t.Fatalf("Refresh err = %v, want %v", err, tc.hookErr)
			}

			if acct.Session().RefreshToken == sess.RefreshToken {
				t.Fatal("RefreshToken should remain rotated in memory even if RefreshHook fails")
			}
		})
	}
}

// TestNoSecretsInLogs scans all structured debug logs produced during
// Login, Unlock, Refresh, and Session logging to confirm passwords, TOTP
// codes, bearer tokens, refresh tokens, and key passphrases never appear.
func TestNoSecretsInLogs(t *testing.T) {

	t.Parallel()

	srv := drivetest.New(nil)
	t.Cleanup(srv.Close)

	acctCfg := &drivetest.AccountConfig{
		Username:        testUserEmail,
		Password:        testLoginPassword,
		MailboxPassword: testMailboxPassword,
		TOTPCode:        testTOTPCode,
		RequireAuth:     true,
	}
	if err := srv.ConfigureAccount(acctCfg); err != nil {
		t.Fatalf("ConfigureAccount: %v", err)
	}

	var logBuf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelDebug}))

	sess, err := account.Login(t.Context(), account.LoginInput{
		Username:        testUserEmail,
		Password:        staticPassword(testLoginPassword),
		TOTP:            staticTOTP(testTOTPCode),
		MailboxPassword: staticPassword(testMailboxPassword),
		ClientConfig:    &api.ClientConfig{BaseURL: srv.URL()},
		Logger:          logger,
	})
	if err != nil {
		t.Fatalf("Login: %v", err)
	}

	acct, err := account.NewClient(sess, &account.ClientConfig{
		API:    &api.ClientConfig{BaseURL: srv.URL()},
		Logger: logger,
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}

	if _, err = acct.Unlock(t.Context()); err != nil {
		t.Fatalf("Unlock: %v", err)
	}

	rotated, err := acct.Refresh(t.Context())
	if err != nil {
		t.Fatalf("Refresh: %v", err)
	}

	// Ensure Session's slog.LogValuer also redacts secrets.
	logger.InfoContext(t.Context(), "checked session redaction", slog.Any(logKeySession, rotated))

	logs := logBuf.String()
	secrets := []string{
		testLoginPassword,
		testMailboxPassword,
		testTOTPCode,
		sess.AccessToken,
		sess.RefreshToken,
		rotated.AccessToken,
		rotated.RefreshToken,
		string(sess.KeyPassphrase),
		base64.StdEncoding.EncodeToString(sess.KeyPassphrase),
	}

	for _, secret := range secrets {
		if secret != "" && strings.Contains(logs, secret) {
			t.Fatalf("secret %q leaked into logs:\n%s", secret, logs)
		}
	}

	if !strings.Contains(logs, "authenticated proton account") {
		t.Fatalf("expected past-tense login log in:\n%s", logs)
	}

	if !strings.Contains(logs, "refreshed proton session") {
		t.Fatalf("expected past-tense refresh log in:\n%s", logs)
	}
}

// staticPassword returns a prompt callback yielding a fresh copy of pass.
func staticPassword(pass string) func(context.Context) ([]byte, error) {
	return func(context.Context) ([]byte, error) {
		return []byte(pass), nil
	}
}

// staticTOTP returns a prompt callback yielding code.
func staticTOTP(code string) func(context.Context) (string, error) {
	return func(context.Context) (string, error) {
		return code, nil
	}
}
