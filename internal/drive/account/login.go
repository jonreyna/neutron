package account

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"strings"

	"github.com/jonreyna/neutron/internal/drive/api"
	"github.com/jonreyna/neutron/internal/srp"
)

// errMissingKeySalt reports that /core/v4/keys/salts did not return a salt
// entry for the user's primary key.
var errMissingKeySalt = errors.New("missing key salt")

// Login authenticates against Proton via SRP-6a, completes TOTP 2FA and
// two-password prompting when required, derives the salted key passphrase
// inside Proton's post-login key-salt window, and verifies that the user
// and address OpenPGP keyrings unlock cleanly.
func Login(ctx context.Context, in LoginInput) (Session, error) {

	username := strings.TrimSpace(in.Username)
	if username == "" {
		return Session{}, fmt.Errorf("%w: username is required", ErrWrongCredentials)
	}

	if in.Password == nil {
		return Session{}, fmt.Errorf("%w: password prompt is required", ErrWrongCredentials)
	}

	logger := resolveLogger(in.Logger, in.ClientConfig)
	client := newAuthClient(in.ClientConfig, logger)

	password, err := in.Password(ctx)
	if err != nil {
		return Session{}, fmt.Errorf("prompt password: %w", err)
	}

	defer clear(password)

	authResp, err := authenticateSRP(ctx, client, username, password)
	if err != nil {
		return Session{}, err
	}

	client.SetCredentials(api.Credentials{
		UID:         authResp.UID,
		AccessToken: authResp.AccessToken,
	})

	if twoFAErr := completeTwoFA(ctx, client, authResp.TwoFA.Enabled, in.TOTP); twoFAErr != nil {
		return Session{}, twoFAErr
	}

	saltedPass, err := finishKeyUnlock(ctx, client, authResp.PasswordMode, password, in.MailboxPassword, logger)
	if err != nil {
		return Session{}, err
	}

	logger.InfoContext(ctx, "authenticated proton account", slog.String(logKeyUID, authResp.UID))

	return Session{
		UID:           authResp.UID,
		AccessToken:   authResp.AccessToken,
		RefreshToken:  authResp.RefreshToken,
		KeyPassphrase: saltedPass,
	}, nil
}

// newAuthClient creates an unauthenticated API client for the login flow,
// preserving caller transport, gate, base URL, and app-version overrides.
func newAuthClient(baseCfg *api.ClientConfig, logger *slog.Logger) *api.Client {

	var cfg api.ClientConfig
	if baseCfg != nil {
		cfg = *baseCfg
	}

	cfg.Credentials = api.Credentials{}
	cfg.OnUnauthorized = nil
	if cfg.Logger == nil {
		cfg.Logger = logger
	}

	return api.NewClient(&cfg)
}

// resolveLogger returns logger, falling back to cfg.Logger and finally a
// discarding logger.
func resolveLogger(logger *slog.Logger, cfg *api.ClientConfig) *slog.Logger {

	if logger != nil {
		return logger
	}

	if cfg != nil && cfg.Logger != nil {
		return cfg.Logger
	}

	return slog.New(slog.DiscardHandler)
}

// authenticateSRP runs POST /auth/v4/info and POST /auth/v4 and verifies
// the server proof in constant time.
func authenticateSRP(
	ctx context.Context,
	client *api.Client,
	username string,
	password []byte,
) (api.AuthResponse, error) {

	info, err := client.AuthInfo(ctx, username)
	if err != nil {
		return api.AuthResponse{}, fmt.Errorf("fetch auth info: %w", err)
	}

	salt, err := base64.StdEncoding.DecodeString(info.Salt)
	if err != nil {
		return api.AuthResponse{}, fmt.Errorf("decode SRP salt: %w", err)
	}

	defer clear(salt)

	serverEph, err := base64.StdEncoding.DecodeString(info.ServerEphemeral)
	if err != nil {
		return api.AuthResponse{}, fmt.Errorf("decode server ephemeral: %w", err)
	}

	proofs, err := srp.Prove(&srp.Challenge{
		Version:         info.Version,
		Password:        password,
		Salt:            salt,
		SignedModulus:   []byte(info.Modulus),
		ServerEphemeral: serverEph,
	})
	if err != nil {
		return api.AuthResponse{}, fmt.Errorf("compute SRP proofs: %w", err)
	}

	resp, err := client.Auth(ctx, &api.AuthRequest{
		Username:        username,
		ClientEphemeral: base64.StdEncoding.EncodeToString(proofs.ClientEphemeral),
		ClientProof:     base64.StdEncoding.EncodeToString(proofs.ClientProof),
		SRPSession:      info.SRPSession,
	})
	if err != nil {
		if isWrongPasswordError(err) {
			return api.AuthResponse{}, fmt.Errorf("%w: %w", ErrWrongCredentials, err)
		}

		return api.AuthResponse{}, fmt.Errorf("submit SRP auth: %w", err)
	}

	serverProof, err := base64.StdEncoding.DecodeString(resp.ServerProof)
	if err != nil {
		return api.AuthResponse{}, fmt.Errorf("decode server proof: %w", err)
	}

	if err := proofs.VerifyServer(serverProof); err != nil {
		return api.AuthResponse{}, fmt.Errorf("verify server proof: %w", err)
	}

	return resp, nil
}

// completeTwoFA handles TOTP 2FA submission when enabled on the account.
func completeTwoFA(
	ctx context.Context,
	client *api.Client,
	status api.TwoFAStatus,
	prompt func(ctx context.Context) (string, error),
) error {

	if status == 0 {
		return nil
	}

	if !status.HasTOTP() {
		return fmt.Errorf("%w: account requires non-TOTP 2FA", ErrTwoFactorRequired)
	}

	if prompt == nil {
		return fmt.Errorf("%w: TOTP prompt callback is nil", ErrTwoFactorRequired)
	}

	code, err := prompt(ctx)
	if err != nil {
		return fmt.Errorf("prompt TOTP code: %w", err)
	}

	if _, err := client.AuthTwoFA(ctx, strings.TrimSpace(code)); err != nil {
		if isWrongPasswordError(err) {
			return fmt.Errorf("%w: %w", ErrWrongTwoFactorCode, err)
		}

		return fmt.Errorf("submit 2FA code: %w", err)
	}

	return nil
}

// finishKeyUnlock resolves the mailbox password, derives the salted key
// passphrase inside the key-salt window, and verifies that the user and
// address keyrings unlock.
func finishKeyUnlock(
	ctx context.Context,
	client *api.Client,
	mode api.PasswordMode,
	loginPassword []byte,
	promptMailbox func(ctx context.Context) ([]byte, error),
	logger *slog.Logger,
) ([]byte, error) {

	keyPass := loginPassword
	if mode == api.PasswordModeTwo {
		if promptMailbox == nil {
			return nil, fmt.Errorf("%w: mailbox password prompt callback is nil", ErrMailboxPasswordRequired)
		}

		mailboxPass, err := promptMailbox(ctx)
		if err != nil {
			return nil, fmt.Errorf("prompt mailbox password: %w", err)
		}

		defer clear(mailboxPass)

		keyPass = mailboxPass
	}

	userResp, err := client.User(ctx)
	if err != nil {
		return nil, fmt.Errorf("fetch user: %w", err)
	}

	saltsResp, err := client.KeySalts(ctx)
	if err != nil {
		return nil, fmt.Errorf("fetch key salts: %w", err)
	}

	saltedPass, err := deriveSaltedPassphrase(userResp.User.Keys, saltsResp.KeySalts, keyPass)
	if err != nil {
		return nil, err
	}

	addrsResp, err := client.Addresses(ctx)
	if err != nil {
		clear(saltedPass)

		return nil, fmt.Errorf("fetch addresses: %w", err)
	}

	if _, err := unlockAccountKeys(ctx, &userResp.User, addrsResp.Addresses, saltedPass, logger); err != nil {
		clear(saltedPass)

		return nil, err
	}

	return saltedPass, nil
}

// deriveSaltedPassphrase locates the salt for the user's primary key and
// derives the 31-byte salted key passphrase via [srp.KeyPassphrase].
func deriveSaltedPassphrase(
	keys []api.AccountKeyInfo,
	salts []api.KeySaltInfo,
	keyPass []byte,
) ([]byte, error) {

	primaryKeyID, ok := findPrimaryKeyID(keys)
	if !ok {
		return nil, fmt.Errorf("%w: user has no active keys", ErrNoKeysUnlocked)
	}

	saltEncoded, ok := findSaltForKey(salts, primaryKeyID)
	if !ok {
		return nil, fmt.Errorf("%w: user key %s", errMissingKeySalt, primaryKeyID)
	}

	if saltEncoded == "" {
		out := make([]byte, len(keyPass))
		copy(out, keyPass)

		return out, nil
	}

	rawSalt, err := base64.StdEncoding.DecodeString(saltEncoded)
	if err != nil {
		return nil, fmt.Errorf("decode key salt: %w", err)
	}

	defer clear(rawSalt)

	saltedPass, err := srp.KeyPassphrase(keyPass, rawSalt)
	if err != nil {
		return nil, fmt.Errorf("derive key passphrase: %w", err)
	}

	return saltedPass, nil
}

// findPrimaryKeyID returns the ID of the primary active user key, falling
// back to any primary key and then any active key.
func findPrimaryKeyID(keys []api.AccountKeyInfo) (string, bool) {

	for _, k := range keys {
		if k.Primary && k.Active {
			return k.ID, true
		}
	}

	for _, k := range keys {
		if k.Primary {
			return k.ID, true
		}
	}

	for _, k := range keys {
		if k.Active {
			return k.ID, true
		}
	}

	return "", false
}

// findSaltForKey returns the base64 KeySalt string matching keyID.
func findSaltForKey(salts []api.KeySaltInfo, keyID string) (string, bool) {

	for _, s := range salts {
		if s.ID == keyID {
			return s.KeySalt, true
		}
	}

	return "", false
}

// isWrongPasswordError reports whether err is a Proton API error with
// [api.CodePasswordWrong] (8002).
func isWrongPasswordError(err error) bool {

	if apiErr, ok := errors.AsType[*api.Error](err); ok {
		return apiErr.Code == api.CodePasswordWrong
	}

	return false
}
