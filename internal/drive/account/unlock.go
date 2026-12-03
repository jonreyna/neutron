package account

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"

	"github.com/jonreyna/neutron/internal/drive/api"
	"github.com/jonreyna/neutron/internal/pgp"
)

const (
	// logKeyKeyID is the slog attribute key for Proton key identifiers.
	logKeyKeyID = "key_id"
	// logKeyAddressID is the slog attribute key for Proton address IDs.
	logKeyAddressID = "address_id"
	// logKeyError is the slog attribute key for why a key was skipped.
	logKeyError = "error"
)

// errNoActiveKeys reports an address with no active keys to unlock.
var errNoActiveKeys = errors.New("no active keys")

// Unlock fetches /core/v4/users and /core/v4/addresses through client and
// unlocks the user's account keyring and address keyrings with
// keyPassphrase. It does not call /core/v4/keys/salts, so it works on
// persisted sessions long after login.
func Unlock(ctx context.Context, client *api.Client, keyPassphrase []byte) (*Keyrings, error) {
	return unlockWithLogger(ctx, client, keyPassphrase, slog.New(slog.DiscardHandler))
}

// unlockWithLogger fetches user and address records and unlocks their
// keyrings while logging non-fatal skipped keys to logger.
func unlockWithLogger(
	ctx context.Context,
	client *api.Client,
	keyPassphrase []byte,
	logger *slog.Logger,
) (*Keyrings, error) {

	if len(keyPassphrase) == 0 {
		return nil, fmt.Errorf("%w: empty key passphrase", ErrInvalidSession)
	}

	userResp, err := client.User(ctx)
	if err != nil {
		return nil, fmt.Errorf("fetch user: %w", err)
	}

	addrsResp, err := client.Addresses(ctx)
	if err != nil {
		return nil, fmt.Errorf("fetch addresses: %w", err)
	}

	return unlockAccountKeys(ctx, &userResp.User, addrsResp.Addresses, keyPassphrase, logger)
}

// unlockAccountKeys unlocks the user keyring and every unlockable address
// keyring from already-fetched API records.
func unlockAccountKeys(
	ctx context.Context,
	user *api.UserInfo,
	addrs []api.AddressInfo,
	keyPassphrase []byte,
	logger *slog.Logger,
) (*Keyrings, error) {

	userKR, err := unlockUserKeyring(ctx, user.Keys, keyPassphrase, logger)
	if err != nil {
		return nil, err
	}

	sorted := slices.Clone(addrs)
	slices.SortStableFunc(sorted, func(a, b api.AddressInfo) int {
		return cmp.Compare(a.Order, b.Order)
	})

	unlockedAddrs, err := unlockAddresses(ctx, sorted, keyPassphrase, userKR, logger)
	if err != nil {
		return nil, err
	}

	return &Keyrings{
		UserID:    user.ID,
		UserName:  user.Name,
		Email:     user.Email,
		UsedSpace: user.UsedSpace,
		MaxSpace:  user.MaxSpace,
		User:      userKR,
		Addresses: unlockedAddrs,
	}, nil
}

// unlockUserKeyring unlocks all active user keys (primary first) with
// keyPassphrase. It returns [ErrWrongMailboxPassword] if decryption fails
// with [pgp.ErrBadPassphrase] and no user key unlocked.
func unlockUserKeyring(
	ctx context.Context,
	keys []api.AccountKeyInfo,
	keyPassphrase []byte,
	logger *slog.Logger,
) (*pgp.Keyring, error) {

	active := orderedActiveKeys(keys)
	unlocked := make([]*pgp.Key, 0, len(active))

	var badPassErr error

	for _, info := range active {
		key, err := parseAndUnlockKey(info.PrivateKey, keyPassphrase)
		if err != nil {
			if errors.Is(err, pgp.ErrBadPassphrase) {
				badPassErr = err
			}

			logger.WarnContext(
				ctx,
				"skipped unreadable user key",
				slog.String(logKeyKeyID, info.ID),
			)

			continue
		}

		unlocked = append(unlocked, key)
	}

	if len(unlocked) > 0 {
		return &pgp.Keyring{Keys: unlocked}, nil
	}

	if badPassErr != nil {
		return nil, fmt.Errorf("%w: %w", ErrWrongMailboxPassword, badPassErr)
	}

	return nil, fmt.Errorf("%w: failed to unlock any user keys", ErrNoKeysUnlocked)
}

// unlockAddresses unlocks the keyring of every address in sorted that
// has a key that unlocks, marking the first enabled one as primary (or the
// first one, if none is enabled). It returns [ErrNoKeysUnlocked] with the
// first failure when no address unlocks.
func unlockAddresses(
	ctx context.Context,
	sorted []api.AddressInfo,
	keyPassphrase []byte,
	userKR *pgp.Keyring,
	logger *slog.Logger,
) ([]Address, error) {

	unlocked := make([]Address, 0, len(sorted))
	primarySet := false

	var (
		firstErr   error
		activeKeys int
	)

	for _, addr := range sorted {
		activeKeys += len(orderedActiveKeys(addr.Keys))

		addrKR, err := unlockAddressKeyring(ctx, addr.ID, addr.Keys, keyPassphrase, userKR, logger)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}

			continue
		}

		isPrimary := !primarySet && addr.Status == api.AddressStatusEnabled
		if isPrimary {
			primarySet = true
		}

		unlocked = append(unlocked, Address{
			ID:          addr.ID,
			Email:       addr.Email,
			DisplayName: addr.DisplayName,
			Order:       addr.Order,
			Primary:     isPrimary,
			Keyring:     addrKR,
		})
	}

	if len(unlocked) == 0 {
		return nil, noAddressUnlocked(len(sorted), activeKeys, firstErr)
	}

	if !primarySet {
		unlocked[0].Primary = true
	}

	return unlocked, nil
}

// noAddressUnlocked returns the [ErrNoKeysUnlocked] error for an account
// where no address key unlocked, with the counts seen and the first
// failure, if any.
func noAddressUnlocked(addresses, activeKeys int, firstErr error) error {

	if firstErr != nil {
		return fmt.Errorf("%w: failed to unlock any address keys (%d addresses, %d active keys); first: %w",
			ErrNoKeysUnlocked, addresses, activeKeys, firstErr)
	}

	return fmt.Errorf("%w: failed to unlock any address keys (%d addresses, %d active keys)",
		ErrNoKeysUnlocked, addresses, activeKeys)
}

// unlockAddressKeyring unlocks all active keys for one address (primary
// first), decrypting and verifying migrated key tokens with userKR when
// present. When none unlocks, it returns the first key's error, naming the
// address and key, or [errNoActiveKeys].
func unlockAddressKeyring(
	ctx context.Context,
	addressID string,
	keys []api.AccountKeyInfo,
	keyPassphrase []byte,
	userKR *pgp.Keyring,
	logger *slog.Logger,
) (*pgp.Keyring, error) {

	active := orderedActiveKeys(keys)
	unlocked := make([]*pgp.Key, 0, len(active))

	var firstErr error

	for i := range active {
		info := &active[i]
		key, err := unlockAddressKey(info, keyPassphrase, userKR)
		if err != nil {
			logger.WarnContext(
				ctx,
				"skipped unreadable address key",
				slog.String(logKeyAddressID, addressID),
				slog.String(logKeyKeyID, info.ID),
				slog.String(logKeyError, err.Error()),
			)

			if firstErr == nil {
				firstErr = fmt.Errorf("address %s key %s: %w", addressID, info.ID, err)
			}

			continue
		}

		unlocked = append(unlocked, key)
	}

	if len(unlocked) == 0 {
		if firstErr != nil {
			return nil, firstErr
		}

		return nil, fmt.Errorf("address %s: %w", addressID, errNoActiveKeys)
	}

	return &pgp.Keyring{Keys: unlocked}, nil
}

// unlockAddressKey unlocks one address key, using its decrypted and
// verified Token when migrated or keyPassphrase directly for legacy keys.
func unlockAddressKey(
	info *api.AccountKeyInfo,
	keyPassphrase []byte,
	userKR *pgp.Keyring,
) (*pgp.Key, error) {

	if info.Token != "" && info.Signature != "" {
		token, err := decryptAddressToken(info.Token, info.Signature, userKR)
		if err != nil {
			return nil, err
		}

		defer clear(token)

		return parseAndUnlockKey(info.PrivateKey, token)
	}

	return parseAndUnlockKey(info.PrivateKey, keyPassphrase)
}

// decryptAddressToken decrypts an armored address key token with userKR
// and verifies its detached signature with userKR.
func decryptAddressToken(armoredToken, armoredSignature string, userKR *pgp.Keyring) ([]byte, error) {

	msg, err := pgp.Decrypt([]byte(armoredToken), &pgp.Decryption{Keys: userKR})
	if err != nil {
		return nil, fmt.Errorf("decrypt address key token: %w", err)
	}

	if err := pgp.VerifyDetached(userKR, msg.Literal.Data, []byte(armoredSignature)); err != nil {
		clear(msg.Literal.Data)

		return nil, fmt.Errorf("verify address key token signature: %w", err)
	}

	return msg.Literal.Data, nil
}

// parseAndUnlockKey reads one armored OpenPGP private key and unlocks it
// with passphrase.
func parseAndUnlockKey(armoredKey string, passphrase []byte) (*pgp.Key, error) {

	parsed, err := pgp.ReadKey([]byte(armoredKey))
	if err != nil {
		return nil, fmt.Errorf("parse private key: %w", err)
	}

	unlocked, err := parsed.Unlock(passphrase)
	if err != nil {
		return nil, fmt.Errorf("unlock private key: %w", err)
	}

	return unlocked, nil
}

// orderedActiveKeys returns active keys with primary keys first,
// preserving relative order within each group.
func orderedActiveKeys(keys []api.AccountKeyInfo) []api.AccountKeyInfo {

	out := make([]api.AccountKeyInfo, 0, len(keys))
	for _, k := range keys {
		if k.Active && k.Primary {
			out = append(out, k)
		}
	}

	for _, k := range keys {
		if k.Active && !k.Primary {
			out = append(out, k)
		}
	}

	return out
}
