package account

import (
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"testing"

	"github.com/jonreyna/neutron/internal/drive/api"
	"github.com/jonreyna/neutron/internal/pgp"
)

// rsaAccountFixture is testdata/rsa-account-key.json: throwaway keys in
// the shape of an older Proton account, whose account key is RSA.
type rsaAccountFixture struct {
	// UserKeyPassphrase locks the account key, standing in for the salted
	// key passphrase.
	UserKeyPassphrase string `json:"user_key_passphrase"`
	// UserKey is the armored RSA account key.
	UserKey string `json:"user_key"`
	// AddressKey is the armored Curve25519 address key, locked with the
	// token.
	AddressKey string `json:"address_key"`
	// Token is the armored token, encrypted to the account key.
	Token string `json:"token"`
	// TokenSignature is the account key's text signature over the token.
	TokenSignature string `json:"token_signature"`
	// OtherTokenSignature is the account key's signature over other text.
	OtherTokenSignature string `json:"other_token_signature"`
}

// TestUnlockRSAAccountKey unlocks a migrated address key whose token is
// encrypted to, and signed by, an RSA account key, as older Proton
// accounts store it.
func TestUnlockRSAAccountKey(t *testing.T) {

	t.Parallel()

	data, err := os.ReadFile("testdata/rsa-account-key.json")
	if err != nil {
		t.Fatal(err)
	}

	var fx rsaAccountFixture
	if err := json.Unmarshal(data, &fx); err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name       string
		passphrase string
		signature  string
		wantErr    error
		// wantCause is also wrapped when no address unlocks.
		wantCause error
	}{
		{name: "the token decrypts and its signature verifies", passphrase: fx.UserKeyPassphrase, signature: fx.TokenSignature},
		{name: "the wrong passphrase", passphrase: "wrong", signature: fx.TokenSignature, wantErr: ErrWrongMailboxPassword},
		{
			name:       "a signature over other text",
			passphrase: fx.UserKeyPassphrase,
			signature:  fx.OtherTokenSignature,
			wantErr:    ErrNoKeysUnlocked,
			wantCause:  pgp.ErrBadSignature,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {

			t.Parallel()

			user := &api.UserInfo{
				ID:   "user",
				Keys: []api.AccountKeyInfo{{ID: "user-key", PrivateKey: fx.UserKey, Primary: true, Active: true}},
			}
			addrs := []api.AddressInfo{{
				ID:     "address",
				Status: api.AddressStatusEnabled,
				Keys: []api.AccountKeyInfo{{
					ID:         "address-key",
					PrivateKey: fx.AddressKey,
					Token:      fx.Token,
					Signature:  tc.signature,
					Primary:    true,
					Active:     true,
				}},
			}}

			krs, err := unlockAccountKeys(t.Context(), user, addrs, []byte(tc.passphrase), slog.New(slog.DiscardHandler))
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("unlockAccountKeys() error = %v, want %v", err, tc.wantErr)
			}

			if tc.wantCause != nil && !errors.Is(err, tc.wantCause) {
				t.Errorf("unlockAccountKeys() error = %v, want it to wrap %v", err, tc.wantCause)
			}

			if tc.wantErr == nil && (len(krs.Addresses) != 1 || !krs.Addresses[0].Primary) {
				t.Errorf("unlocked addresses = %+v, want the one address, primary", krs.Addresses)
			}
		})
	}
}
