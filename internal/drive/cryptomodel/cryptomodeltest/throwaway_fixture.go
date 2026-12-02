package cryptomodeltest

import (
	"crypto/rand"
	"testing"
	"time"

	"github.com/jonreyna/neutron/internal/pgp"
)

// throwawayFixture holds a throwaway address key and root folder key for
// offline crypto model tests.
type throwawayFixture struct {
	// addressKey is a throwaway unlocked address signing/encryption key.
	addressKey *pgp.Key
	// addressKR is a keyring wrapping addressKey.
	addressKR *pgp.Keyring
	// rootKey is a throwaway unlocked root folder/share key (non-AEAD).
	rootKey *pgp.Key
	// rootKR is a keyring wrapping rootKey.
	rootKR *pgp.Keyring
}

// newThrowawayFixture creates fresh throwaway address and root keys.
func newThrowawayFixture(t *testing.T) throwawayFixture {

	t.Helper()

	now := time.Date(2026, time.December, 1, 12, 0, 0, 0, time.UTC)

	addrKey, err := pgp.GenerateNodeKey(rand.Reader, &pgp.NodeKeyParams{
		UserID:     "throwaway@proton.me",
		Passphrase: []byte("throwaway-addr-pass"),
		AEAD:       false,
		Time:       now,
	})
	if err != nil {
		t.Fatalf("GenerateNodeKey(address): %v", err)
	}

	rootKey, err := pgp.GenerateNodeKey(rand.Reader, &pgp.NodeKeyParams{
		UserID:     driveKeyUserID,
		Passphrase: []byte("throwaway-root-pass"),
		AEAD:       false,
		Time:       now,
	})
	if err != nil {
		t.Fatalf("GenerateNodeKey(root): %v", err)
	}

	return throwawayFixture{
		addressKey: addrKey,
		addressKR:  &pgp.Keyring{Keys: []*pgp.Key{addrKey}},
		rootKey:    rootKey,
		rootKR:     &pgp.Keyring{Keys: []*pgp.Key{rootKey}},
	}
}
