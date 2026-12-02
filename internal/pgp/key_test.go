package pgp_test

import (
	"bytes"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jonreyna/neutron/internal/pgp"
	"github.com/jonreyna/neutron/internal/pgp/packet"
)

// TestKeyAppendAndPublic checks that a generated key written locked
// reads back the same, unlocks with its passphrase, and that its public
// form carries no secret key.
func TestKeyAppendAndPublic(t *testing.T) {

	t.Parallel()

	key := newNodeKey(t, false)

	locked, err := pgp.ReadKey(appendKey(t, key))
	if err != nil {
		t.Fatalf("ReadKey(secret) error = %v", err)
	}

	if !bytes.Equal(locked.Fingerprint(), key.Fingerprint()) || locked.Primary.Unlocked() {
		t.Fatalf("read back key %X, unlocked %t, want %X locked", locked.Fingerprint(), locked.Primary.Unlocked(),
			key.Fingerprint())
	}

	unlocked, err := locked.Unlock([]byte(testPassphrase))
	if err != nil || !unlocked.Primary.Unlocked() || !unlocked.Subkeys[0].Unlocked() {
		t.Fatalf("Unlock() = %v, want every component unlocked", err)
	}

	if locked.Primary.Unlocked() {
		t.Error("Unlock() changed the key it was called on")
	}

	public, err := pgp.ReadKey(appendKey(t, key.Public()))
	if err != nil {
		t.Fatalf("ReadKey(public) error = %v", err)
	}

	for _, c := range append([]*pgp.KeyComponent{public.Primary}, public.Subkeys...) {
		if c.Secret != nil || !c.Valid {
			t.Errorf("public component %X: secret %v, valid %t, want no secret and valid", c.Fingerprint(), c.Secret, c.Valid)
		}
	}
}

// TestKeyComponentSelection checks which component encrypts and signs.
func TestKeyComponentSelection(t *testing.T) {

	t.Parallel()

	key := newNodeKey(t, false)

	enc, err := key.EncryptionKey(testTime())
	if err != nil || enc != key.Subkeys[0] {
		t.Errorf("EncryptionKey() = %v, %v, want the subkey", enc, err)
	}

	sig, err := key.SigningKey(testTime())
	if err != nil || sig != key.Primary {
		t.Errorf("SigningKey() = %v, %v, want the primary key", sig, err)
	}

	if key.Primary.Flags != pgp.KeyFlagsCertify|pgp.KeyFlagsSign || key.Subkeys[0].Flags != pgp.KeyFlagsEncrypt {
		t.Errorf("flags = %#x, %#x, want certify and sign, then encrypt", key.Primary.Flags, key.Subkeys[0].Flags)
	}

	if !key.Primary.Expiration.IsZero() || key.Primary.Revoked {
		t.Errorf("primary expires %v, revoked %t, want never and no", key.Primary.Expiration, key.Primary.Revoked)
	}
}

// TestUnlockErrors checks that a wrong passphrase fails without
// revealing it, and that a locked key can't sign.
func TestUnlockErrors(t *testing.T) {

	t.Parallel()

	locked, err := pgp.ReadKey(appendKey(t, newNodeKey(t, false)))
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name       string
		passphrase string
	}{
		{name: "a wrong passphrase", passphrase: "wrong passphrase"},
		{name: "no passphrase"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {

			t.Parallel()

			_, err := locked.Unlock([]byte(tc.passphrase))
			if !errors.Is(err, pgp.ErrBadPassphrase) {
				t.Fatalf("Unlock() error = %v, want ErrBadPassphrase", err)
			}

			if tc.passphrase != "" && strings.Contains(err.Error(), tc.passphrase) {
				t.Errorf("Unlock() error %q reveals the passphrase", err)
			}
		})
	}

	if _, err := pgp.SignDetached(locked, []byte("data"), packet.SignatureBinary, time.Now()); !errors.Is(err, pgp.ErrLocked) {
		t.Errorf("SignDetached() with a locked key error = %v, want ErrLocked", err)
	}
}

// TestKeyringUnlock checks that a keyring unlocks every key, and that a
// locked key matching a PKESK reports ErrLocked.
func TestKeyringUnlock(t *testing.T) {

	t.Parallel()

	a, b := newNodeKey(t, false), newNodeKey(t, true)

	kr, err := pgp.ReadKeyring(append(appendKey(t, a), appendKey(t, b)...))
	if err != nil || len(kr.Keys) != 2 {
		t.Fatalf("ReadKeyring() = %v, %v, want two keys", kr, err)
	}

	pkesk, err := pgp.EncryptSessionKey(randReader(), newSessionKey(t), b, testTime())
	if err != nil {
		t.Fatal(err)
	}

	if _, err = pgp.DecryptSessionKey(kr, pkesk); !errors.Is(err, pgp.ErrLocked) {
		t.Errorf("DecryptSessionKey() with locked keys error = %v, want ErrLocked", err)
	}

	unlocked, err := kr.Unlock([]byte(testPassphrase))
	if err != nil {
		t.Fatalf("Unlock() error = %v", err)
	}

	if _, err = pgp.DecryptSessionKey(unlocked, pkesk); err != nil {
		t.Errorf("DecryptSessionKey() error = %v", err)
	}
}
