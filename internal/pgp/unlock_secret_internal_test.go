package pgp

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"slices"
	"testing"

	"github.com/jonreyna/neutron/internal/pgp/cfb"
	"github.com/jonreyna/neutron/internal/pgp/packet"
	"github.com/jonreyna/neutron/internal/pgp/s2k"
)

// TestUnlockSecretProtection checks each S2K usage this package reads
// and refuses.
func TestUnlockSecretProtection(t *testing.T) {

	t.Parallel()

	k := newInternalNodeKey(t, false)
	fields := k.Primary.decrypted
	pub := k.Primary.Public

	locked, err := lockSecret(rand.Reader, pub, fields, []byte("p"))
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name       string
		sec        *packet.SecretKey
		passphrase string
		want       error
	}{
		{name: "usage 254 with the passphrase", sec: locked, passphrase: "p"},
		{name: "usage 254 with another", sec: locked, passphrase: "q", want: ErrBadPassphrase},
		{name: "usage 255 with the passphrase", sec: malleable(t, pub, fields, "p"), passphrase: "p"},
		{name: "usage 255 with another", sec: malleable(t, pub, fields, "p"), passphrase: "q", want: ErrBadPassphrase},
		{name: "usage 0", sec: unprotected(pub, fields, checksum(fields))},
		{name: "usage 0 with a bad checksum", sec: unprotected(pub, fields, checksum(fields)+1), want: ErrMalformed},
		{name: "AEAD is unsupported", sec: &packet.SecretKey{Public: *pub, Usage: packet.S2KUsageAEAD}, want: ErrUnsupported},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {

			t.Parallel()

			got, err := unlockSecret(tc.sec, []byte(tc.passphrase))
			if !errors.Is(err, tc.want) {
				t.Fatalf("unlockSecret() error = %v, want %v", err, tc.want)
			}

			if err == nil && !slices.Equal(got, fields) {
				t.Errorf("unlockSecret() = %X, want %X", got, fields)
			}
		})
	}
}

// TestUnlockChecksSecret checks that a secret key that doesn't match its
// public key is refused even when its check value is right.
func TestUnlockChecksSecret(t *testing.T) {

	t.Parallel()

	a, b := newInternalNodeKey(t, false), newInternalNodeKey(t, false)

	swapped := *a.Primary
	swapped.decrypted = nil

	var err error
	if swapped.Secret, err = lockSecret(rand.Reader, a.Primary.Public, b.Primary.decrypted, []byte("p")); err != nil {
		t.Fatal(err)
	}

	if _, err := swapped.unlock([]byte("p")); !errors.Is(err, ErrMalformed) {
		t.Fatalf("unlock() error = %v, want ErrMalformed", err)
	}
}

// malleable returns fields protected with S2K usage 255: CFB with a
// 2-octet checksum.
func malleable(tb testing.TB, pub *packet.PublicKey, fields []byte, passphrase string) *packet.SecretKey {

	tb.Helper()

	sec := &packet.SecretKey{
		Public: *pub,
		Usage:  packet.S2KUsageMalleableCFB,
		Cipher: packet.CipherAES128,
		S2K:    packet.S2K{Type: packet.S2KIteratedSalted, Hash: packet.HashSHA256, Salt: make([]byte, 8), Count: 96},
		IV:     make([]byte, 16),
	}

	key, err := s2k.Derive(&sec.S2K, []byte(passphrase), sec.Cipher.KeySize())
	if err != nil {
		tb.Fatal(err)
	}

	block, err := sec.Cipher.NewBlock(key)
	if err != nil {
		tb.Fatal(err)
	}

	plain := binary.BigEndian.AppendUint16(slices.Clone(fields), checksum(fields))
	sec.Secret = make([]byte, len(plain))
	cfb.NewEncrypter(block, sec.IV).XORKeyStream(sec.Secret, plain)

	return sec
}

// unprotected returns fields stored with S2K usage 0 and the given
// checksum.
func unprotected(pub *packet.PublicKey, fields []byte, sum uint16) *packet.SecretKey {
	return &packet.SecretKey{Public: *pub, Secret: binary.BigEndian.AppendUint16(slices.Clone(fields), sum)}
}
