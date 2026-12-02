package pgptest

import (
	"bytes"
	"errors"
	"testing"

	"github.com/jonreyna/neutron/internal/pgp"
	"github.com/jonreyna/neutron/internal/pgp/packet"
)

// Bit flip sizes.
const (
	// bitFlipSize is the size of the plaintext whose every ciphertext
	// bit the test flips: past one AES block and one GCM tag.
	bitFlipSize = 40
	// bitsPerOctet converts octet offsets to bit offsets.
	bitsPerOctet = 8
)

// testBitFlips encrypts a short message with each SEIPD version and
// flips every bit of its encrypted data in turn: each must fail with
// pgp.ErrIntegrity and return no plaintext (row 5 of the failure-mode
// catalog).
func testBitFlips(t *testing.T, impl Interface) {

	t.Helper()

	for _, mode := range []packet.AEADAlgorithm{0, packet.AEADGCM} {
		t.Run("mode "+mode.String(), func(t *testing.T) {

			t.Parallel()

			sk := newSessionKey(t, mode)

			message, err := impl.Encrypt(&Encryption{Data: make([]byte, bitFlipSize), SessionKey: sk})
			if err != nil {
				t.Fatalf("Encrypt() error = %v", err)
			}

			start := len(message) - len(seipdOf(t, message).Data)

			for bit := start * bitsPerOctet; bit < len(message)*bitsPerOctet; bit++ {
				flipped := bytes.Clone(message)
				flipped[bit/bitsPerOctet] ^= 1 << (bit % bitsPerOctet)

				got, err := impl.Decrypt(&Decryption{Message: flipped, SessionKey: sk})
				if !errors.Is(err, pgp.ErrIntegrity) || got != nil {
					t.Fatalf("bit %d flipped: Decrypt() = %v, %v, want no message and ErrIntegrity", bit, got, err)
				}
			}
		})
	}
}

// newSessionKey returns a random AES-256 session key for the AEAD mode
// mode, or 0 for v1 SEIPD.
func newSessionKey(tb testing.TB, mode packet.AEADAlgorithm) *pgp.SessionKey {

	tb.Helper()

	return &pgp.SessionKey{Cipher: packet.CipherAES256, AEAD: mode, Key: randomBytes(tb, packet.CipherAES256.KeySize())}
}
