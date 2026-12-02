package pgptest

import (
	"bytes"
	"testing"

	"github.com/jonreyna/neutron/internal/pgp/packet"
)

// testSessionKeys encrypts a session key alone to a key, decrypts it
// again, and uses it to read a message that carries no PKESK, as Drive
// stores a file's content key apart from its blocks.
func testSessionKeys(t *testing.T, impl Interface) {

	t.Helper()

	key := throwawayKey(t)

	for _, mode := range []packet.AEADAlgorithm{0, packet.AEADGCM} {
		t.Run("mode "+mode.String(), func(t *testing.T) {

			t.Parallel()
			checkSessionKey(t, impl, key, mode)
		})
	}
}

// checkSessionKey sends a new session key for mode through
// EncryptSessionKey and DecryptSessionKey to key, then reads a block
// encrypted with it.
func checkSessionKey(t *testing.T, impl Interface, key []byte, mode packet.AEADAlgorithm) {

	t.Helper()

	sk := newSessionKey(t, mode)

	pkesk, err := impl.EncryptSessionKey(key, sk)
	if err != nil {
		t.Fatalf("EncryptSessionKey() error = %v", err)
	}

	got, err := impl.DecryptSessionKey(key, nil, pkesk)
	if err != nil {
		t.Fatalf("DecryptSessionKey() error = %v", err)
	}

	if got.Cipher != sk.Cipher || got.AEAD != sk.AEAD || !bytes.Equal(got.Key, sk.Key) {
		t.Fatalf("session key = %+v, want %+v", got, sk)
	}

	block, err := impl.Encrypt(&Encryption{Data: []byte("block"), SessionKey: sk})
	if err != nil {
		t.Fatalf("Encrypt() error = %v", err)
	}

	read, err := impl.Decrypt(&Decryption{Message: block, SessionKey: got})
	if err != nil || string(read.Data) != "block" {
		t.Fatalf("Decrypt() = %v, %v, want the block", read, err)
	}
}
