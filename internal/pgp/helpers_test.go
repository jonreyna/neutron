package pgp_test

import (
	"crypto/rand"
	"io"
	"testing"
	"time"

	"github.com/jonreyna/neutron/internal/pgp"
	"github.com/jonreyna/neutron/internal/pgp/packet"
)

// testPassphrase locks the node keys the tests generate.
const testPassphrase = "test passphrase"

// testTime returns the creation time of the keys the tests generate.
func testTime() time.Time { return time.Date(2026, time.December, 1, 12, 0, 0, 0, time.UTC) }

// newNodeKey returns a new unlocked node key.
func newNodeKey(tb testing.TB, aead bool) *pgp.Key {

	tb.Helper()

	k, err := pgp.GenerateNodeKey(rand.Reader, &pgp.NodeKeyParams{
		UserID:     nodeKeyUserID,
		Passphrase: []byte(testPassphrase),
		AEAD:       aead,
		Time:       testTime(),
	})
	if err != nil {
		tb.Fatalf("GenerateNodeKey() error = %v", err)
	}

	return k
}

// parse parses binary packets, failing the test on an error.
func parse(tb testing.TB, data []byte) []packet.Interface {

	tb.Helper()

	packets, err := packet.Parse(data)
	if err != nil {
		tb.Fatalf("packet.Parse() error = %v", err)
	}

	return packets
}

// appendKey serializes k, failing the test on an error.
func appendKey(tb testing.TB, k *pgp.Key) []byte {

	tb.Helper()

	data, err := k.Append(nil)
	if err != nil {
		tb.Fatalf("Append() error = %v", err)
	}

	return data
}

// randReader returns the randomness the tests encrypt with.
func randReader() io.Reader { return rand.Reader }

// newSessionKey returns a random AES-256 session key without AEAD.
func newSessionKey(tb testing.TB) *pgp.SessionKey {

	tb.Helper()

	sk, err := pgp.GenerateSessionKey(rand.Reader, packet.CipherAES256, 0)
	if err != nil {
		tb.Fatal(err)
	}

	return sk
}
