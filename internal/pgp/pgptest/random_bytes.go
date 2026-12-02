package pgptest

import (
	"crypto/rand"
	"testing"
)

// randomBytes returns n random octets.
func randomBytes(tb testing.TB, n int) []byte {

	tb.Helper()

	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		tb.Fatal(err)
	}

	return b
}
