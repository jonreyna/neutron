package vectortest

import (
	"encoding/hex"
	"testing"
)

// Hex decodes s, failing the test if it isn't valid hex.
func Hex(tb testing.TB, s string) []byte {

	tb.Helper()

	b, err := hex.DecodeString(s)
	if err != nil {
		tb.Fatalf("decode hex %q: %v", s, err)
	}

	return b
}
