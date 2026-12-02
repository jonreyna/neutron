package pgptest

import (
	"testing"

	"github.com/jonreyna/neutron/internal/pgp/armor"
)

// dearmored returns the binary data of an armored block.
func dearmored(tb testing.TB, text []byte) []byte {

	tb.Helper()

	block, err := armor.Decode(text)
	if err != nil {
		tb.Fatalf("armor.Decode() error = %v", err)
	}

	return block.Data
}
