package pgptest

import (
	"testing"

	"github.com/jonreyna/neutron/internal/vectortest"
)

// throwawayKeyVector is the ecdh vector whose unprotected throwaway
// GnuPG key the property tests encrypt to, so they don't pay for S2K on
// every decryption.
const throwawayKeyVector = "gnupg-ecdh-cv25519"

// throwawayKey returns the unprotected throwaway secret key of the
// throwawayKeyVector vector, armored.
func throwawayKey(tb testing.TB) []byte {

	tb.Helper()

	for _, v := range vectortest.Load(tb, "ecdh") {
		if v.ID != throwawayKeyVector {
			continue
		}

		var (
			in struct {
				Key     string `json:"key"`
				Armored string `json:"armored"`
			}
			want map[string]any
		)

		v.Decode(tb, &in, &want)

		return []byte(in.Key)
	}

	tb.Fatalf("found no vector %s", throwawayKeyVector)

	return nil
}
