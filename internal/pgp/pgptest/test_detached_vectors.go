package pgptest

import (
	"testing"

	"github.com/jonreyna/neutron/internal/vectortest"
)

// testDetachedVectors checks each detached vector's signature over its
// data with its key, expecting success or the vector's error.
func testDetachedVectors(t *testing.T, impl Interface) {

	t.Helper()

	for _, v := range vectortest.Load(t, "detached") {
		t.Run(v.ID, func(t *testing.T) {

			t.Parallel()

			var (
				in struct {
					Key       string `json:"key"`
					Data      string `json:"data"`
					Signature string `json:"signature"`
				}
				want struct {
					SignatureType int    `json:"signature_type"`
					Error         string `json:"error"`
				}
			)

			v.Decode(t, &in, &want)

			err := impl.VerifyDetached([]byte(in.Key), []byte(in.Data), []byte(in.Signature))
			checkError(t, "VerifyDetached()", err, want.Error)
		})
	}
}
