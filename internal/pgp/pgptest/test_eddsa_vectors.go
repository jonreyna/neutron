package pgptest

import (
	"testing"

	"github.com/jonreyna/neutron/internal/vectortest"
)

// testEdDSAVectors checks each eddsa-legacy vector's detached signature
// over its data with its key. These vectors test the primitive, so some
// keys, such as RFC 9580's A.1 sample, are bare key packets without a
// self-signature. Such a key isn't bound to anything and verifies
// nothing at this level: the signature must fail with "key not found".
func testEdDSAVectors(t *testing.T, impl Interface) {

	t.Helper()

	for _, v := range vectortest.Load(t, "eddsa-legacy") {
		t.Run(v.ID, func(t *testing.T) {

			t.Parallel()

			var (
				in struct {
					Key       string `json:"key"`
					Data      string `json:"data"`
					Signature string `json:"signature"`
				}
				want struct {
					HashedHex string `json:"hashed_hex"`
					DigestHex string `json:"digest_hex"`
					Valid     bool   `json:"valid"`
				}
			)

			v.Decode(t, &in, &want)

			info, err := impl.ReadKey([]byte(in.Key), nil)
			if err != nil {
				t.Fatalf("ReadKey() error = %v", err)
			}

			wantErr := ""

			switch {
			case !info.Primary.Valid:
				wantErr = nameKeyNotFound
			case !want.Valid:
				wantErr = nameBadSignature
			default:
			}

			err = impl.VerifyDetached([]byte(in.Key), []byte(in.Data), []byte(in.Signature))
			checkError(t, "VerifyDetached()", err, wantErr)
		})
	}
}
