package pgptest

import (
	"bytes"
	"testing"

	"github.com/jonreyna/neutron/internal/vectortest"
)

// testECDHVectors decrypts the session key in each ecdh vector's PKESKs
// and compares it with the vector's.
func testECDHVectors(t *testing.T, impl Interface) {

	t.Helper()

	for _, v := range vectortest.Load(t, "ecdh") {
		t.Run(v.ID, func(t *testing.T) {

			t.Parallel()

			var (
				in struct {
					Key     string `json:"key"`
					Armored string `json:"armored"`
				}
				want struct {
					PKESKVersion  int    `json:"pkesk_version"`
					Cipher        int    `json:"cipher"`
					SessionKeyHex string `json:"session_key_hex"`
				}
			)

			v.Decode(t, &in, &want)

			sk, err := impl.DecryptSessionKey([]byte(in.Key), nil, pkesksOfBinary(t, dearmored(t, []byte(in.Armored))))
			if err != nil {
				t.Fatalf("DecryptSessionKey() error = %v", err)
			}

			if wantKey := vectortest.Hex(t, want.SessionKeyHex); !bytes.Equal(sk.Key, wantKey) {
				t.Errorf("session key = %X, want %X", sk.Key, wantKey)
			}

			if int(sk.Cipher) != want.Cipher {
				t.Errorf("cipher = %d, want %d", sk.Cipher, want.Cipher)
			}
		})
	}
}
