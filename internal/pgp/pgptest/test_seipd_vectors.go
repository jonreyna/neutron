package pgptest

import (
	"bytes"
	"testing"

	"github.com/jonreyna/neutron/internal/pgp"
	"github.com/jonreyna/neutron/internal/pgp/packet"
	"github.com/jonreyna/neutron/internal/vectortest"
)

// seipdV2 is the SEIPD version that uses AEAD.
const seipdV2 = 2

// testSEIPDVectors decrypts each seipd vector's message with its session
// key and compares the literal data, or the error, with the vector's.
func testSEIPDVectors(t *testing.T, impl Interface) {

	t.Helper()

	for _, v := range vectortest.Load(t, "seipd") {
		t.Run(v.ID, func(t *testing.T) {

			t.Parallel()

			var (
				in struct {
					Armored       string `json:"armored"`
					SessionKeyHex string `json:"session_key_hex"`
				}
				want struct {
					Version       int    `json:"version"`
					Cipher        int    `json:"cipher"`
					PlaintextHex  string `json:"plaintext_hex"`
					MessageKeyHex string `json:"message_key_hex"`
					IVHex         string `json:"iv_hex"`
					Error         string `json:"error"`
				}
			)

			v.Decode(t, &in, &want)

			// G115: a vector's cipher ID is one octet.
			cipher := packet.CipherAlgorithm(want.Cipher) //nolint:gosec // G115: see above
			sk := &pgp.SessionKey{Cipher: cipher, Key: vectortest.Hex(t, in.SessionKeyHex)}
			if want.Version == seipdV2 {
				sk.AEAD = packet.AEADGCM
			}

			got, err := impl.Decrypt(&Decryption{Message: []byte(in.Armored), SessionKey: sk})
			checkError(t, "Decrypt()", err, want.Error)

			if want.Error != "" {
				return
			}

			if wantData := literalData(t, vectortest.Hex(t, want.PlaintextHex)); !bytes.Equal(got.Data, wantData) {
				t.Errorf("Decrypt() data = %X, want %X", got.Data, wantData)
			}
		})
	}
}
