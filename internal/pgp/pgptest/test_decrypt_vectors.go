package pgptest

import (
	"bytes"
	"testing"

	"github.com/jonreyna/neutron/internal/vectortest"
)

// testDecryptVectors decrypts each decrypt vector's message with its key
// and compares the data, session key and signature check, or the error,
// with the vector's.
func testDecryptVectors(t *testing.T, impl Interface) {

	t.Helper()

	for _, v := range vectortest.Load(t, "decrypt") {
		t.Run(v.ID, func(t *testing.T) {

			t.Parallel()
			checkDecryptVector(t, impl, &v)
		})
	}
}

// checkDecryptVector runs one decrypt vector.
func checkDecryptVector(t *testing.T, impl Interface, v *vectortest.Vector) {

	t.Helper()

	var (
		in struct {
			Key        string  `json:"key"`
			Passphrase *string `json:"passphrase"`
			Armored    string  `json:"armored"`
			Verifier   string  `json:"verifier"`
		}
		want struct {
			DataHex       string `json:"data_hex"`
			SessionKeyHex string `json:"session_key_hex"`
			Cipher        int    `json:"cipher"`
			AEAD          int    `json:"aead"`
			Verification  string `json:"verification"`
			Error         string `json:"error"`
		}
	)

	v.Decode(t, &in, &want)

	d := &Decryption{Message: []byte(in.Armored), Key: []byte(in.Key)}
	if in.Passphrase != nil {
		d.Passphrase = []byte(*in.Passphrase)
	}

	if in.Verifier != "" {
		d.Verifier = []byte(in.Verifier)
	}

	got, err := impl.Decrypt(d)
	checkError(t, "Decrypt()", err, want.Error)

	if want.Error != "" {
		return
	}

	if wantData := vectortest.Hex(t, want.DataHex); !bytes.Equal(got.Data, wantData) {
		t.Errorf("data = %X, want %X", got.Data, wantData)
	}

	if !bytes.Equal(got.SessionKey.Key, vectortest.Hex(t, want.SessionKeyHex)) ||
		int(got.SessionKey.Cipher) != want.Cipher || int(got.SessionKey.AEAD) != want.AEAD {
		t.Errorf("session key = %d, %d, %X, want %d, %d, %s",
			got.SessionKey.Cipher, got.SessionKey.AEAD, got.SessionKey.Key, want.Cipher, want.AEAD, want.SessionKeyHex)
	}

	checkError(t, "verification", got.Verification, want.Verification)
}
