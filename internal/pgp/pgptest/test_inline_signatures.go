package pgptest

import (
	"testing"

	"github.com/jonreyna/neutron/internal/pgp/packet"
)

// inlineData is the data the inline signature tests sign.
const inlineData = "signed\n"

// testInlineSignatures encrypts signed and unsigned messages and checks
// what decryption reports about their signatures.
func testInlineSignatures(t *testing.T, impl Interface) {

	t.Helper()

	key := throwawayKey(t)

	other, err := impl.GenerateNodeKey([]byte("other"), false)
	if err != nil {
		t.Fatalf("GenerateNodeKey() error = %v", err)
	}

	tests := []struct {
		name     string
		signer   []byte
		verifier []byte
		text     bool
		want     string
	}{
		{name: "a signed message verifies", signer: key, verifier: key},
		{name: "a signed text message verifies", signer: key, verifier: key, text: true},
		{name: "another key didn't sign it", signer: key, verifier: other, want: nameKeyNotFound},
		{name: "no verifier", signer: key, want: nameKeyNotFound},
		{name: "an unsigned message", verifier: key, want: nameUnsigned},
	}

	compressions := []packet.CompressionAlgorithm{packet.CompressionUncompressed, packet.CompressionZIP}

	for _, tc := range tests {
		for _, compression := range compressions {
			e := &Encryption{
				Data:        []byte(inlineData),
				Recipient:   key,
				Signer:      tc.signer,
				Text:        tc.text,
				Compression: compression,
			}

			t.Run(tc.name+"/"+compression.String(), func(t *testing.T) {

				t.Parallel()
				checkInlineSignature(t, impl, e, tc.verifier, tc.want)
			})
		}
	}
}

// checkInlineSignature encrypts as e says, decrypts with e's recipient
// and checks the signature with verifier, which must report the error
// named want.
func checkInlineSignature(t *testing.T, impl Interface, e *Encryption, verifier []byte, want string) {

	t.Helper()

	message, err := impl.Encrypt(e)
	if err != nil {
		t.Fatalf("Encrypt() error = %v", err)
	}

	got, err := impl.Decrypt(&Decryption{Message: message, Key: e.Recipient, Verifier: verifier})
	if err != nil {
		t.Fatalf("Decrypt() error = %v", err)
	}

	if string(got.Data) != inlineData {
		t.Errorf("data = %q, want %q", got.Data, inlineData)
	}

	checkError(t, "verification", got.Verification, want)
}
