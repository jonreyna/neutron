package x25519

import (
	"bytes"
	"crypto/ecdh"
	"slices"
	"testing"

	"github.com/jonreyna/neutron/internal/pgp/packet"
	"github.com/jonreyna/neutron/internal/vectortest"
)

// x25519Inputs is the inputs object of an x25519 vector.
type x25519Inputs struct {
	// PrivateNativeHex is a private key in RFC 7748's little-endian form.
	PrivateNativeHex string `json:"private_native_hex"`
	// PublicNativeHex is the other party's public key.
	PublicNativeHex string `json:"public_native_hex"`
}

// x25519Expected is the expected object of an x25519 vector.
type x25519Expected struct {
	// SharedHex is the shared secret.
	SharedHex string `json:"shared_hex"`
}

// TestSharedSecretVectors checks that sharedSecret reverses the MPI form
// of a secret key correctly, with RFC 7748's test keys.
func TestSharedSecretVectors(t *testing.T) {

	t.Parallel()

	for _, v := range vectortest.Load(t, "x25519") {
		t.Run(v.ID, func(t *testing.T) {

			t.Parallel()

			var (
				in   x25519Inputs
				want x25519Expected
			)

			v.Decode(t, &in, &want)

			secret := vectortest.Hex(t, in.PrivateNativeHex)
			slices.Reverse(secret)

			pub, err := ecdh.X25519().NewPublicKey(vectortest.Hex(t, in.PublicNativeHex))
			if err != nil {
				t.Fatal(err)
			}

			got, err := sharedSecret(secret, pub)
			if err != nil {
				t.Fatal(err)
			}

			if shared := vectortest.Hex(t, want.SharedHex); !bytes.Equal(got, shared) {
				t.Errorf("sharedSecret() = %X, want %X", got, shared)
			}
		})
	}
}

// TestKDFParamSize checks the KDF parameter length RFC 9580 §11.5 gives
// for a v4 Curve25519Legacy key: 56 octets.
func TestKDFParamSize(t *testing.T) {

	t.Parallel()

	p := &Params{Hash: packet.HashSHA256, Cipher: packet.CipherAES128, Fingerprint: make([]byte, 20)}
	if n := len(p.kdfParam()); n != 56 {
		t.Errorf("kdfParam() is %d octets, want 56", n)
	}
}

// TestUnpad checks that unpad reverses pad and refuses bad padding.
func TestUnpad(t *testing.T) {

	t.Parallel()

	for n := range 20 {
		m := bytes.Repeat([]byte{0xEE}, n)

		padded := pad(m)
		if len(padded)%padBlock != 0 || len(padded) <= n {
			t.Fatalf("pad(%d octets) = %d octets", n, len(padded))
		}

		got, err := unpad(padded)
		if err != nil || !bytes.Equal(got, m) {
			t.Fatalf("unpad(pad(%d octets)) = %X, %v", n, got, err)
		}
	}

	tests := []struct {
		name   string
		padded []byte
	}{
		{name: "empty", padded: nil},
		{name: "a zero pad octet", padded: []byte{1, 2, 3, 4, 5, 6, 7, 0}},
		{name: "a pad over 8", padded: bytes.Repeat([]byte{9}, 16)},
		{name: "mixed pad octets", padded: []byte{1, 2, 3, 4, 5, 3, 2, 3}},
		{name: "a pad longer than the data", padded: []byte{4, 4}},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {

			t.Parallel()

			if _, err := unpad(tc.padded); err == nil {
				t.Errorf("unpad(%X) accepted bad padding", tc.padded)
			}
		})
	}
}
