package x25519_test

import (
	"bytes"
	"crypto/rand"
	"errors"
	"testing"

	"github.com/jonreyna/neutron/internal/pgp/aeskw"
	"github.com/jonreyna/neutron/internal/pgp/packet"
	"github.com/jonreyna/neutron/internal/pgp/x25519"
)

// newTestParams returns the KDF parameters RFC 9580 recommends for
// Curve25519Legacy, with a made-up v4 fingerprint.
func newTestParams() *x25519.Params {
	return &x25519.Params{Hash: packet.HashSHA256, Cipher: packet.CipherAES128, Fingerprint: bytes.Repeat([]byte{0xAB}, 20)}
}

// TestRoundTrip checks that Decrypt returns what Encrypt was given, for
// the session key encodings of v3 and v6 PKESKs and every KEK size.
func TestRoundTrip(t *testing.T) {

	t.Parallel()

	tests := []struct {
		name   string
		hash   packet.HashAlgorithm
		cipher packet.CipherAlgorithm
		m      []byte
	}{
		{name: "v3 AES-256 session key", hash: packet.HashSHA256, cipher: packet.CipherAES128,
			m: append(append([]byte{9}, bytes.Repeat([]byte{1}, 32)...), 0, 32)},
		{name: "v6 AES-256 session key", hash: packet.HashSHA256, cipher: packet.CipherAES128,
			m: append(bytes.Repeat([]byte{1}, 32), 0, 32)},
		{name: "v3 AES-128 session key", hash: packet.HashSHA384, cipher: packet.CipherAES192,
			m: append(append([]byte{7}, bytes.Repeat([]byte{2}, 16)...), 0, 32)},
		{name: "SHA2-512 with AES-256", hash: packet.HashSHA512, cipher: packet.CipherAES256,
			m: bytes.Repeat([]byte{3}, 16)},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {

			t.Parallel()

			key, err := x25519.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}

			p := newTestParams()
			p.Hash, p.Cipher = tc.hash, tc.cipher

			c, err := x25519.Encrypt(rand.Reader, key.Point, p, tc.m)
			if err != nil {
				t.Fatal(err)
			}

			if len(c.Ephemeral) != 33 || c.Ephemeral[0] != 0x40 || len(c.Wrapped)%8 != 0 {
				t.Errorf("Encrypt() = %X, %X: wrong wire forms", c.Ephemeral, c.Wrapped)
			}

			fields, err := c.AppendFields(nil)
			if err != nil {
				t.Fatal(err)
			}

			parsed, err := x25519.ParseCiphertext(fields)
			if err != nil {
				t.Fatal(err)
			}

			got, err := x25519.Decrypt(key.Secret, parsed, p)
			if err != nil || !bytes.Equal(got, tc.m) {
				t.Errorf("Decrypt(Encrypt(%X)) = %X, %v", tc.m, got, err)
			}
		})
	}
}

// TestDecryptFailures checks that the wrong key, another fingerprint or
// changed data fail the key wrap's integrity check.
func TestDecryptFailures(t *testing.T) {

	t.Parallel()

	key, err := x25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	other, err := x25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	m := append(append([]byte{9}, bytes.Repeat([]byte{5}, 32)...), 0, 160)

	c, err := x25519.Encrypt(rand.Reader, key.Point, newTestParams(), m)
	if err != nil {
		t.Fatal(err)
	}

	otherFingerprint := newTestParams()
	otherFingerprint.Fingerprint = bytes.Repeat([]byte{0xCD}, 20)

	flipped := &x25519.Ciphertext{Ephemeral: c.Ephemeral, Wrapped: bytes.Clone(c.Wrapped)}
	flipped.Wrapped[3] ^= 1

	tests := []struct {
		name   string
		secret []byte
		c      *x25519.Ciphertext
		params *x25519.Params
	}{
		{name: "another secret key", secret: other.Secret, c: c, params: newTestParams()},
		{name: "another fingerprint", secret: key.Secret, c: c, params: otherFingerprint},
		{name: "a flipped bit", secret: key.Secret, c: flipped, params: newTestParams()},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {

			t.Parallel()

			got, err := x25519.Decrypt(tc.secret, tc.c, tc.params)
			if !errors.Is(err, aeskw.ErrIntegrity) || got != nil {
				t.Errorf("Decrypt() = %X, %v, want nil, %v", got, err, aeskw.ErrIntegrity)
			}
		})
	}
}

// TestErrors checks the parameters and wire forms Encrypt and Decrypt
// refuse.
func TestErrors(t *testing.T) {

	t.Parallel()

	key, err := x25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	point := key.Point

	tests := []struct {
		name    string
		point   []byte
		hash    packet.HashAlgorithm
		cipher  packet.CipherAlgorithm
		wantErr error
	}{
		{name: "SHA-1 in the KDF", point: point, hash: packet.HashSHA1, cipher: packet.CipherAES128,
			wantErr: packet.ErrUnsupported},
		{name: "CAST5 as the KEK", point: point, hash: packet.HashSHA256, cipher: packet.CipherCAST5,
			wantErr: packet.ErrUnsupported},
		{name: "a point without its prefix", point: point[1:], hash: packet.HashSHA256,
			cipher: packet.CipherAES128, wantErr: packet.ErrMalformed},
		{name: "a point with another prefix", point: append([]byte{0x04}, point[1:]...), hash: packet.HashSHA256,
			cipher: packet.CipherAES128, wantErr: packet.ErrMalformed},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {

			t.Parallel()

			p := newTestParams()
			p.Hash, p.Cipher = tc.hash, tc.cipher

			if _, err := x25519.Encrypt(rand.Reader, tc.point, p, make([]byte, 35)); !errors.Is(err, tc.wantErr) {
				t.Errorf("Encrypt() error = %v, want %v", err, tc.wantErr)
			}

			c := &x25519.Ciphertext{Ephemeral: tc.point, Wrapped: make([]byte, 40)}
			if _, err := x25519.Decrypt(key.Secret, c, p); !errors.Is(err, tc.wantErr) {
				t.Errorf("Decrypt() error = %v, want %v", err, tc.wantErr)
			}
		})
	}
}

// TestParseParams checks reading KDF parameters from key material.
func TestParseParams(t *testing.T) {

	t.Parallel()

	oid := []byte{0x2B, 0x06, 0x01, 0x04, 0x01, 0x97, 0x55, 0x01, 0x05, 0x01}

	tests := []struct {
		name    string
		m       packet.KeyMaterial
		want    *x25519.Params
		wantErr error
	}{
		{
			name: "Curve25519Legacy with SHA2-256 and AES-128",
			m:    packet.KeyMaterial{OID: oid, KDF: []byte{1, 8, 7}},
			want: &x25519.Params{Hash: packet.HashSHA256, Cipher: packet.CipherAES128, Fingerprint: []byte{1}},
		},
		{
			name:    "NIST P-256",
			m:       packet.KeyMaterial{OID: []byte{0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07}, KDF: []byte{1, 8, 7}},
			wantErr: packet.ErrUnsupported,
		},
		{name: "a short KDF field", m: packet.KeyMaterial{OID: oid, KDF: []byte{1, 8}}, wantErr: packet.ErrMalformed},
		{name: "a reserved value", m: packet.KeyMaterial{OID: oid, KDF: []byte{2, 8, 7}}, wantErr: packet.ErrMalformed},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {

			t.Parallel()

			got, err := x25519.ParseParams(&tc.m, []byte{1})
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("ParseParams() error = %v, want %v", err, tc.wantErr)
			}

			if tc.want != nil && (got.Hash != tc.want.Hash || got.Cipher != tc.want.Cipher ||
				!bytes.Equal(got.Fingerprint, tc.want.Fingerprint)) {
				t.Errorf("ParseParams() = %+v, want %+v", got, tc.want)
			}
		})
	}
}

// TestGenerateKeyForm checks that generated secret keys have the MPI form
// RFC 9580 §5.5.5.6.1.1 requires: divisible by 8, at least 2^254 and
// less than 2^255.
func TestGenerateKeyForm(t *testing.T) {

	t.Parallel()

	for range 100 {
		key, err := x25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}

		if len(key.Secret) != 32 || key.Secret[0]&0xC0 != 0x40 || key.Secret[31]&7 != 0 {
			t.Fatalf("secret %X isn't clamped", key.Secret)
		}

		if len(key.Point) != 33 || key.Point[0] != 0x40 {
			t.Fatalf("point %X isn't in its wire form", key.Point)
		}
	}
}

// TestParseCiphertext checks the PKESK field shapes ParseCiphertext
// refuses.
func TestParseCiphertext(t *testing.T) {

	t.Parallel()

	tests := []struct {
		name   string
		fields []byte
	}{
		{name: "empty", fields: nil},
		{name: "a bit count past the end", fields: []byte{0x01, 0x07, 0x40}},
		{name: "no wrapped key length", fields: []byte{0x00, 0x07, 0x40}},
		{name: "a wrapped key length past the end", fields: []byte{0x00, 0x07, 0x40, 0x05, 1, 2}},
		{name: "data after the wrapped key", fields: []byte{0x00, 0x07, 0x40, 0x01, 1, 2}},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {

			t.Parallel()

			if _, err := x25519.ParseCiphertext(tc.fields); !errors.Is(err, packet.ErrMalformed) {
				t.Errorf("ParseCiphertext(%X) error = %v, want %v", tc.fields, err, packet.ErrMalformed)
			}
		})
	}

	t.Run("a wrapped key over 254 octets", func(t *testing.T) {

		t.Parallel()

		c := &x25519.Ciphertext{Ephemeral: []byte{0x40}, Wrapped: make([]byte, 255)}
		if _, err := c.AppendFields(nil); !errors.Is(err, packet.ErrMalformed) {
			t.Errorf("AppendFields() error = %v, want %v", err, packet.ErrMalformed)
		}
	})
}
