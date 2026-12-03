package pkcs1_test

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"errors"
	"math/big"
	"testing"

	"github.com/jonreyna/neutron/internal/pgp/packet"
	"github.com/jonreyna/neutron/internal/pgp/pkcs1"
)

// testBits is the size of the keys the tests generate.
const testBits = 2048

// newTestKey returns a new throwaway RSA key.
func newTestKey(tb testing.TB) *rsa.PrivateKey {

	tb.Helper()

	priv, err := rsa.GenerateKey(rand.Reader, testBits)
	if err != nil {
		tb.Fatal(err)
	}

	return priv
}

// mpis returns the wire form of one MPI per value.
func mpis(tb testing.TB, values ...*big.Int) []byte {

	tb.Helper()

	var out []byte

	for _, v := range values {
		m, err := packet.NewMPI(v.Bytes())
		if err != nil {
			tb.Fatal(err)
		}

		out = m.Append(out)
	}

	return out
}

// secretFields returns priv's OpenPGP secret fields: d, p, q and u.
func secretFields(tb testing.TB, priv *rsa.PrivateKey) []byte {

	tb.Helper()

	p, q := priv.Primes[0], priv.Primes[1]

	return mpis(tb, priv.D, p, q, new(big.Int).ModInverse(p, q))
}

// TestParsePublic checks the modulus and exponent limits.
func TestParsePublic(t *testing.T) {

	t.Parallel()

	priv := newTestKey(t)
	n := priv.N.Bytes()
	tooBig := append([]byte{0x80}, make([]byte, 8192/8)...)

	tests := []struct {
		name    string
		n, e    []byte
		wantErr error
	}{
		{name: "2048 bits, e 65537", n: n, e: []byte{1, 0, 1}},
		{name: "1024 bits", n: n[:128], e: []byte{1, 0, 1}, wantErr: packet.ErrUnsupported},
		{name: "more than 8192 bits", n: tooBig, e: []byte{1, 0, 1}, wantErr: packet.ErrUnsupported},
		{name: "e of 1", n: n, e: []byte{1}, wantErr: packet.ErrMalformed},
		{name: "even e", n: n, e: []byte{1, 0, 0}, wantErr: packet.ErrMalformed},
		{name: "e of 2^31 + 1", n: n, e: []byte{0x80, 0, 0, 1}, wantErr: packet.ErrMalformed},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {

			t.Parallel()

			pub, err := pkcs1.ParsePublic(tc.n, tc.e)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("ParsePublic() error = %v, want %v", err, tc.wantErr)
			}

			if tc.wantErr == nil && (pub.N.Cmp(priv.N) != 0 || pub.E != priv.E) {
				t.Errorf("ParsePublic() = %v, want the test key", pub)
			}
		})
	}
}

// TestParsePrivate checks that secret fields must belong to the public
// key and have exactly the four MPIs.
func TestParsePrivate(t *testing.T) {

	t.Parallel()

	priv := newTestKey(t)
	other := newTestKey(t)
	p, q := priv.Primes[0], priv.Primes[1]
	u := new(big.Int).ModInverse(p, q)

	tests := []struct {
		name    string
		fields  []byte
		wantErr error
	}{
		{name: "its own fields", fields: secretFields(t, priv)},
		{name: "another key's fields", fields: secretFields(t, other), wantErr: packet.ErrMalformed},
		{name: "d plus 2", fields: mpis(t, new(big.Int).Add(priv.D, big.NewInt(2)), p, q, u), wantErr: packet.ErrMalformed},
		{name: "p and q swapped", fields: mpis(t, priv.D, q, p, u), wantErr: packet.ErrMalformed},
		{name: "a trailing octet", fields: append(secretFields(t, priv), 0), wantErr: packet.ErrMalformed},
		{name: "three MPIs", fields: mpis(t, priv.D, p, q), wantErr: packet.ErrMalformed},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {

			t.Parallel()

			got, err := pkcs1.ParsePrivate(&priv.PublicKey, tc.fields)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("ParsePrivate() error = %v, want %v", err, tc.wantErr)
			}

			if tc.wantErr == nil && got.D.Cmp(priv.D) != 0 {
				t.Error("ParsePrivate() returned another key")
			}
		})
	}
}

// TestDecrypt checks PKCS #1 v1.5 decryption of a PKESK's field, and
// that every failure to decrypt is the same error.
func TestDecrypt(t *testing.T) {

	t.Parallel()

	priv := newTestKey(t)
	other := newTestKey(t)
	plain := []byte("\x09session key of thirty-two bytes!\x0b\xb8")

	//nolint:staticcheck // SA1019: the test plays an OpenPGP sender, which uses PKCS #1 v1.5
	ct, err := rsa.EncryptPKCS1v15(rand.Reader, &priv.PublicKey, plain)
	if err != nil {
		t.Fatal(err)
	}

	short := ciphertextWithLeadingZero(t, &priv.PublicKey, plain)

	flipped := append([]byte(nil), ct...)
	flipped[len(flipped)/2] ^= 1
	tooLong := append([]byte{1}, ct...)

	tests := []struct {
		name    string
		key     *rsa.PrivateKey
		fields  []byte
		wantErr error
	}{
		{name: "its own key", key: priv, fields: mpis(t, new(big.Int).SetBytes(ct))},
		{name: "a value shorter than the modulus, as an MPI drops leading zeros", key: priv,
			fields: mpis(t, new(big.Int).SetBytes(short))},
		{name: "another key", key: other, fields: mpis(t, new(big.Int).SetBytes(ct)), wantErr: pkcs1.ErrDecrypt},
		{name: "a flipped bit", key: priv, fields: mpis(t, new(big.Int).SetBytes(flipped)), wantErr: pkcs1.ErrDecrypt},
		{name: "longer than the modulus", key: priv, fields: mpis(t, new(big.Int).SetBytes(tooLong)), wantErr: packet.ErrMalformed},
		{name: "a truncated MPI", key: priv, fields: mpis(t, new(big.Int).SetBytes(ct))[:100], wantErr: packet.ErrMalformed},
		{name: "two MPIs", key: priv, fields: mpis(t, big.NewInt(1), big.NewInt(1)), wantErr: packet.ErrMalformed},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {

			t.Parallel()

			got, err := pkcs1.Decrypt(tc.key, tc.fields)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("Decrypt() error = %v, want %v", err, tc.wantErr)
			}

			if errors.Is(tc.wantErr, pkcs1.ErrDecrypt) && err.Error() != pkcs1.ErrDecrypt.Error() {
				t.Errorf("Decrypt() error = %q, want exactly %q, with nothing about the padding", err, pkcs1.ErrDecrypt)
			}

			if tc.wantErr == nil && !bytes.Equal(got, plain) {
				t.Errorf("Decrypt() = %q, want %q", got, plain)
			}
		})
	}
}

// TestVerify checks PKCS #1 v1.5 signature verification.
func TestVerify(t *testing.T) {

	t.Parallel()

	priv := newTestKey(t)
	digest := sha256.Sum256([]byte("signed data"))

	sig, err := rsa.SignPKCS1v15(nil, priv, crypto.SHA256, digest[:])
	if err != nil {
		t.Fatal(err)
	}

	zeroDigest := sha256.Sum256(messageWithLeadingZero(t, priv))

	zeroSig, err := rsa.SignPKCS1v15(nil, priv, crypto.SHA256, zeroDigest[:])
	if err != nil {
		t.Fatal(err)
	}

	changed := sha256.Sum256([]byte("changed data"))

	tests := []struct {
		name    string
		hash    crypto.Hash
		digest  []byte
		sig     []byte
		wantErr error
	}{
		{name: "valid", hash: crypto.SHA256, digest: digest[:], sig: sig},
		{name: "a value shorter than the modulus, as an MPI drops leading zeros", hash: crypto.SHA256,
			digest: zeroDigest[:], sig: new(big.Int).SetBytes(zeroSig).Bytes()},
		{name: "changed data", hash: crypto.SHA256, digest: changed[:], sig: sig, wantErr: pkcs1.ErrBadSignature},
		{name: "another hash named", hash: crypto.SHA512, digest: digest[:], sig: sig, wantErr: pkcs1.ErrBadSignature},
		{name: "longer than the modulus", hash: crypto.SHA256, digest: digest[:], sig: append([]byte{1}, sig...),
			wantErr: packet.ErrMalformed},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {

			t.Parallel()

			if err := pkcs1.Verify(&priv.PublicKey, tc.hash, tc.digest, tc.sig); !errors.Is(err, tc.wantErr) {
				t.Errorf("Verify() error = %v, want %v", err, tc.wantErr)
			}
		})
	}
}

// ciphertextWithLeadingZero encrypts plain to pub until the ciphertext's
// first octet is zero, so its MPI is shorter than the modulus.
func ciphertextWithLeadingZero(tb testing.TB, pub *rsa.PublicKey, plain []byte) []byte {

	tb.Helper()

	for range 1 << 16 {
		//nolint:staticcheck // SA1019: the test plays an OpenPGP sender, which uses PKCS #1 v1.5
		ct, err := rsa.EncryptPKCS1v15(rand.Reader, pub, plain)
		if err != nil {
			tb.Fatal(err)
		}

		if ct[0] == 0 {
			return ct
		}
	}

	tb.Fatal("no ciphertext with a leading zero octet")

	return nil
}

// messageWithLeadingZero returns a message whose SHA-256 PKCS #1 v1.5
// signature by priv starts with a zero octet, so its MPI is shorter than
// the modulus. The signature is deterministic, so callers sign it again.
func messageWithLeadingZero(tb testing.TB, priv *rsa.PrivateKey) []byte {

	tb.Helper()

	for i := range 1 << 16 {
		msg := []byte{byte(i), byte(i >> 8)}
		sum := sha256.Sum256(msg)

		s, err := rsa.SignPKCS1v15(nil, priv, crypto.SHA256, sum[:])
		if err != nil {
			tb.Fatal(err)
		}

		if s[0] == 0 {
			return msg
		}
	}

	tb.Fatal("no signature with a leading zero octet")

	return nil
}
