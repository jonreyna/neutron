package keyring

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"errors"
	"math/big"
	"testing"
)

// TestDHPrime checks that dhPrimeHex was copied correctly: a typo would
// almost surely leave a number that isn't a 1024-bit safe prime.
func TestDHPrime(t *testing.T) {

	t.Parallel()

	p := dhPrime()
	q := new(big.Int).Rsh(p, 1)

	if p.BitLen() != 1024 || !p.ProbablyPrime(32) || !q.ProbablyPrime(32) {
		t.Errorf("dhPrime() isn't a 1024-bit safe prime: %d bits", p.BitLen())
	}
}

// TestDHSessionKey checks that both sides of an exchange derive the same
// key, and that public keys which would force a known shared secret are
// refused.
func TestDHSessionKey(t *testing.T) {

	t.Parallel()

	a, errA := dhKeyPair()
	b, errB := dhKeyPair()

	if errA != nil || errB != nil {
		t.Fatalf("dhKeyPair() errors = %v, %v", errA, errB)
	}

	p := dhPrime()

	tests := []struct {
		name string
		peer *big.Int
		err  error
	}{
		{name: "the other side's key", peer: b.pub},
		{name: "zero", peer: big.NewInt(0), err: errBadPublicKey},
		{name: "one", peer: big.NewInt(1), err: errBadPublicKey},
		{name: "p minus one", peer: new(big.Int).Sub(p, big.NewInt(1)), err: errBadPublicKey},
		{name: "p", peer: p, err: errBadPublicKey},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {

			t.Parallel()

			key, err := dhSessionKey(a.priv, tc.peer)
			if !errors.Is(err, tc.err) {
				t.Fatalf("dhSessionKey() error = %v, want %v", err, tc.err)
			}

			if tc.err != nil {
				return
			}

			other, err := dhSessionKey(b.priv, a.pub)
			if err != nil || !bytes.Equal(key, other) || len(key) != sessionKeyLen {
				t.Errorf("keys differ: %x and %x (%v)", key, other, err)
			}
		})
	}
}

// TestSecretSessionRoundTrip checks that secrets of every length around
// the block size decrypt to what was encrypted.
func TestSecretSessionRoundTrip(t *testing.T) {

	t.Parallel()

	s := &secretSession{key: bytes.Repeat([]byte{7}, sessionKeyLen)}

	tests := []struct {
		name string
		n    int
	}{
		{name: "empty", n: 0},
		{name: "one octet", n: 1},
		{name: "one short of a block", n: aes.BlockSize - 1},
		{name: "one block", n: aes.BlockSize},
		{name: "one over a block", n: aes.BlockSize + 1},
		{name: "a session", n: 300},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {

			t.Parallel()

			plain := bytes.Repeat([]byte{'x'}, tc.n)

			encrypted, err := s.encrypt(plain)
			if err != nil {
				t.Fatalf("encrypt() error = %v", err)
			}

			got, err := s.decrypt(encrypted.iv, encrypted.ciphertext)
			if err != nil || !bytes.Equal(got, plain) {
				t.Errorf("decrypt() = %q, %v, want %q", got, err, plain)
			}
		})
	}
}

// TestSecretSessionDecryptRejects checks that decrypt refuses inputs
// that can't be an encrypted secret.
func TestSecretSessionDecryptRejects(t *testing.T) {

	t.Parallel()

	s := &secretSession{key: bytes.Repeat([]byte{7}, sessionKeyLen)}

	encrypted, err := s.encrypt([]byte("secret"))
	if err != nil {
		t.Fatalf("encrypt() error = %v", err)
	}

	tests := []struct {
		name       string
		iv, cipher []byte
	}{
		{name: "short IV", iv: encrypted.iv[:8], cipher: encrypted.ciphertext},
		{name: "empty ciphertext", iv: encrypted.iv, cipher: nil},
		{name: "partial block", iv: encrypted.iv, cipher: encrypted.ciphertext[:aes.BlockSize-1]},
		{name: "bad padding", iv: encrypted.iv, cipher: encryptRaw(t, s.key, encrypted.iv, []byte("secret, no pad\x00\x00"))},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {

			t.Parallel()

			if got, err := s.decrypt(tc.iv, tc.cipher); !errors.Is(err, errBadSecret) {
				t.Errorf("decrypt() = %q, %v, want errBadSecret", got, err)
			}
		})
	}
}

// TestPKCS7Unpad checks which paddings are accepted.
func TestPKCS7Unpad(t *testing.T) {

	t.Parallel()

	tests := []struct {
		name string
		in   []byte
		want []byte
		ok   bool
	}{
		{name: "one octet of padding", in: []byte("abc\x01"), want: []byte("abc"), ok: true},
		{name: "a whole block of padding", in: bytes.Repeat([]byte{16}, 16), want: []byte{}, ok: true},
		{name: "empty", in: nil},
		{name: "zero", in: []byte("abc\x00")},
		{name: "over a block", in: bytes.Repeat([]byte{17}, 17)},
		{name: "longer than the input", in: []byte("\x05\x05")},
		{name: "inconsistent", in: []byte("ab\x01\x02")},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {

			t.Parallel()

			got, ok := pkcs7Unpad(tc.in)
			if ok != tc.ok || !bytes.Equal(got, tc.want) {
				t.Errorf("pkcs7Unpad(%q) = %q, %v, want %q, %v", tc.in, got, ok, tc.want, tc.ok)
			}
		})
	}
}

// encryptRaw encrypts whole blocks with AES-CBC and no padding, for
// inputs that decrypt to bad padding.
func encryptRaw(t *testing.T, key, iv, blocks []byte) []byte {

	t.Helper()

	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatalf("aes.NewCipher() error = %v", err)
	}

	out := make([]byte, len(blocks))
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(out, blocks)

	return out
}
