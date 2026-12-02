package cfb_test

import (
	"bytes"
	"crypto/rand"
	"errors"
	"testing"

	"github.com/jonreyna/neutron/internal/pgp/armor"
	"github.com/jonreyna/neutron/internal/pgp/cfb"
	"github.com/jonreyna/neutron/internal/pgp/packet"
	"github.com/jonreyna/neutron/internal/vectortest"
)

// seipdInputs is the inputs object of a seipd vector.
type seipdInputs struct {
	// Armored is the armored message holding the SEIPD packet.
	Armored string `json:"armored"`
	// SessionKeyHex is the session key.
	SessionKeyHex string `json:"session_key_hex"`
}

// seipdExpected is the expected object of a seipd vector.
type seipdExpected struct {
	// Version is the SEIPD version.
	Version int `json:"version"`
	// Cipher is the cipher: the session key's in v1, the header's in v2.
	Cipher uint8 `json:"cipher"`
	// PlaintextHex is the decrypted packets.
	PlaintextHex string `json:"plaintext_hex"`
	// MessageKeyHex is the v2 message key HKDF derives.
	MessageKeyHex string `json:"message_key_hex"`
	// IVHex is the v2 IV HKDF derives.
	IVHex string `json:"iv_hex"`
	// Error is "unsupported" when decryption must refuse the packet.
	Error string `json:"error"`
}

// TestVectors decrypts every v1 seipd vector, then encrypts its plaintext
// again with the same prefix and checks that the ciphertext is identical.
func TestVectors(t *testing.T) {

	t.Parallel()

	for _, v := range vectortest.Load(t, "seipd") {
		var (
			in   seipdInputs
			want seipdExpected
		)

		v.Decode(t, &in, &want)

		if want.Version != 1 {
			continue
		}

		t.Run(v.ID, func(t *testing.T) {

			t.Parallel()

			alg := packet.CipherAlgorithm(want.Cipher)
			key := vectortest.Hex(t, in.SessionKeyHex)
			seipd := findSEIPD(t, in.Armored)

			got, err := cfb.Open(alg, key, seipd.Data)
			if err != nil {
				t.Fatalf("Open() error = %v", err)
			}

			plaintext := vectortest.Hex(t, want.PlaintextHex)
			if !bytes.Equal(got, plaintext) {
				t.Errorf("Open() = %X, want %X", got, plaintext)
			}

			again, err := cfb.Seal(bytes.NewReader(prefixOf(t, alg, key, seipd.Data)), alg, key, plaintext)
			if err != nil || !bytes.Equal(again, seipd.Data) {
				t.Errorf("Seal() with the same prefix = %X, %v, want %X", again, err, seipd.Data)
			}
		})
	}
}

// findSEIPD returns the SEIPD packet of an armored message.
func findSEIPD(t *testing.T, armored string) *packet.SEIPD {

	t.Helper()

	block, err := armor.Decode([]byte(armored))
	if err != nil {
		t.Fatal(err)
	}

	packets, err := packet.Parse(block.Data)
	if err != nil {
		t.Fatal(err)
	}

	for _, p := range packets {
		if s, ok := p.(*packet.SEIPD); ok {
			return s
		}
	}

	t.Fatal("found no SEIPD packet")

	return nil
}

// prefixOf decrypts the random prefix at the start of a v1 SEIPD body.
func prefixOf(t *testing.T, alg packet.CipherAlgorithm, key, data []byte) []byte {

	t.Helper()

	block, err := alg.NewBlock(key)
	if err != nil {
		t.Fatal(err)
	}

	prefix := make([]byte, block.BlockSize())
	cfb.NewDecrypter(block, make([]byte, block.BlockSize())).XORKeyStream(prefix, data[:len(prefix)])

	return prefix
}

// TestOpenIntegrity checks that flipping any bit of a sealed body, or
// cutting it short, returns ErrIntegrity and no plaintext.
func TestOpenIntegrity(t *testing.T) {

	t.Parallel()

	key := bytes.Repeat([]byte{1}, 32)

	sealed, err := cfb.Seal(rand.Reader, packet.CipherAES256, key, []byte("integrity"))
	if err != nil {
		t.Fatal(err)
	}

	type testCase struct {
		name string
		data []byte
	}

	tests := make([]testCase, 0, len(sealed)*8+5)

	for bit := range len(sealed) * 8 {
		b := bytes.Clone(sealed)
		b[bit/8] ^= 1 << (bit % 8)
		tests = append(tests, testCase{name: "flipped bit", data: b})
	}

	for _, n := range []int{0, 17, 18 + 21, len(sealed) - 1} {
		tests = append(tests, testCase{name: "truncated", data: sealed[:n]})
	}

	tests = append(tests, testCase{name: "extended", data: append(bytes.Clone(sealed), 0)})

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {

			t.Parallel()

			got, err := cfb.Open(packet.CipherAES256, key, tc.data)
			if !errors.Is(err, cfb.ErrIntegrity) || got != nil {
				t.Errorf("Open() = %q, %v, want nil, %v", got, err, cfb.ErrIntegrity)
			}
		})
	}
}

// TestRoundTrip checks that Open returns what Seal was given, for every
// AES key size and lengths around the block size.
func TestRoundTrip(t *testing.T) {

	t.Parallel()

	tests := []struct {
		name string
		alg  packet.CipherAlgorithm
	}{
		{name: "AES-128", alg: packet.CipherAES128},
		{name: "AES-192", alg: packet.CipherAES192},
		{name: "AES-256", alg: packet.CipherAES256},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {

			t.Parallel()

			key := bytes.Repeat([]byte{3}, tc.alg.KeySize())

			for _, n := range []int{0, 1, 15, 16, 17, 31, 32, 33, 1000} {
				plaintext := bytes.Repeat([]byte{'x'}, n)

				sealed, err := cfb.Seal(rand.Reader, tc.alg, key, plaintext)
				if err != nil {
					t.Fatal(err)
				}

				if want := 16 + 2 + n + 22; len(sealed) != want {
					t.Errorf("Seal(%d octets) is %d octets, want %d", n, len(sealed), want)
				}

				got, err := cfb.Open(tc.alg, key, sealed)
				if err != nil || !bytes.Equal(got, plaintext) {
					t.Errorf("Open(Seal(%d octets)) = %d octets, %v", n, len(got), err)
				}
			}
		})
	}
}

// TestErrors checks the ciphers and keys Seal and Open refuse.
func TestErrors(t *testing.T) {

	t.Parallel()

	tests := []struct {
		name    string
		alg     packet.CipherAlgorithm
		key     []byte
		wantErr error
	}{
		{name: "CAST5", alg: packet.CipherCAST5, key: make([]byte, 16), wantErr: packet.ErrUnsupported},
		{name: "an unknown cipher", alg: 99, key: make([]byte, 16), wantErr: packet.ErrUnsupported},
		{name: "a short key", alg: packet.CipherAES256, key: make([]byte, 16), wantErr: packet.ErrMalformed},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {

			t.Parallel()

			if _, err := cfb.Seal(rand.Reader, tc.alg, tc.key, nil); !errors.Is(err, tc.wantErr) {
				t.Errorf("Seal() error = %v, want %v", err, tc.wantErr)
			}

			if _, err := cfb.Open(tc.alg, tc.key, make([]byte, 64)); !errors.Is(err, tc.wantErr) {
				t.Errorf("Open() error = %v, want %v", err, tc.wantErr)
			}
		})
	}
}

// FuzzOpen checks that Open never panics and, when it accepts a body,
// that sealing the plaintext again with the same prefix gives the same
// body.
func FuzzOpen(f *testing.F) {

	key := bytes.Repeat([]byte{5}, 16)

	sealed, err := cfb.Seal(rand.Reader, packet.CipherAES128, key, []byte("seed"))
	if err != nil {
		f.Fatal(err)
	}

	f.Add(sealed)
	f.Add(make([]byte, 40))

	f.Fuzz(func(t *testing.T, data []byte) {

		got, err := cfb.Open(packet.CipherAES128, key, data)
		if err != nil {
			if got != nil {
				t.Fatal("Open() returned plaintext with an error")
			}

			return
		}

		prefix := prefixOf(t, packet.CipherAES128, key, data)

		again, err := cfb.Seal(bytes.NewReader(prefix), packet.CipherAES128, key, got)
		if err != nil || !bytes.Equal(again, data) {
			t.Fatalf("Seal(Open(%X)) = %X, %v", data, again, err)
		}
	})
}
