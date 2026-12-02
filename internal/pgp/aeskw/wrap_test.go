package aeskw_test

import (
	"bytes"
	"crypto/aes"
	"errors"
	"testing"

	"github.com/jonreyna/neutron/internal/pgp/aeskw"
	"github.com/jonreyna/neutron/internal/vectortest"
)

// keyWrapInputs is the inputs object of a key-wrap vector.
type keyWrapInputs struct {
	// KEKHex is the key encryption key.
	KEKHex string `json:"kek_hex"`
	// KeyDataHex is the key data to wrap.
	KeyDataHex string `json:"key_data_hex"`
}

// keyWrapExpected is the expected object of a key-wrap vector.
type keyWrapExpected struct {
	// WrappedHex is the wrapped key data.
	WrappedHex string `json:"wrapped_hex"`
}

// TestVectors checks Wrap and Unwrap against every key-wrap vector.
func TestVectors(t *testing.T) {

	t.Parallel()

	for _, v := range vectortest.Load(t, "key-wrap") {
		t.Run(v.ID, func(t *testing.T) {

			t.Parallel()

			var (
				in   keyWrapInputs
				want keyWrapExpected
			)

			v.Decode(t, &in, &want)

			kek := vectortest.Hex(t, in.KEKHex)
			data := vectortest.Hex(t, in.KeyDataHex)
			wrapped := vectortest.Hex(t, want.WrappedHex)

			got, err := aeskw.Wrap(kek, data)
			if err != nil || !bytes.Equal(got, wrapped) {
				t.Errorf("Wrap() = %X, %v, want %X", got, err, wrapped)
			}

			back, err := aeskw.Unwrap(kek, wrapped)
			if err != nil || !bytes.Equal(back, data) {
				t.Errorf("Unwrap() = %X, %v, want %X", back, err, data)
			}
		})
	}
}

// TestUnwrapIntegrity checks that flipping any bit of wrapped data, or
// unwrapping with another key, returns ErrIntegrity and no key data.
func TestUnwrapIntegrity(t *testing.T) {

	t.Parallel()

	kek := bytes.Repeat([]byte{0x42}, 16)
	data := bytes.Repeat([]byte{0x17}, 40)

	wrapped, err := aeskw.Wrap(kek, data)
	if err != nil {
		t.Fatal(err)
	}

	type testCase struct {
		name    string
		kek     []byte
		wrapped []byte
	}

	tests := make([]testCase, 0, 1+len(wrapped)*8)
	tests = append(tests, testCase{name: "the wrong key", kek: bytes.Repeat([]byte{0x43}, 16), wrapped: wrapped})

	for bit := range len(wrapped) * 8 {
		b := bytes.Clone(wrapped)
		b[bit/8] ^= 1 << (bit % 8)
		tests = append(tests, testCase{name: "flipped bit", kek: kek, wrapped: b})
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {

			t.Parallel()

			got, err := aeskw.Unwrap(tc.kek, tc.wrapped)
			if !errors.Is(err, aeskw.ErrIntegrity) || got != nil {
				t.Errorf("Unwrap() = %X, %v, want nil, %v", got, err, aeskw.ErrIntegrity)
			}
		})
	}
}

// TestErrors checks the lengths and keys Wrap and Unwrap refuse.
func TestErrors(t *testing.T) {

	t.Parallel()

	tests := []struct {
		name    string
		unwrap  bool
		kek     int
		data    int
		wantErr error
	}{
		{name: "key data under 16 octets", kek: 16, data: 8, wantErr: aeskw.ErrMalformed},
		{name: "key data not a multiple of 8", kek: 16, data: 20, wantErr: aeskw.ErrMalformed},
		{name: "wrapped data under 24 octets", unwrap: true, kek: 16, data: 16, wantErr: aeskw.ErrMalformed},
		{name: "wrapped data not a multiple of 8", unwrap: true, kek: 16, data: 25, wantErr: aeskw.ErrMalformed},
		{name: "a 15-octet key for Wrap", kek: 15, data: 16, wantErr: aes.KeySizeError(15)},
		{name: "a 15-octet key for Unwrap", unwrap: true, kek: 15, data: 24, wantErr: aes.KeySizeError(15)},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {

			t.Parallel()

			var err error

			if tc.unwrap {
				_, err = aeskw.Unwrap(make([]byte, tc.kek), make([]byte, tc.data))
			} else {
				_, err = aeskw.Wrap(make([]byte, tc.kek), make([]byte, tc.data))
			}

			if !errors.Is(err, tc.wantErr) {
				t.Errorf("error = %v, want %v", err, tc.wantErr)
			}
		})
	}
}

// FuzzUnwrap checks that Unwrap never panics and that whatever it accepts
// wraps back to the same octets.
func FuzzUnwrap(f *testing.F) {

	f.Add(make([]byte, 16), make([]byte, 24))
	f.Add(make([]byte, 32), make([]byte, 48))

	f.Fuzz(func(t *testing.T, kek, wrapped []byte) {

		data, err := aeskw.Unwrap(kek, wrapped)
		if err != nil {
			return
		}

		again, err := aeskw.Wrap(kek, data)
		if err != nil || !bytes.Equal(again, wrapped) {
			t.Fatalf("Wrap(Unwrap(%X)) = %X, %v", wrapped, again, err)
		}
	})
}
