package s2k_test

import (
	"bytes"
	"errors"
	"fmt"
	"testing"

	"github.com/jonreyna/neutron/internal/pgp/packet"
	"github.com/jonreyna/neutron/internal/pgp/s2k"
	"github.com/jonreyna/neutron/internal/vectortest"
)

// s2kInputs is the inputs object of an s2k vector.
type s2kInputs struct {
	// Passphrase is the passphrase.
	Passphrase string `json:"passphrase"`
	// SpecifierHex is the S2K Specifier's wire form.
	SpecifierHex string `json:"specifier_hex"`
	// KeySize is the key size in octets.
	KeySize int `json:"key_size"`
}

// s2kExpected is the expected object of an s2k vector.
type s2kExpected struct {
	// KeyHex is the derived key.
	KeyHex string `json:"key_hex"`
}

// TestVectors derives the key of every s2k vector.
func TestVectors(t *testing.T) {

	t.Parallel()

	for _, v := range vectortest.Load(t, "s2k") {
		t.Run(v.ID, func(t *testing.T) {

			t.Parallel()

			var (
				in   s2kInputs
				want s2kExpected
			)

			v.Decode(t, &in, &want)

			spec := parseSpec(t, vectortest.Hex(t, in.SpecifierHex))

			got, err := s2k.Derive(&spec, []byte(in.Passphrase), in.KeySize)
			if err != nil {
				t.Fatalf("Derive() error = %v", err)
			}

			if key := vectortest.Hex(t, want.KeyHex); !bytes.Equal(got, key) {
				t.Errorf("Derive() = %X, want %X", got, key)
			}
		})
	}
}

// parseSpec parses a whole S2K Specifier.
func parseSpec(t *testing.T, data []byte) packet.S2K {

	t.Helper()

	spec, n, err := packet.ParseS2K(data)
	if err != nil || n != len(data) {
		t.Fatalf("ParseS2K(%X) = %d octets, %v; want %d octets", data, n, err, len(data))
	}

	return spec
}

// TestDeriveErrors checks the specifiers and sizes Derive refuses.
func TestDeriveErrors(t *testing.T) {

	t.Parallel()

	salt := make([]byte, 8)

	tests := []struct {
		name    string
		spec    packet.S2K
		size    int
		wantErr error
	}{
		{
			name: "Argon2 is behind its gate",
			spec: packet.S2K{Type: packet.S2KArgon2, Salt: make([]byte, 16), Passes: 1, Parallelism: 1,
				MemoryExponent: 3},
			size:    32,
			wantErr: packet.ErrUnsupported,
		},
		{name: "an unknown type", spec: packet.S2K{Type: 2}, size: 32, wantErr: packet.ErrUnsupported},
		{name: "MD5", spec: packet.S2K{Type: packet.S2KSimple, Hash: packet.HashMD5}, size: 16,
			wantErr: packet.ErrUnsupported},
		{name: "a short salt", spec: packet.S2K{Type: packet.S2KSalted, Hash: packet.HashSHA256, Salt: salt[:7]},
			size: 16, wantErr: packet.ErrMalformed},
		{name: "a missing salt", spec: packet.S2K{Type: packet.S2KIteratedSalted, Hash: packet.HashSHA256},
			size: 16, wantErr: packet.ErrMalformed},
		{name: "a zero size", spec: packet.S2K{Type: packet.S2KSimple, Hash: packet.HashSHA256}, size: 0,
			wantErr: packet.ErrMalformed},
		{name: "a size over 64", spec: packet.S2K{Type: packet.S2KSimple, Hash: packet.HashSHA256}, size: 65,
			wantErr: packet.ErrMalformed},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {

			t.Parallel()

			if _, err := s2k.Derive(&tc.spec, []byte("pw"), tc.size); !errors.Is(err, tc.wantErr) {
				t.Errorf("Derive() error = %v, want %v", err, tc.wantErr)
			}
		})
	}
}

// TestDeriveCountBoundaries checks that an iterated derivation equals a
// salted one whose input is the repeated salt and passphrase, cut at the
// octet count, around the boundaries of Derive's internal chunks.
func TestDeriveCountBoundaries(t *testing.T) {

	t.Parallel()

	salt := []byte("saltsalt")
	pass := []byte("passphrase")
	unit := append(append([]byte(nil), salt...), pass...)

	for _, c := range []uint8{0, 1, 15, 16, 17, 0x60, 0x7F, 0x80} {
		spec := packet.S2K{Type: packet.S2KIteratedSalted, Hash: packet.HashSHA256, Salt: salt, Count: c}
		count := spec.OctetCount()

		t.Run(fmt.Sprintf("count %d", count), func(t *testing.T) {

			t.Parallel()

			input := bytes.Repeat(unit, count/len(unit)+1)[:count]

			got, err := s2k.Derive(&spec, pass, 32)
			if err != nil {
				t.Fatal(err)
			}

			h, err := packet.HashSHA256.New()
			if err != nil {
				t.Fatal(err)
			}

			h.Write(input)

			if want := h.Sum(nil); !bytes.Equal(got, want) {
				t.Errorf("count %d: Derive() = %X, want %X", count, got, want)
			}
		})
	}
}

// FuzzDerive checks that Derive never panics on a parsed specifier and
// returns exactly the size asked for.
func FuzzDerive(f *testing.F) {

	f.Add([]byte{3, 8, 1, 2, 3, 4, 5, 6, 7, 8, 0x60}, []byte("password"), uint8(32))
	f.Add([]byte{1, 2, 1, 2, 3, 4, 5, 6, 7, 8}, []byte(""), uint8(16))
	f.Add([]byte{0, 10}, []byte("pw"), uint8(64))

	f.Fuzz(func(t *testing.T, specifier, passphrase []byte, size uint8) {

		spec, _, err := packet.ParseS2K(specifier)
		if err != nil || spec.OctetCount() > 1<<20 {
			return
		}

		key, err := s2k.Derive(&spec, passphrase, int(size))
		if err == nil && len(key) != int(size) {
			t.Fatalf("Derive() returned %d octets, want %d", len(key), size)
		}
	})
}
