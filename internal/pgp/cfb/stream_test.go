package cfb_test

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"testing"

	"github.com/jonreyna/neutron/internal/pgp/cfb"
)

// TestStreamMatchesStandardCFB checks the streams against the standard
// library's deprecated CFB, an implementation this package didn't write,
// over many lengths and ways of splitting the input.
func TestStreamMatchesStandardCFB(t *testing.T) {

	t.Parallel()

	block, err := aes.NewCipher(bytes.Repeat([]byte{7}, 32))
	if err != nil {
		t.Fatal(err)
	}

	iv := bytes.Repeat([]byte{9}, aes.BlockSize)

	tests := []struct {
		name  string
		split int
	}{
		{name: "one call", split: 1 << 20},
		{name: "one octet at a time", split: 1},
		{name: "five octets at a time", split: 5},
		{name: "a block at a time", split: aes.BlockSize},
		{name: "seventeen octets at a time", split: 17},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {

			t.Parallel()

			pattern := bytes.Repeat([]byte("0123456789abcdef"), 7)

			for n := range 100 {
				src := pattern[:n]

				//nolint:forbidigo,staticcheck // the deprecated standard CFB is this test's oracle
				want := xor(cipher.NewCFBEncrypter(block, iv), src, n)
				if got := xor(cfb.NewEncrypter(block, iv), src, tc.split); !bytes.Equal(got, want) {
					t.Fatalf("encrypt %d octets: got %X, want %X", n, got, want)
				}

				if got := xor(cfb.NewDecrypter(block, iv), want, tc.split); !bytes.Equal(got, src) {
					t.Fatalf("decrypt %d octets: got %X, want %X", n, got, src)
				}
			}
		})
	}
}

// xor runs s over src in calls of at most split octets, in place on a
// copy.
func xor(s cipher.Stream, src []byte, split int) []byte {

	out := bytes.Clone(src)

	for rest := out; len(rest) > 0; {
		n := min(split, len(rest))
		s.XORKeyStream(rest[:n], rest[:n])
		rest = rest[n:]
	}

	return out
}
