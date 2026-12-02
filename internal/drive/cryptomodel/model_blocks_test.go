package cryptomodel_test

import (
	"crypto/rand"
	"fmt"
	"testing"

	"github.com/jonreyna/neutron/internal/drive/cryptomodel"
	"github.com/jonreyna/neutron/internal/testutil"
)

// TestEncryptBlockAllocs bounds what EncryptBlock allocates for a 1 MiB
// block with each writer: the ciphertext, the trial decryption's
// plaintext, and small change. Before the in-place framing it allocated
// six times the block; a bound of 2.5 fails on any extra copy.
//
//nolint:paralleltest // testutil.AllocatedBytes reads the process-wide allocation counter
func TestEncryptBlockAllocs(t *testing.T) {

	if testutil.RaceEnabled {
		t.Skip("the race detector changes what allocates")
	}

	const size = 1 << 20

	plaintext := make([]byte, size)
	if _, err := rand.Read(plaintext); err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name   string
		legacy bool
	}{
		{name: "aead", legacy: false},
		{name: "legacy", legacy: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {

			f := newBlockFixture(t, cryptomodel.New(&cryptomodel.ModelConfig{LegacyMode: tc.legacy}))
			got := testutil.AllocatedBytes(3, func() { f.encrypt(t, plaintext) })

			if limit := uint64(size) * 5 / 2; got > limit {
				t.Errorf("EncryptBlock() allocated %d bytes for a %d-byte block, want at most %d (2.5x)", got, size, limit)
			}
		})
	}
}

// BenchmarkModel_EncryptBlock measures time and allocations to encrypt
// one 1 MiB and one 4 MiB block with each writer.
func BenchmarkModel_EncryptBlock(b *testing.B) {

	writers := []struct {
		name   string
		legacy bool
	}{
		{name: "aead", legacy: false},
		{name: "legacy", legacy: true},
	}

	for _, w := range writers {
		f := newBlockFixture(b, cryptomodel.New(&cryptomodel.ModelConfig{LegacyMode: w.legacy}))

		for _, size := range []int{1 << 20, 4 << 20} {
			b.Run(fmt.Sprintf("%s/%dMiB", w.name, size>>20), func(b *testing.B) {

				plaintext := make([]byte, size)
				if _, err := rand.Read(plaintext); err != nil {
					b.Fatal(err)
				}

				b.SetBytes(int64(size))
				b.ReportAllocs()

				for b.Loop() {
					f.encrypt(b, plaintext)
				}
			})
		}
	}
}
