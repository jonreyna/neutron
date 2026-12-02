package cryptomodel_test

import (
	"bytes"
	"encoding/base64"
	"errors"
	"slices"
	"testing"

	"github.com/jonreyna/neutron/internal/drive/cryptomodel"
)

// FuzzVerifierToken checks that ComputeVerifierToken never panics, enforces
// the 32-byte code length, and satisfies the XOR involution property for
// arbitrary ciphertext lengths (including shorter than 32 bytes).
func FuzzVerifierToken(f *testing.F) {

	zeroCode := make([]byte, cryptomodel.VerifierCodeSize)
	seqCode := make([]byte, cryptomodel.VerifierCodeSize)
	for i := range seqCode {
		seqCode[i] = byte(i)
	}

	f.Add(zeroCode, []byte{})
	f.Add(seqCode, []byte("x"))
	f.Add(seqCode, bytes.Repeat([]byte{0xab}, 15))
	f.Add(seqCode, bytes.Repeat([]byte{0xcd}, 31))
	f.Add(seqCode, bytes.Repeat([]byte{0xef}, 32))
	f.Add(seqCode, bytes.Repeat([]byte{0x42}, 64))
	f.Add([]byte("short"), []byte("payload"))

	f.Fuzz(func(t *testing.T, code, ciphertext []byte) {

		tokB64, err := cryptomodel.ComputeVerifierToken(code, ciphertext)
		if len(code) != cryptomodel.VerifierCodeSize {
			if !errors.Is(err, cryptomodel.ErrInvalidVerifierCode) {
				t.Fatalf("len(code)=%d: err=%v, want ErrInvalidVerifierCode", len(code), err)
			}

			return
		}

		if err != nil {
			t.Fatalf("ComputeVerifierToken unexpected error: %v", err)
		}

		decoded, err := base64.StdEncoding.DecodeString(tokB64)
		if err != nil {
			t.Fatalf("token is not valid base64: %v", err)
		}

		if len(decoded) != cryptomodel.VerifierCodeSize {
			t.Fatalf("decoded token len = %d, want 32", len(decoded))
		}

		// XORing decoded with code must recover zeroPad(ciphertext, 32).
		roundTrip, err := cryptomodel.ComputeVerifierToken(code, decoded)
		if err != nil {
			t.Fatalf("second ComputeVerifierToken: %v", err)
		}

		var wantPrefix [cryptomodel.VerifierCodeSize]byte
		copy(wantPrefix[:], ciphertext)
		wantB64 := base64.StdEncoding.EncodeToString(wantPrefix[:])
		if roundTrip != wantB64 {
			t.Fatalf("XOR involution failed: got %s, want %s", roundTrip, wantB64)
		}
	})
}

// FuzzXAttrRoundTrip checks that DecodeXAttr never panics on arbitrary
// bytes and that every successfully decoded XAttr re-encodes and decodes
// to an equal value.
func FuzzXAttrRoundTrip(f *testing.F) {

	seeds := []string{
		`{}`,
		`{"Common":{}}`,
		`{"Common":{"ModificationTime":"2026-12-01T12:00:00.000Z"}}`,
		`{"Common":{"ModificationTime":"2026-12-01T12:00:00.000Z","Size":0,"BlockSizes":[],"Digests":{"SHA1":"da39a3ee5e6b4b0d3255bfef95601890afd80709"}}}`,
		`{"Common":{"Size":4194305,"BlockSizes":[4194304,1],"Digests":{"SHA1":"0123456789abcdef0123456789abcdef01234567"}}}`,
		`{"Common":{"Size":-1}}`,
		`{"Common":{"BlockSizes":[0]}}`,
		`{"Common":{"ModificationTime":"not-a-date"}}`,
		`not json`,
	}

	for _, s := range seeds {
		f.Add([]byte(s))
	}

	f.Fuzz(func(t *testing.T, raw []byte) {

		first, err := cryptomodel.DecodeXAttr(raw)
		if err != nil {
			return
		}

		reencoded, err := cryptomodel.EncodeXAttr(&first)
		if err != nil {
			t.Fatalf("EncodeXAttr(%+v): %v", first, err)
		}

		second, err := cryptomodel.DecodeXAttr(reencoded)
		if err != nil {
			t.Fatalf("DecodeXAttr(reencoded %s): %v", reencoded, err)
		}

		if first.HasSize != second.HasSize || first.Size != second.Size {
			t.Fatalf("Size round-trip mismatch: %+v vs %+v", first, second)
		}

		if first.SHA1 != second.SHA1 {
			t.Fatalf("SHA1 round-trip mismatch: %q vs %q", first.SHA1, second.SHA1)
		}

		if !slices.Equal(first.BlockSizes, second.BlockSizes) {
			t.Fatalf("BlockSizes round-trip mismatch: %v vs %v", first.BlockSizes, second.BlockSizes)
		}

		if first.HasModificationTime != second.HasModificationTime {
			t.Fatalf("HasModificationTime mismatch: %v vs %v", first.HasModificationTime, second.HasModificationTime)
		}

		if first.HasModificationTime && !first.ModificationTime.Truncate(1e6).Equal(second.ModificationTime) {
			t.Fatalf("ModificationTime mismatch: %v vs %v", first.ModificationTime, second.ModificationTime)
		}
	})
}
