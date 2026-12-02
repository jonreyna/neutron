package deflate_test

import (
	"bytes"
	"errors"
	"testing"

	"github.com/jonreyna/neutron/internal/pgp/armor"
	"github.com/jonreyna/neutron/internal/pgp/deflate"
	"github.com/jonreyna/neutron/internal/pgp/packet"
	"github.com/jonreyna/neutron/internal/vectortest"
)

// decompressInputs is the inputs object of a decompress vector.
type decompressInputs struct {
	// Armored is a message whose first packet is a Compressed Data packet.
	Armored string `json:"armored"`
}

// decompressExpected is the expected object of a decompress vector.
type decompressExpected struct {
	// Algorithm is the compression algorithm.
	Algorithm int `json:"algorithm"`
	// DecompressedHex is the decompressed packets.
	DecompressedHex string `json:"decompressed_hex"`
}

// TestVectors decompresses every decompress vector and checks the result
// parses as packets.
func TestVectors(t *testing.T) {

	t.Parallel()

	for _, v := range vectortest.Load(t, "decompress") {
		t.Run(v.ID, func(t *testing.T) {

			t.Parallel()

			var (
				in   decompressInputs
				want decompressExpected
			)

			v.Decode(t, &in, &want)

			block, err := armor.Decode([]byte(in.Armored))
			if err != nil {
				t.Fatal(err)
			}

			first, _, err := packet.ParseFirst(block.Data)
			if err != nil {
				t.Fatal(err)
			}

			c, ok := first.(*packet.Compressed)
			if !ok || int(c.Algorithm) != want.Algorithm {
				t.Fatalf("first packet %s, want a Compressed Data packet with algorithm %d", first.Tag(), want.Algorithm)
			}

			got, err := deflate.Decompress(c.Algorithm, c.Data, 1<<20)
			if err != nil {
				t.Fatalf("Decompress() error = %v", err)
			}

			if expanded := vectortest.Hex(t, want.DecompressedHex); !bytes.Equal(got, expanded) {
				t.Errorf("Decompress() = %X, want %X", got, expanded)
			}

			if _, err := packet.Parse(got); err != nil {
				t.Errorf("decompressed data doesn't parse: %v", err)
			}
		})
	}
}

// TestRoundTrip checks that Decompress returns what Compress was given.
func TestRoundTrip(t *testing.T) {

	t.Parallel()

	tests := []struct {
		name string
		alg  packet.CompressionAlgorithm
	}{
		{name: "uncompressed", alg: packet.CompressionUncompressed},
		{name: "ZIP", alg: packet.CompressionZIP},
		{name: "ZLIB", alg: packet.CompressionZLIB},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {

			t.Parallel()

			for _, data := range [][]byte{nil, []byte("x"), bytes.Repeat([]byte("xattr "), 1000)} {
				packed, err := deflate.Compress(tc.alg, data)
				if err != nil {
					t.Fatal(err)
				}

				got, err := deflate.Decompress(tc.alg, packed, len(data))
				if err != nil || !bytes.Equal(got, data) {
					t.Errorf("Decompress(Compress(%d octets)) = %d octets, %v", len(data), len(got), err)
				}
			}
		})
	}
}

// TestErrors checks the limit, corrupt data and unsupported algorithms.
func TestErrors(t *testing.T) {

	t.Parallel()

	big := make([]byte, 10000)

	zipped, err := deflate.Compress(packet.CompressionZIP, big)
	if err != nil {
		t.Fatal(err)
	}

	zlibbed, err := deflate.Compress(packet.CompressionZLIB, big)
	if err != nil {
		t.Fatal(err)
	}

	corrupt := bytes.Clone(zlibbed)
	corrupt[len(corrupt)-1] ^= 1

	tests := []struct {
		name    string
		alg     packet.CompressionAlgorithm
		data    []byte
		limit   int
		wantErr error
	}{
		{name: "ZIP over the limit", alg: packet.CompressionZIP, data: zipped, limit: 9999, wantErr: deflate.ErrTooLarge},
		{name: "ZLIB over the limit", alg: packet.CompressionZLIB, data: zlibbed, limit: 1, wantErr: deflate.ErrTooLarge},
		{name: "uncompressed over the limit", alg: packet.CompressionUncompressed, data: big, limit: 10,
			wantErr: deflate.ErrTooLarge},
		{name: "a bad ZLIB checksum", alg: packet.CompressionZLIB, data: corrupt, limit: 1 << 20,
			wantErr: packet.ErrMalformed},
		{name: "a bad ZLIB header", alg: packet.CompressionZLIB, data: []byte{1, 2, 3}, limit: 1 << 20,
			wantErr: packet.ErrMalformed},
		{name: "truncated ZIP", alg: packet.CompressionZIP, data: zipped[:len(zipped)/2], limit: 1 << 20,
			wantErr: packet.ErrMalformed},
		{name: "BZip2", alg: packet.CompressionBZip2, data: nil, limit: 1, wantErr: packet.ErrUnsupported},
		{name: "an unknown algorithm", alg: 99, data: nil, limit: 1, wantErr: packet.ErrUnsupported},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {

			t.Parallel()

			got, err := deflate.Decompress(tc.alg, tc.data, tc.limit)
			if !errors.Is(err, tc.wantErr) || got != nil {
				t.Errorf("Decompress() = %d octets, %v, want nil, %v", len(got), err, tc.wantErr)
			}
		})
	}

	t.Run("compress with BZip2", func(t *testing.T) {

		t.Parallel()

		if _, err := deflate.Compress(packet.CompressionBZip2, nil); !errors.Is(err, packet.ErrUnsupported) {
			t.Errorf("Compress() error = %v, want %v", err, packet.ErrUnsupported)
		}
	})
}

// FuzzDecompress checks that Decompress never panics or returns more
// than its limit.
func FuzzDecompress(f *testing.F) {

	for _, alg := range []packet.CompressionAlgorithm{packet.CompressionZIP, packet.CompressionZLIB} {
		packed, err := deflate.Compress(alg, bytes.Repeat([]byte("seed "), 100))
		if err != nil {
			f.Fatal(err)
		}

		f.Add(uint8(alg), packed)
	}

	f.Fuzz(func(t *testing.T, alg uint8, data []byte) {

		const limit = 1 << 16

		got, err := deflate.Decompress(packet.CompressionAlgorithm(alg), data, limit)
		if err == nil && len(got) > limit {
			t.Fatalf("Decompress() returned %d octets, over the limit", len(got))
		}
	})
}
