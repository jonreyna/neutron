package deflate_test

import (
	"bytes"
	"compress/flate"
	"compress/zlib"
	"fmt"
	"sync"
	"testing"

	"github.com/jonreyna/neutron/internal/pgp/deflate"
	"github.com/jonreyna/neutron/internal/pgp/packet"
	"github.com/jonreyna/neutron/internal/testutil"
)

// TestCompressMatchesNewWriter checks that Compress, reusing pooled
// compressors, gives exactly the octets a new standard library writer
// gives, call after call and however the input is split into parts.
func TestCompressMatchesNewWriter(t *testing.T) {

	t.Parallel()

	inputs := [][]byte{
		nil,
		[]byte("x"),
		bytes.Repeat([]byte("seed "), 1000),
		patterned(200 << 10),
	}

	tests := []struct {
		name   string
		alg    packet.CompressionAlgorithm
		splits int
	}{
		{name: "ZIP whole", alg: packet.CompressionZIP},
		{name: "ZIP in parts", alg: packet.CompressionZIP, splits: 7},
		{name: "ZLIB whole", alg: packet.CompressionZLIB},
		{name: "ZLIB in parts", alg: packet.CompressionZLIB, splits: 7},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {

			t.Parallel()

			// Twice over the inputs, so later calls reuse compressors that
			// earlier, different inputs left behind.
			for round := range 2 {
				for i, in := range inputs {
					got, err := deflate.Compress(tc.alg, splitInto(in, tc.splits)...)
					if err != nil {
						t.Fatalf("Compress() error = %v", err)
					}

					if want := newWriterOutput(t, tc.alg, in); !bytes.Equal(got, want) {
						t.Errorf("round %d input %d: Compress() = %X, want %X", round, i, got, want)
					}
				}
			}
		})
	}
}

// TestCompressConcurrent checks that concurrent calls each get their own
// compressor and output.
func TestCompressConcurrent(t *testing.T) {

	t.Parallel()

	const workers = 8

	var wg sync.WaitGroup

	for w := range workers {
		wg.Go(func() {

			in := bytes.Repeat(fmt.Appendf(nil, "worker %d ", w), 500)
			for range 20 {
				got, err := deflate.Compress(packet.CompressionZLIB, in)
				if err != nil {
					t.Errorf("Compress() error = %v", err)

					return
				}

				if want := newWriterOutput(t, packet.CompressionZLIB, in); !bytes.Equal(got, want) {
					t.Errorf("worker %d: Compress() = %X, want %X", w, got, want)

					return
				}
			}
		})
	}

	wg.Wait()
}

// TestCompressAllocs checks that compressing a small message reuses a
// pooled compressor instead of allocating a new one's state each time.
//
//nolint:paralleltest // testutil.AllocatedBytes reads the process-wide allocation counter
func TestCompressAllocs(t *testing.T) {

	if testutil.RaceEnabled {
		t.Skip("the race detector changes what allocates")
	}

	in := bytes.Repeat([]byte(`{"Common":{"Size":1}}`), 10)

	for _, alg := range []packet.CompressionAlgorithm{packet.CompressionZIP, packet.CompressionZLIB} {
		got := testutil.AllocatedBytes(20, func() {
			if _, err := deflate.Compress(alg, in); err != nil {
				t.Fatal(err)
			}
		})

		// A new compressor allocates about 1 MB. The bound leaves room for
		// one lost to the garbage collector emptying the pool.
		const limit = 128 << 10
		if got > limit {
			t.Errorf("Compress(%s) allocated %d bytes per call, want at most %d", alg, got, limit)
		}
	}
}

// newWriterOutput compresses data with a new standard library writer for
// alg at the default level.
func newWriterOutput(tb testing.TB, alg packet.CompressionAlgorithm, data []byte) []byte {

	tb.Helper()

	var (
		buf bytes.Buffer
		w   interface {
			Write(p []byte) (int, error)
			Close() error
		}
	)

	if alg == packet.CompressionZLIB {
		w = zlib.NewWriter(&buf)
	} else {
		fw, err := flate.NewWriter(&buf, flate.DefaultCompression)
		if err != nil {
			tb.Fatal(err)
		}

		w = fw
	}

	if _, err := w.Write(data); err != nil {
		tb.Fatal(err)
	}

	if err := w.Close(); err != nil {
		tb.Fatal(err)
	}

	return buf.Bytes()
}

// splitInto splits data into n+1 parts of roughly equal size, some of
// them empty when data is short.
func splitInto(data []byte, n int) [][]byte {

	parts := make([][]byte, 0, n+1)
	last := 0

	for i := 1; i <= n; i++ {
		next := len(data) * i / (n + 1)
		parts = append(parts, data[last:next])
		last = next
	}

	return append(parts, data[last:])
}

// patterned returns n octets that compress partly, like real data.
func patterned(n int) []byte {

	b := make([]byte, 0, n+32)
	for i := 0; len(b) < n; i++ {
		b = fmt.Appendf(b, "%d:%x ", i%1000, i*i)
	}

	return b[:n]
}
