package deflate_test

import (
	"errors"
	"runtime"
	"testing"

	"github.com/jonreyna/neutron/internal/pgp/deflate"
	"github.com/jonreyna/neutron/internal/pgp/packet"
)

// TestDecompressStopsAtLimit checks that Decompress stops reading at the
// limit instead of expanding everything and checking afterward: 64 MiB
// of zeros, which compress to about 64 KiB, must cost far less than
// 64 MiB of allocation under a 1 KiB limit. Not a table: it is one
// measurement.
//
//nolint:paralleltest // TotalAlloc counts the whole process, so no other test may run alongside
func TestDecompressStopsAtLimit(t *testing.T) {

	const expanded = 64 << 20

	bomb, err := deflate.Compress(packet.CompressionZIP, make([]byte, expanded))
	if err != nil {
		t.Fatal(err)
	}

	var before, after runtime.MemStats

	runtime.ReadMemStats(&before)

	_, err = deflate.Decompress(packet.CompressionZIP, bomb, 1<<10)

	runtime.ReadMemStats(&after)

	if !errors.Is(err, deflate.ErrTooLarge) {
		t.Fatalf("Decompress() error = %v, want %v", err, deflate.ErrTooLarge)
	}

	if allocated := after.TotalAlloc - before.TotalAlloc; allocated > expanded/8 {
		t.Errorf("Decompress() allocated %d octets for a 1 KiB limit", allocated)
	}
}
