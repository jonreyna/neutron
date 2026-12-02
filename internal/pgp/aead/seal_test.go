package aead_test

import (
	"bytes"
	"testing"

	"github.com/jonreyna/neutron/internal/pgp/aead"
	"github.com/jonreyna/neutron/internal/pgp/packet"
	"github.com/jonreyna/neutron/internal/testutil"
)

// TestAppendSeal checks that AppendSeal writes exactly the octets of the
// packet Seal returns, framed by packet.Append, for plaintexts that end
// before, on and after chunk boundaries and arrive split into parts at
// awkward places, and that it keeps b's contents and leaves the parts
// alone.
func TestAppendSeal(t *testing.T) {

	t.Parallel()

	key := bytes.Repeat([]byte{3}, 32)
	salt := bytes.Repeat([]byte{4}, 32)
	plain := make([]byte, 64*5+17)

	for i := range plain {
		plain[i] = byte(i * 7)
	}

	tests := []struct {
		name   string
		splits []int
		size   int
	}{
		{name: "empty", size: 0},
		{name: "one octet", size: 1},
		{name: "one chunk exactly", size: 64},
		{name: "one chunk and one octet", size: 65},
		{name: "several chunks, last partial", size: len(plain)},
		{name: "split inside a chunk", size: len(plain), splits: []int{6}},
		{name: "split on a chunk boundary", size: len(plain), splits: []int{64}},
		{name: "many splits and empty parts", size: len(plain), splits: []int{0, 0, 5, 63, 64, 64, 200, 337}},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {

			t.Parallel()

			data := plain[:tc.size]

			p, err := aead.Seal(bytes.NewReader(salt), packet.CipherAES256, packet.AEADGCM, 0, key, data)
			if err != nil {
				t.Fatal(err)
			}

			want, err := packet.Append([]byte("prefix"), p)
			if err != nil {
				t.Fatal(err)
			}

			parts := splitAt(data, tc.splits)
			before := bytes.Join(parts, nil)

			got, err := aead.AppendSeal([]byte("prefix"), bytes.NewReader(salt), packet.CipherAES256, packet.AEADGCM, 0,
				key, parts...)
			if err != nil {
				t.Fatalf("AppendSeal() error = %v", err)
			}

			if !bytes.Equal(got, want) {
				t.Errorf("AppendSeal() = %X, want %X", got, want)
			}

			if !bytes.Equal(bytes.Join(parts, nil), before) || len(parts) != len(tc.splits)+1 {
				t.Error("AppendSeal() changed its plaintext parts")
			}
		})
	}
}

// TestAppendSealAllocs checks that AppendSeal allocates its output once,
// sized for the whole packet, and nothing else of the plaintext's size,
// however many chunks it seals.
//
//nolint:paralleltest // testutil.AllocatedBytes reads the process-wide allocation counter
func TestAppendSealAllocs(t *testing.T) {

	if testutil.RaceEnabled {
		t.Skip("the race detector changes what allocates")
	}

	key := bytes.Repeat([]byte{5}, 32)
	data := make([]byte, 1<<20)

	var out []byte

	got := testutil.AllocatedBytes(5, func() {

		var err error

		out, err = aead.AppendSeal(nil, bytes.NewReader(make([]byte, 32)), packet.CipherAES256, packet.AEADGCM, 12, key,
			[]byte{1, 2}, data)
		if err != nil {
			t.Fatal(err)
		}
	})

	// The key schedule, nonces and runtime rounding fit in the slack; a
	// second copy of the data would not.
	const slack = 64 << 10
	if want := uint64(len(out)) + slack; got > want {
		t.Errorf("AppendSeal() allocated %d bytes for a %d-byte packet, want at most %d", got, len(out), want)
	}
}

// splitAt splits data at the given offsets, which must not decrease.
func splitAt(data []byte, offsets []int) [][]byte {

	parts := make([][]byte, 0, len(offsets)+1)
	last := 0

	for _, o := range offsets {
		parts = append(parts, data[last:o])
		last = o
	}

	return append(parts, data[last:])
}
