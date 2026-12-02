package cfb_test

import (
	"bytes"
	"testing"

	"github.com/jonreyna/neutron/internal/pgp/cfb"
	"github.com/jonreyna/neutron/internal/pgp/packet"
	"github.com/jonreyna/neutron/internal/testutil"
)

// TestAppendSeal checks that AppendSeal writes exactly the octets of a v1
// SEIPD packet holding what Seal returns, framed by packet.Append, for
// plaintexts split into parts at awkward places, and that it keeps b's
// contents and leaves the parts alone.
func TestAppendSeal(t *testing.T) {

	t.Parallel()

	key := bytes.Repeat([]byte{3}, 16)
	prefix := bytes.Repeat([]byte{4}, 16)
	plain := make([]byte, 9000)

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
		{name: "one-octet length limit", size: 191 - 1 - 16 - 2 - 22},
		{name: "two-octet length", size: 192 - 1 - 16 - 2 - 22},
		{name: "five-octet length", size: len(plain)},
		{name: "split", size: len(plain), splits: []int{6}},
		{name: "many splits and empty parts", size: len(plain), splits: []int{0, 0, 5, 15, 16, 4000, 8999}},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {

			t.Parallel()

			data := plain[:tc.size]

			body, err := cfb.Seal(bytes.NewReader(prefix), packet.CipherAES128, key, data)
			if err != nil {
				t.Fatal(err)
			}

			want, err := packet.Append([]byte("prefix"), &packet.SEIPD{Version: 1, Data: body})
			if err != nil {
				t.Fatal(err)
			}

			parts := splitAt(data, tc.splits)
			before := bytes.Join(parts, nil)

			got, err := cfb.AppendSeal([]byte("prefix"), bytes.NewReader(prefix), packet.CipherAES128, key, parts...)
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
// sized for the whole packet, and nothing else of the plaintext's size.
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

		out, err = cfb.AppendSeal(nil, bytes.NewReader(make([]byte, 16)), packet.CipherAES256, key, []byte{1, 2}, data)
		if err != nil {
			t.Fatal(err)
		}
	})

	// The key schedule and runtime rounding fit in the slack; a second
	// copy of the data would not.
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
