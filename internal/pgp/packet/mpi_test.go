package packet_test

import (
	"bytes"
	"errors"
	"testing"

	"github.com/jonreyna/neutron/internal/pgp/packet"
)

// TestMPI checks NewMPI's bit counts and Append's wire form.
func TestMPI(t *testing.T) {

	t.Parallel()

	tests := []struct {
		name     string
		in       []byte
		wantBits uint16
		wantWire []byte
		wantErr  error
	}{
		{name: "zero is empty", in: []byte{0, 0}, wantWire: []byte{0, 0}},
		{name: "one", in: []byte{1}, wantBits: 1, wantWire: []byte{0, 1, 1}},
		{name: "leading zeros go", in: []byte{0, 0x40, 0xFF}, wantBits: 15, wantWire: []byte{0, 15, 0x40, 0xFF}},
		{name: "a full octet", in: []byte{0x80}, wantBits: 8, wantWire: []byte{0, 8, 0x80}},
		{name: "more than 65,535 bits", in: bytes.Repeat([]byte{0xFF}, 8192), wantErr: packet.ErrMalformed},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {

			t.Parallel()

			m, err := packet.NewMPI(tc.in)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("NewMPI() error = %v, want %v", err, tc.wantErr)
			}

			if err != nil {
				return
			}

			if m.Bits != tc.wantBits || !bytes.Equal(m.Append(nil), tc.wantWire) {
				t.Errorf("NewMPI() = %d bits, wire %X, want %d bits, wire %X", m.Bits, m.Append(nil), tc.wantBits, tc.wantWire)
			}
		})
	}
}
