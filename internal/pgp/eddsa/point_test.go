package eddsa_test

import (
	"bytes"
	"crypto/rand"
	"errors"
	"testing"

	"github.com/jonreyna/neutron/internal/pgp/eddsa"
	"github.com/jonreyna/neutron/internal/pgp/packet"
)

// TestPoint checks that Point derives a generated key's public point,
// from the seed as generated and as an MPI magnitude that lost its
// leading zero octets, and refuses an oversized seed.
func TestPoint(t *testing.T) {

	t.Parallel()

	k, err := eddsa.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	mpi, err := packet.NewMPI(append([]byte{0}, k.Seed...))
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name    string
		seed    []byte
		want    []byte
		wantErr error
	}{
		{name: "the seed", seed: k.Seed, want: k.Point},
		{name: "the seed's MPI magnitude", seed: mpi.Bytes, want: k.Point},
		{name: "33 octets", seed: append([]byte{1}, k.Seed...), wantErr: packet.ErrMalformed},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {

			t.Parallel()

			got, err := eddsa.Point(tc.seed)
			if !errors.Is(err, tc.wantErr) || !bytes.Equal(got, tc.want) {
				t.Fatalf("Point() = %X, %v, want %X, %v", got, err, tc.want, tc.wantErr)
			}
		})
	}
}
