package eddsa_test

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"testing"

	"github.com/jonreyna/neutron/internal/pgp/eddsa"
	"github.com/jonreyna/neutron/internal/pgp/packet"
)

// TestLeadingZeros signs digests until R and S have each come out with a
// leading zero octet, and checks that those short MPIs still verify. An
// MPI drops leading zeros, so a signer or verifier that assumes 32-octet
// halves fails about one signature in 128.
func TestLeadingZeros(t *testing.T) {

	t.Parallel()

	key, err := eddsa.GenerateKey(bytes.NewReader(bytes.Repeat([]byte{0x11}, 32)))
	if err != nil {
		t.Fatal(err)
	}

	var shortR, shortS bool

	for i := uint32(0); i < 100000 && (!shortR || !shortS); i++ {
		sig, digest := signCounter(t, key.Seed, i)
		if len(sig.R.Bytes) == 32 && len(sig.S.Bytes) == 32 {
			continue
		}

		shortR = shortR || len(sig.R.Bytes) < 32
		shortS = shortS || len(sig.S.Bytes) < 32

		if sig.R.Bytes[0] == 0 || sig.S.Bytes[0] == 0 {
			t.Fatalf("MPI kept a leading zero: R %X, S %X", sig.R.Bytes, sig.S.Bytes)
		}

		if err := eddsa.Verify(key.Point, digest, sig); err != nil {
			t.Fatalf("Verify() of a short MPI error = %v", err)
		}
	}

	if !shortR || !shortS {
		t.Fatalf("found no short R (%v) or S (%v)", shortR, shortS)
	}
}

// signCounter signs the SHA2-256 digest of the counter i and returns the
// signature and the digest.
func signCounter(t *testing.T, seed []byte, i uint32) (*eddsa.Signature, []byte) {

	t.Helper()

	digest := sha256.Sum256(binary.BigEndian.AppendUint32(nil, i))

	sig, err := eddsa.Sign(seed, digest[:])
	if err != nil {
		t.Fatal(err)
	}

	return sig, digest[:]
}

// TestRoundTrip checks that a generated key's signatures verify, also
// when its seed lost leading zeros as an MPI magnitude.
func TestRoundTrip(t *testing.T) {

	t.Parallel()

	tests := []struct {
		name string
		seed []byte
	}{
		{name: "a random seed"},
		{name: "a seed starting with zeros", seed: append([]byte{0, 0}, bytes.Repeat([]byte{0x22}, 30)...)},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {

			t.Parallel()

			source := rand.Reader
			if tc.seed != nil {
				source = bytes.NewReader(tc.seed)
			}

			key, err := eddsa.GenerateKey(source)
			if err != nil {
				t.Fatal(err)
			}

			mpi, err := packet.NewMPI(key.Seed)
			if err != nil {
				t.Fatal(err)
			}

			digest := sha256.Sum256([]byte("data"))

			sig, err := eddsa.Sign(mpi.Bytes, digest[:])
			if err != nil {
				t.Fatal(err)
			}

			if err := eddsa.Verify(key.Point, digest[:], sig); err != nil {
				t.Errorf("Verify(Sign()) error = %v", err)
			}
		})
	}
}

// TestErrors checks the wire forms Sign and Verify refuse.
func TestErrors(t *testing.T) {

	t.Parallel()

	key, err := eddsa.GenerateKey(bytes.NewReader(bytes.Repeat([]byte{0x33}, 32)))
	if err != nil {
		t.Fatal(err)
	}

	point := key.Point
	digest := sha256.Sum256(nil)

	sig, err := eddsa.Sign(key.Seed, digest[:])
	if err != nil {
		t.Fatal(err)
	}

	long := packet.MPI{Bits: 264, Bytes: make([]byte, 33)}

	tests := []struct {
		name    string
		point   []byte
		sig     *eddsa.Signature
		wantErr error
	}{
		{name: "a point without its prefix", point: point[1:], sig: sig, wantErr: packet.ErrMalformed},
		{name: "a point with another prefix", point: append([]byte{0x04}, point[1:]...), sig: sig,
			wantErr: packet.ErrMalformed},
		{name: "an R over 32 octets", point: point, sig: &eddsa.Signature{R: long, S: sig.S}, wantErr: packet.ErrMalformed},
		{name: "an S over 32 octets", point: point, sig: &eddsa.Signature{R: sig.R, S: long}, wantErr: packet.ErrMalformed},
		{name: "R and S swapped", point: point, sig: &eddsa.Signature{R: sig.S, S: sig.R}, wantErr: eddsa.ErrBadSignature},
		{name: "a zero signature", point: point, sig: &eddsa.Signature{}, wantErr: eddsa.ErrBadSignature},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {

			t.Parallel()

			if err := eddsa.Verify(tc.point, digest[:], tc.sig); !errors.Is(err, tc.wantErr) {
				t.Errorf("Verify() error = %v, want %v", err, tc.wantErr)
			}
		})
	}

	t.Run("a seed over 32 octets", func(t *testing.T) {

		t.Parallel()

		if _, err := eddsa.Sign(make([]byte, 33), digest[:]); !errors.Is(err, packet.ErrMalformed) {
			t.Errorf("Sign() error = %v, want %v", err, packet.ErrMalformed)
		}
	})
}
