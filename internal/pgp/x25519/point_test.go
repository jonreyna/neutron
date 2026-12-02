package x25519_test

import (
	"bytes"
	"crypto/rand"
	"errors"
	"testing"

	"github.com/jonreyna/neutron/internal/pgp/packet"
	"github.com/jonreyna/neutron/internal/pgp/x25519"
)

// TestPoint checks that Point derives a generated key's public point and
// refuses secret keys of the wrong size.
func TestPoint(t *testing.T) {

	t.Parallel()

	k, err := x25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name    string
		secret  []byte
		want    []byte
		wantErr error
	}{
		{name: "the secret key", secret: k.Secret, want: k.Point},
		{name: "empty", secret: nil, wantErr: packet.ErrMalformed},
		{name: "33 octets", secret: append([]byte{1}, k.Secret...), wantErr: packet.ErrMalformed},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {

			t.Parallel()

			got, err := x25519.Point(tc.secret)
			if !errors.Is(err, tc.wantErr) || !bytes.Equal(got, tc.want) {
				t.Fatalf("Point() = %X, %v, want %X, %v", got, err, tc.want, tc.wantErr)
			}
		})
	}
}
