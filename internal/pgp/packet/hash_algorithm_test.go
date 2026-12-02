package packet_test

import (
	"errors"
	"testing"

	"github.com/jonreyna/neutron/internal/pgp/packet"
)

// TestHashAlgorithmNew checks the digest size of every hash New supports
// and that it refuses the rest.
func TestHashAlgorithmNew(t *testing.T) {

	t.Parallel()

	tests := []struct {
		name    string
		hash    packet.HashAlgorithm
		size    int
		wantErr error
	}{
		{name: "SHA-1", hash: packet.HashSHA1, size: 20},
		{name: "SHA2-224", hash: packet.HashSHA224, size: 28},
		{name: "SHA2-256", hash: packet.HashSHA256, size: 32},
		{name: "SHA2-384", hash: packet.HashSHA384, size: 48},
		{name: "SHA2-512", hash: packet.HashSHA512, size: 64},
		{name: "SHA3-256", hash: packet.HashSHA3256, size: 32},
		{name: "SHA3-512", hash: packet.HashSHA3512, size: 64},
		{name: "MD5", hash: packet.HashMD5, wantErr: packet.ErrUnsupported},
		{name: "RIPEMD-160", hash: packet.HashRIPEMD160, wantErr: packet.ErrUnsupported},
		{name: "an unknown hash", hash: 99, wantErr: packet.ErrUnsupported},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {

			t.Parallel()

			h, err := tc.hash.New()
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("New() error = %v, want %v", err, tc.wantErr)
			}

			if err == nil && h.Size() != tc.size {
				t.Errorf("New().Size() = %d, want %d", h.Size(), tc.size)
			}
		})
	}
}
