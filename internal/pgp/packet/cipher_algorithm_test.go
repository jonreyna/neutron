package packet_test

import (
	"errors"
	"testing"

	"github.com/jonreyna/neutron/internal/pgp/packet"
)

// TestCipherAlgorithmNewBlock checks key sizes and which ciphers NewBlock
// builds.
func TestCipherAlgorithmNewBlock(t *testing.T) {

	t.Parallel()

	tests := []struct {
		name    string
		cipher  packet.CipherAlgorithm
		keySize int
		key     int
		wantErr error
	}{
		{name: "AES-128", cipher: packet.CipherAES128, keySize: 16, key: 16},
		{name: "AES-192", cipher: packet.CipherAES192, keySize: 24, key: 24},
		{name: "AES-256", cipher: packet.CipherAES256, keySize: 32, key: 32},
		{name: "AES-256 with a 16-octet key", cipher: packet.CipherAES256, keySize: 32, key: 16,
			wantErr: packet.ErrMalformed},
		{name: "CAST5", cipher: packet.CipherCAST5, keySize: 16, key: 16, wantErr: packet.ErrUnsupported},
		{name: "TripleDES", cipher: packet.CipherTripleDES, keySize: 24, key: 24, wantErr: packet.ErrUnsupported},
		{name: "Twofish", cipher: packet.CipherTwofish, keySize: 32, key: 32, wantErr: packet.ErrUnsupported},
		{name: "plaintext", cipher: packet.CipherPlaintext, wantErr: packet.ErrUnsupported},
		{name: "an unknown cipher", cipher: 99, wantErr: packet.ErrUnsupported},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {

			t.Parallel()

			if got := tc.cipher.KeySize(); got != tc.keySize {
				t.Errorf("KeySize() = %d, want %d", got, tc.keySize)
			}

			block, err := tc.cipher.NewBlock(make([]byte, tc.key))
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("NewBlock() error = %v, want %v", err, tc.wantErr)
			}

			if err == nil && block.BlockSize() != tc.cipher.BlockSize() {
				t.Errorf("block size %d, want %d", block.BlockSize(), tc.cipher.BlockSize())
			}
		})
	}
}
