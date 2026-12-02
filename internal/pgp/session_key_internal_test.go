package pgp

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"slices"
	"testing"

	"github.com/jonreyna/neutron/internal/pgp/packet"
)

// TestParseSessionKey checks how the payload of each PKESK version
// reads, and what is refused.
func TestParseSessionKey(t *testing.T) {

	t.Parallel()

	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i)
	}

	withSum := func(b []byte) []byte { return binary.BigEndian.AppendUint16(slices.Clone(b), checksum(key)) }

	tests := []struct {
		name       string
		version    uint8
		payload    []byte
		wantCipher packet.CipherAlgorithm
		wantAEAD   packet.AEADAlgorithm
		wantErr    error
	}{
		{name: "v3 names its cipher", version: pkeskV3, payload: withSum(slices.Concat([]byte{9}, key)), wantCipher: packet.CipherAES256},
		{name: "v6 takes the cipher from the key size", version: pkeskV6, payload: withSum(key), wantCipher: packet.CipherAES256, wantAEAD: packet.AEADGCM},
		{name: "a bad checksum", version: pkeskV6, payload: slices.Concat(key, []byte{0, 0}), wantErr: ErrMalformed},
		{name: "empty", version: pkeskV3, wantErr: ErrMalformed},
		{name: "too short for a checksum", version: pkeskV6, payload: []byte{1}, wantErr: ErrMalformed},
		{name: "CAST5 is unsupported", version: pkeskV3, payload: withSum(slices.Concat([]byte{3}, key)), wantErr: ErrUnsupported},
		{name: "a v3 key of the wrong size", version: pkeskV3, payload: withSum(slices.Concat([]byte{7}, key)), wantErr: ErrMalformed},
		{name: "a v6 key of no AES size", version: pkeskV6, payload: withSum(slices.Concat(key, []byte{1})), wantErr: ErrMalformed},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {

			t.Parallel()

			sk, err := parseSessionKey(tc.version, tc.payload)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("parseSessionKey() error = %v, want %v", err, tc.wantErr)
			}

			if err == nil && (sk.Cipher != tc.wantCipher || sk.AEAD != tc.wantAEAD) {
				t.Errorf("parseSessionKey() = %s/%s, want %s/%s", sk.Cipher, sk.AEAD, tc.wantCipher, tc.wantAEAD)
			}
		})
	}
}

// TestGenerateSessionKey checks which session keys GenerateSessionKey
// makes, and that it refuses the modes and ciphers this package leaves
// out (row 16 of the failure-mode catalog).
func TestGenerateSessionKey(t *testing.T) {

	t.Parallel()

	tests := []struct {
		name   string
		cipher packet.CipherAlgorithm
		mode   packet.AEADAlgorithm
		want   error
	}{
		{name: "AES-256 for v1 SEIPD", cipher: packet.CipherAES256},
		{name: "AES-128 with GCM", cipher: packet.CipherAES128, mode: packet.AEADGCM},
		{name: "OCB is unsupported", cipher: packet.CipherAES256, mode: packet.AEADOCB, want: ErrUnsupported},
		{name: "EAX is unsupported", cipher: packet.CipherAES256, mode: packet.AEADEAX, want: ErrUnsupported},
		{name: "CAST5 is unsupported", cipher: packet.CipherCAST5, want: ErrUnsupported},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {

			t.Parallel()

			sk, err := GenerateSessionKey(rand.Reader, tc.cipher, tc.mode)
			if !errors.Is(err, tc.want) {
				t.Fatalf("GenerateSessionKey() error = %v, want %v", err, tc.want)
			}

			if err == nil && len(sk.Key) != tc.cipher.KeySize() {
				t.Errorf("key of %d octets, want %d", len(sk.Key), tc.cipher.KeySize())
			}
		})
	}
}
