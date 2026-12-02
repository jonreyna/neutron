package pgp

import (
	"bytes"
	"testing"

	"github.com/jonreyna/neutron/internal/pgp/packet"
)

// TestNodeKeyPreferences checks what a node key's certification
// advertises (row 7 of the failure-mode catalog): v2 SEIPD and AES-256
// with GCM for a file key only, and how its secret keys are locked:
// iterated and salted SHA2-256 S2K with AES-256, never Argon2.
func TestNodeKeyPreferences(t *testing.T) {

	t.Parallel()

	tests := []struct {
		name         string
		aead         bool
		wantFeatures byte
		wantAEAD     []byte
	}{
		{name: "folder key", wantFeatures: featureSEIPDv1},
		{
			name:         "file key",
			aead:         true,
			wantFeatures: featureSEIPDv1 | featureSEIPDv2,
			wantAEAD:     []byte{byte(packet.CipherAES256), byte(packet.AEADGCM)},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {

			t.Parallel()

			k := newInternalNodeKey(t, tc.aead)
			cert := k.Identities[0].binding

			features, _ := hashedSubpacket(cert, packet.SubpacketFeatures)
			if !bytes.Equal(features, []byte{tc.wantFeatures}) {
				t.Errorf("features = %X, want %02X", features, tc.wantFeatures)
			}

			if aead, _ := hashedSubpacket(cert, packet.SubpacketPreferredAEADCiphersuites); !bytes.Equal(aead, tc.wantAEAD) {
				t.Errorf("AEAD ciphersuites = %X, want %X", aead, tc.wantAEAD)
			}

			for _, c := range k.components() {
				s := c.Secret
				if s.Usage != packet.S2KUsageCFB || s.Cipher != packet.CipherAES256 || s.S2K.Type != packet.S2KIteratedSalted ||
					s.S2K.Hash != packet.HashSHA256 || s.S2K.Count != lockCount {
					t.Errorf("key %X protection = %s, %s, %+v, want usage 254, AES-256, iterated SHA2-256",
						c.fingerprint, s.Usage, s.Cipher, s.S2K)
				}
			}
		})
	}
}
