package pgp_test

import (
	"bytes"
	"crypto/rand"
	"errors"
	"testing"

	"github.com/jonreyna/neutron/internal/pgp"
	"github.com/jonreyna/neutron/internal/pgp/packet"
)

// TestEncryptPacketVersions checks the packet versions Encrypt writes
// for each kind of session key (row 1 of the failure-mode catalog): v3
// PKESKs before v1 SEIPD, and v6 PKESKs naming the v4 recipient's
// fingerprint before v2 SEIPD with AES-256 and GCM.
func TestEncryptPacketVersions(t *testing.T) {

	t.Parallel()

	key := newNodeKey(t, true)
	sub := key.Subkeys[0]

	tests := []struct {
		name      string
		aead      bool
		wantPKESK uint8
		wantSEIPD uint8
	}{
		{name: "without AEAD", wantPKESK: 3, wantSEIPD: 1},
		{name: "with AEAD", aead: true, wantPKESK: 6, wantSEIPD: 2},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {

			t.Parallel()

			message, err := pgp.Encrypt(rand.Reader, []byte("data"), &pgp.Encryption{
				Recipients: []*pgp.Key{key.Public()},
				AEAD:       tc.aead,
				Time:       testTime(),
			})
			if err != nil {
				t.Fatalf("Encrypt() error = %v", err)
			}

			packets := parse(t, message)
			if len(packets) != 2 {
				t.Fatalf("%d packets, want a PKESK and a SEIPD", len(packets))
			}

			pkesk, ok1 := packets[0].(*packet.PKESK)
			seipd, ok2 := packets[1].(*packet.SEIPD)

			if !ok1 || !ok2 || pkesk.Version != tc.wantPKESK || seipd.Version != tc.wantSEIPD {
				t.Fatalf("packets = %#v, want PKESK v%d and SEIPD v%d", packets, tc.wantPKESK, tc.wantSEIPD)
			}

			if tc.aead && (pkesk.KeyVersion != 4 || !bytes.Equal(pkesk.Fingerprint, sub.Fingerprint()) ||
				seipd.Cipher != packet.CipherAES256 || seipd.AEAD != packet.AEADGCM) {
				t.Errorf("PKESK %#v, SEIPD %s/%s, want the subkey's v4 fingerprint and AES-256/GCM",
					pkesk, seipd.Cipher, seipd.AEAD)
			}

			if !tc.aead && !bytes.Equal(pkesk.KeyID, sub.KeyID()) {
				t.Errorf("PKESK key ID = %X, want the subkey's %X", pkesk.KeyID, sub.KeyID())
			}
		})
	}
}

// TestEncryptErrors checks what Encrypt refuses.
func TestEncryptErrors(t *testing.T) {

	t.Parallel()

	key := newNodeKey(t, false)

	locked, err := pgp.ReadKey(appendKey(t, key))
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name string
		e    *pgp.Encryption
		want error
	}{
		{
			name: "an OCB session key is unsupported",
			e:    &pgp.Encryption{SessionKey: &pgp.SessionKey{Cipher: packet.CipherAES256, AEAD: packet.AEADOCB, Key: make([]byte, 32)}},
			want: pgp.ErrUnsupported,
		},
		{
			name: "a short session key is malformed",
			e:    &pgp.Encryption{SessionKey: &pgp.SessionKey{Cipher: packet.CipherAES256, Key: make([]byte, 16)}},
			want: pgp.ErrMalformed,
		},
		{name: "a locked signer can't sign", e: &pgp.Encryption{Signer: locked, Time: testTime()}, want: pgp.ErrLocked},
		{
			name: "compression must be ZIP or ZLIB",
			e:    &pgp.Encryption{Compression: packet.CompressionBZip2},
			want: pgp.ErrUnsupported,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {

			t.Parallel()

			if _, err := pgp.Encrypt(rand.Reader, []byte("data"), tc.e); !errors.Is(err, tc.want) {
				t.Fatalf("Encrypt() error = %v, want %v", err, tc.want)
			}
		})
	}
}
