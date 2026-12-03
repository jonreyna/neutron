package pgp_test

import (
	"bytes"
	"errors"
	"testing"
	"testing/iotest"

	"github.com/jonreyna/neutron/internal/pgp"
	"github.com/jonreyna/neutron/internal/pgp/packet"
)

// errReadFailed is the error the failing reader returns.
var errReadFailed = errors.New("read failed")

// TestGenerateSessionKeyReadsItsReader checks failure-mode row 13 from the
// test side: every session key byte comes from the reader passed in, and
// nothing else. A key seeded from the time or drawn from another source
// differs from the reader's bytes, and a failing reader yields no key.
// The depguard rule against math/rand is the other half of the check.
func TestGenerateSessionKeyReadsItsReader(t *testing.T) {

	t.Parallel()

	stream := make([]byte, 64)
	for i := range stream {
		stream[i] = byte(i)
	}

	tests := []struct {
		name    string
		failing bool
		cipher  packet.CipherAlgorithm
		mode    packet.AEADAlgorithm
	}{
		{name: "AES-256 GCM", cipher: packet.CipherAES256, mode: packet.AEADGCM},
		{name: "AES-256 without AEAD", cipher: packet.CipherAES256},
		{name: "AES-128 GCM", cipher: packet.CipherAES128, mode: packet.AEADGCM},
		{name: "failing reader", cipher: packet.CipherAES256, mode: packet.AEADGCM, failing: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {

			t.Parallel()

			if tc.failing {
				sk, err := pgp.GenerateSessionKey(iotest.ErrReader(errReadFailed), tc.cipher, tc.mode)
				if !errors.Is(err, errReadFailed) || sk != nil {
					t.Fatalf("GenerateSessionKey(failing reader) = (%v, %v), want (nil, %v)", sk, err, errReadFailed)
				}

				return
			}

			sk, err := pgp.GenerateSessionKey(bytes.NewReader(stream), tc.cipher, tc.mode)
			if err != nil {
				t.Fatalf("GenerateSessionKey: %v", err)
			}

			if want := stream[:tc.cipher.KeySize()]; !bytes.Equal(sk.Key, want) {
				t.Fatalf("session key = %x, want the reader's first %d bytes %x", sk.Key, len(want), want)
			}

			if sk.Cipher != tc.cipher || sk.AEAD != tc.mode {
				t.Fatalf("session key is %v/%v, want %v/%v", sk.Cipher, sk.AEAD, tc.cipher, tc.mode)
			}
		})
	}
}
