//go:build oracle

package x25519_test

import (
	"crypto/rand"
	"encoding/binary"
	"testing"

	"github.com/jonreyna/neutron/internal/pgp/aead"
	"github.com/jonreyna/neutron/internal/pgp/cfb"
	"github.com/jonreyna/neutron/internal/pgp/packet"
	"github.com/jonreyna/neutron/internal/pgp/sqtest"
	"github.com/jonreyna/neutron/internal/pgp/x25519"
	"github.com/jonreyna/neutron/internal/vectortest"
)

// TestSqDecryptsOurMessages encrypts a session key with Encrypt and a
// literal packet with cfb.Seal or aead.Seal, to the throwaway keys of the
// ecdh vectors, and checks that sq decrypts the message. Our own round
// trip can't catch a mistake made the same way on both sides; sq can.
func TestSqDecryptsOurMessages(t *testing.T) {

	t.Parallel()
	t.Log(sqtest.Version(t))

	keys := make(map[string]string)

	for _, v := range vectortest.Load(t, "ecdh") {
		var (
			in   ecdhInputs
			want ecdhExpected
		)

		v.Decode(t, &in, &want)
		keys[v.ID] = in.Key
	}

	tests := []struct {
		name    string
		vector  string
		version uint8
	}{
		{name: "v3 PKESK and v1 SEIPD to the GnuPG key", vector: "gnupg-ecdh-cv25519", version: 3},
		{name: "v6 PKESK and v2 SEIPD with GCM to the sq key", vector: "sq-ecdh-cv25519-pkesk6", version: 6},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {

			t.Parallel()

			const text = "hello from proton"

			key := keys[tc.vector]
			message := encryptTo(t, findRecipient(t, key), []byte(text), tc.version)

			if got := string(sqtest.Decrypt(t, []byte(key), message)); got != text {
				t.Errorf("sq decrypted %q, want %q", got, text)
			}
		})
	}
}

// encryptTo returns a binary message holding data in a literal packet,
// encrypted to r with a new AES-256 session key: a PKESK of the given
// version, 3 or 6, followed by a v1 SEIPD after v3 and a v2 SEIPD with
// GCM after v6.
func encryptTo(t *testing.T, r *recipient, data []byte, version uint8) []byte {

	t.Helper()

	sessionKey := make([]byte, 32)
	if _, err := rand.Read(sessionKey); err != nil {
		t.Fatal(err)
	}

	m := binary.BigEndian.AppendUint16(append([]byte(nil), sessionKey...), checksum(sessionKey))
	pkesk := &packet.PKESK{Version: 6, KeyVersion: 4, Fingerprint: r.fingerprint, Algorithm: packet.PublicKeyECDH}

	if version == 3 {
		m = append([]byte{byte(packet.CipherAES256)}, m...)
		pkesk = &packet.PKESK{Version: 3, KeyID: r.keyID, Algorithm: packet.PublicKeyECDH}
	}

	c, err := x25519.Encrypt(rand.Reader, r.point, r.params, m)
	if err != nil {
		t.Fatal(err)
	}

	if pkesk.Fields, err = c.AppendFields(nil); err != nil {
		t.Fatal(err)
	}

	literal, err := packet.Append(nil, &packet.Literal{Format: 'b', Data: data})
	if err != nil {
		t.Fatal(err)
	}

	seipd := sealLiteral(t, sessionKey, literal, version)

	out, err := packet.Append(nil, pkesk)
	if err != nil {
		t.Fatal(err)
	}

	if out, err = packet.Append(out, seipd); err != nil {
		t.Fatal(err)
	}

	return out
}

// sealLiteral encrypts the literal packet as the SEIPD that follows a
// PKESK of the given version: v1 after v3, and v2 with GCM and 4 MiB
// chunks after v6.
func sealLiteral(t *testing.T, sessionKey, literal []byte, pkeskVersion uint8) *packet.SEIPD {

	t.Helper()

	if pkeskVersion == 6 {
		p, err := aead.Seal(rand.Reader, packet.CipherAES256, packet.AEADGCM, 16, sessionKey, literal)
		if err != nil {
			t.Fatal(err)
		}

		return p
	}

	data, err := cfb.Seal(rand.Reader, packet.CipherAES256, sessionKey, literal)
	if err != nil {
		t.Fatal(err)
	}

	return &packet.SEIPD{Version: 1, Data: data}
}
