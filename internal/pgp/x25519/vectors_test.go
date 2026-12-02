package x25519_test

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/jonreyna/neutron/internal/pgp/armor"
	"github.com/jonreyna/neutron/internal/pgp/packet"
	"github.com/jonreyna/neutron/internal/pgp/x25519"
	"github.com/jonreyna/neutron/internal/vectortest"
)

// ecdhInputs is the inputs object of an ecdh vector.
type ecdhInputs struct {
	// Key is the armored throwaway secret key with the ECDH subkey.
	Key string `json:"key"`
	// Armored is the armored message encrypted to it.
	Armored string `json:"armored"`
}

// ecdhExpected is the expected object of an ecdh vector.
type ecdhExpected struct {
	// PKESKVersion is the PKESK version, 3 or 6.
	PKESKVersion int `json:"pkesk_version"`
	// Cipher is the session key's cipher.
	Cipher int `json:"cipher"`
	// SessionKeyHex is the session key.
	SessionKeyHex string `json:"session_key_hex"`
}

// recipient is an unprotected ECDH secret subkey in the forms x25519
// takes.
type recipient struct {
	// keyID is the subkey's Key ID.
	keyID []byte
	// fingerprint is the subkey's fingerprint.
	fingerprint []byte
	// point is the public point.
	point []byte
	// secret is the secret key's MPI magnitude.
	secret []byte
	// params are the KDF parameters.
	params *x25519.Params
}

// TestVectors decrypts the session key of every ecdh vector.
func TestVectors(t *testing.T) {

	t.Parallel()

	for _, v := range vectortest.Load(t, "ecdh") {
		t.Run(v.ID, func(t *testing.T) {

			t.Parallel()

			var (
				in   ecdhInputs
				want ecdhExpected
			)

			v.Decode(t, &in, &want)

			r := findRecipient(t, in.Key)
			pkesk := findPKESK(t, in.Armored)

			if int(pkesk.Version) != want.PKESKVersion {
				t.Fatalf("PKESK version = %d, want %d", pkesk.Version, want.PKESKVersion)
			}

			if pkesk.Version == 3 && !bytes.Equal(pkesk.KeyID, r.keyID) {
				t.Fatalf("PKESK is for %X, not the subkey %X", pkesk.KeyID, r.keyID)
			}

			c, err := x25519.ParseCiphertext(pkesk.Fields)
			if err != nil {
				t.Fatal(err)
			}

			again, err := c.AppendFields(nil)
			if err != nil || !bytes.Equal(again, pkesk.Fields) {
				t.Errorf("AppendFields() = %X, %v, want %X", again, err, pkesk.Fields)
			}

			m, err := x25519.Decrypt(r.secret, c, r.params)
			if err != nil {
				t.Fatalf("Decrypt() error = %v", err)
			}

			if pkesk.Version == 3 {
				if int(m[0]) != want.Cipher {
					t.Errorf("cipher = %d, want %d", m[0], want.Cipher)
				}

				m = m[1:]
			}

			key, sum := m[:len(m)-2], binary.BigEndian.Uint16(m[len(m)-2:])
			if checksum(key) != sum {
				t.Errorf("checksum = %04X, want %04X", sum, checksum(key))
			}

			if wantKey := vectortest.Hex(t, want.SessionKeyHex); !bytes.Equal(key, wantKey) {
				t.Errorf("session key = %X, want %X", key, wantKey)
			}
		})
	}
}

// findRecipient returns the first unprotected ECDH secret subkey in an
// armored key.
func findRecipient(t *testing.T, armored string) *recipient {

	t.Helper()

	for _, p := range parseArmored(t, armored) {
		k, ok := p.(*packet.SecretKey)
		if !ok || k.Public.Algorithm != packet.PublicKeyECDH {
			continue
		}

		if k.Usage != packet.S2KUsageNone {
			t.Fatal("the ECDH subkey is locked")
		}

		m, _, err := packet.ParseKeyMaterial(k.Public.Algorithm, k.Public.Material)
		if err != nil {
			t.Fatal(err)
		}

		fp, err := k.Public.Fingerprint()
		if err != nil {
			t.Fatal(err)
		}

		id, err := k.Public.KeyID()
		if err != nil {
			t.Fatal(err)
		}

		params, err := x25519.ParseParams(&m, fp)
		if err != nil {
			t.Fatal(err)
		}

		return &recipient{keyID: id, fingerprint: fp, point: m.MPIs[0].Bytes, secret: readMPI(t, k.Secret), params: params}
	}

	t.Fatal("found no ECDH secret subkey")

	return nil
}

// findPKESK returns the first PKESK packet of an armored message.
func findPKESK(t *testing.T, armored string) *packet.PKESK {

	t.Helper()

	for _, p := range parseArmored(t, armored) {
		if pkesk, ok := p.(*packet.PKESK); ok {
			return pkesk
		}
	}

	t.Fatal("found no PKESK packet")

	return nil
}

// parseArmored decodes and parses an armored block.
func parseArmored(t *testing.T, armored string) []packet.Interface {

	t.Helper()

	block, err := armor.Decode([]byte(armored))
	if err != nil {
		t.Fatal(err)
	}

	packets, err := packet.Parse(block.Data)
	if err != nil {
		t.Fatal(err)
	}

	return packets
}

// readMPI returns the magnitude of the MPI at the start of b.
func readMPI(t *testing.T, b []byte) []byte {

	t.Helper()

	if len(b) < 2 {
		t.Fatalf("MPI of %d octets", len(b))
	}

	n := (int(binary.BigEndian.Uint16(b)) + 7) / 8
	if len(b) < 2+n {
		t.Fatalf("MPI of %d octets needs %d", len(b)-2, n)
	}

	return b[2 : 2+n]
}

// checksum returns the 2-octet sum of the session key octets.
func checksum(key []byte) uint16 {

	var sum uint16

	for _, b := range key {
		sum += uint16(b)
	}

	return sum
}
