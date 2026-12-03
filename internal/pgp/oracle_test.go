//go:build oracle

package pgp_test

import (
	"bytes"
	"crypto/rand"
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/jonreyna/neutron/internal/pgp"
	"github.com/jonreyna/neutron/internal/pgp/packet"
	"github.com/jonreyna/neutron/internal/pgp/sqtest"
)

// oracleKey is a throwaway node key for the oracle tests.
type oracleKey struct {
	// key is the key, unlocked.
	key *pgp.Key
	// secret is the locked secret key, binary.
	secret []byte
	// cert is the certificate, binary.
	cert []byte
}

// oraclePassphrase locks the throwaway node keys the oracle tests make.
const oraclePassphrase = "oracle passphrase"

// oracleSizes returns the plaintext sizes the oracle tests send through
// sq, from empty to past two Drive blocks.
func oracleSizes() []int { return []int{0, 1, 4<<20 + 1, 9 << 20} }

// TestSqDecryptsOurMessages has sq decrypt messages we encrypt and sign
// to a node key we generate, with each SEIPD version and at each size,
// and check our inline signature (row 12 of the failure-mode catalog).
func TestSqDecryptsOurMessages(t *testing.T) {

	t.Parallel()
	t.Log(sqtest.Version(t))

	for _, aead := range []bool{false, true} {
		nk := newOracleNodeKey(t, aead)
		key, secret, cert := nk.key, nk.secret, nk.cert

		for _, size := range oracleSizes() {
			t.Run(fmt.Sprintf("aead=%t/%d octets", aead, size), func(t *testing.T) {

				t.Parallel()

				data := randomData(t, size)

				message, err := pgp.Encrypt(rand.Reader, data, &pgp.Encryption{
					Recipients:  []*pgp.Key{key.Public()},
					AEAD:        aead,
					Signer:      key,
					Compression: packet.CompressionZLIB,
					Time:        time.Now(),
				})
				if err != nil {
					t.Fatalf("Encrypt() error = %v", err)
				}

				got, err := sqtest.VerifyMessage(t, secret, oraclePassphrase, cert, message)
				if err != nil {
					t.Fatal(err)
				}

				if !bytes.Equal(got, data) {
					t.Fatalf("sq decrypted %d octets into %d", len(data), len(got))
				}
			})
		}
	}
}

// TestSqVerifiesOurSignatures has sq check binary and text signatures
// we make, and reject one over changed data.
func TestSqVerifiesOurSignatures(t *testing.T) {

	t.Parallel()

	nk := newOracleNodeKey(t, false)
	key, cert := nk.key, nk.cert

	tests := []struct {
		name     string
		typ      packet.SignatureType
		verified string
		wantOK   bool
	}{
		{name: "binary", typ: packet.SignatureBinary, verified: "line one\nline two\n", wantOK: true},
		{name: "text", typ: packet.SignatureText, verified: "line one\nline two\n", wantOK: true},
		{name: "text over CR LF data", typ: packet.SignatureText, verified: "line one\r\nline two\r\n", wantOK: true},
		{name: "changed data", typ: packet.SignatureBinary, verified: "line one\nline 2\n"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {

			t.Parallel()

			sig, err := pgp.SignDetached(key, []byte("line one\nline two\n"), tc.typ, time.Now())
			if err != nil {
				t.Fatalf("SignDetached() error = %v", err)
			}

			if err := sqtest.Verify(t, cert, []byte(tc.verified), sig); (err == nil) != tc.wantOK {
				t.Fatalf("sq verify error = %v, want ok %t", err, tc.wantOK)
			}
		})
	}
}

// TestWeReadSqMessages decrypts messages sq encrypts to a folder node
// key we generate and signs with its own key. To a file key, which
// advertises v2 SEIPD with AES-256 and GCM only, sq writes v2 SEIPD with
// OCB anyway, its mandatory mode, which this scope leaves out: Decrypt
// must say so rather than misread it (row 16).
func TestWeReadSqMessages(t *testing.T) {

	t.Parallel()

	signer := sqtest.GenerateKey(t, "rfc4880", "")
	verifiers := readKeyring(t, signer)

	for _, aead := range []bool{false, true} {
		nk := newOracleNodeKey(t, aead)
		key, cert := nk.key, nk.cert
		keys := &pgp.Keyring{Keys: []*pgp.Key{key}}

		for _, size := range oracleSizes() {
			t.Run(fmt.Sprintf("aead=%t/%d octets", aead, size), func(t *testing.T) {

				t.Parallel()

				data := randomData(t, size)
				message := sqtest.Encrypt(t, cert, signer, data)

				msg, err := pgp.Decrypt(message, &pgp.Decryption{Keys: keys, Verifiers: verifiers})
				if aead {
					if s := seipdOf(t, message); s.Version != 2 || s.AEAD != packet.AEADOCB || !errors.Is(err, pgp.ErrUnsupported) {
						t.Fatalf("SEIPD v%d with %s, Decrypt() error = %v, want v2, OCB and ErrUnsupported", s.Version, s.AEAD, err)
					}

					return
				}

				if err != nil {
					t.Fatalf("Decrypt() error = %v", err)
				}

				if !bytes.Equal(msg.Literal.Data, data) || msg.Verification != nil {
					t.Fatalf("Decrypt() = %d octets, verification %v, want %d octets, verified",
						len(msg.Literal.Data), msg.Verification, len(data))
				}
			})
		}
	}
}

// TestWeVerifySqSignatures checks detached and cleartext signatures sq
// makes.
func TestWeVerifySqSignatures(t *testing.T) {

	t.Parallel()

	key := sqtest.GenerateKey(t, "rfc4880", "")
	kr := readKeyring(t, key)
	data := []byte("signed by sq\n")

	if err := pgp.VerifyDetached(kr, data, sqtest.Sign(t, key, data)); err != nil {
		t.Errorf("VerifyDetached() error = %v", err)
	}

	text, err := pgp.VerifyCleartext(kr, sqtest.SignCleartext(t, key, data))
	if err != nil || !bytes.Equal(text, data) {
		t.Errorf("VerifyCleartext() = %q, %v, want %q", text, err, data)
	}
}

// TestSqKeysParse reads keys sq generates under both profiles, and
// unlocks the v4 one with its password.
func TestSqKeysParse(t *testing.T) {

	t.Parallel()

	tests := []struct {
		name     string
		profile  string
		password string
	}{
		{name: "v4, protected", profile: "rfc4880", password: oraclePassphrase},
		{name: "v6, unprotected", profile: "rfc9580"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {

			t.Parallel()

			data := sqtest.GenerateKey(t, tc.profile, tc.password)

			k, err := pgp.ReadKey(data)
			if err != nil {
				t.Fatalf("ReadKey() error = %v", err)
			}

			if want := fmt.Sprintf("Fingerprint: %X", k.Fingerprint()); !containsLine(sqtest.InspectLines(t, data), want) {
				t.Errorf("sq inspect has no line %q", want)
			}

			if tc.password == "" {
				return
			}

			if _, err := k.Unlock([]byte(tc.password)); err != nil {
				t.Errorf("Unlock() error = %v", err)
			}
		})
	}
}

// TestSessionKeysWithSq checks the content encryption and the key
// exchange apart: sq decrypts our SEIPD packets given only the session
// key, and we decrypt the same session key sq finds in its messages.
func TestSessionKeysWithSq(t *testing.T) {

	t.Parallel()

	t.Run("sq reads our SEIPD with the session key", func(t *testing.T) {

		t.Parallel()

		for _, mode := range []packet.AEADAlgorithm{0, packet.AEADGCM} {
			sk, err := pgp.GenerateSessionKey(rand.Reader, packet.CipherAES256, mode)
			if err != nil {
				t.Fatal(err)
			}

			data := []byte("content block")

			message, err := pgp.Encrypt(rand.Reader, data, &pgp.Encryption{SessionKey: sk, Time: time.Now()})
			if err != nil {
				t.Fatalf("Encrypt() error = %v", err)
			}

			if got := sqtest.DecryptWithSessionKey(t, int(sk.Cipher), sk.Key, message); !bytes.Equal(got, data) {
				t.Errorf("mode %s: sq decrypted %q, want %q", mode, got, data)
			}
		}
	})

	t.Run("we find the session key sq wrote", func(t *testing.T) {

		t.Parallel()

		key := sqtest.GenerateKey(t, "rfc4880", "")
		message := sqtest.Encrypt(t, key, nil, []byte("message"))

		k, err := pgp.ReadKey(key)
		if err != nil {
			t.Fatal(err)
		}

		sk, err := pgp.DecryptSessionKey(&pgp.Keyring{Keys: []*pgp.Key{k}}, pkesks(t, message))
		if err != nil {
			t.Fatalf("DecryptSessionKey() error = %v", err)
		}

		if got, want := fmt.Sprintf("%X", sk.Key), sqtest.SessionKey(t, key, message); got != want {
			t.Errorf("session key = %s, sq found %s", got, want)
		}
	})
}

// TestWeReadSqRSA reads what sq does with RSA keys it generates, the
// algorithm of older Proton account keys: the session key of a v6 PKESK
// sq encrypts to one (sq writes v2 SEIPD with OCB to its own keys, which
// this scope leaves out, so only the key exchange is compared), its
// detached, cleartext and inline signatures, and a key sq locks with a
// password.
func TestWeReadSqRSA(t *testing.T) {

	t.Parallel()

	for _, suite := range []string{"rsa2k", "rsa3k", "rsa4k"} {
		t.Run(suite, func(t *testing.T) {

			t.Parallel()

			key := sqtest.GenerateKeySuite(t, "rfc4880", suite, "")
			kr := readKeyring(t, key)
			data := []byte("signed by sq with RSA\n")

			message := sqtest.Encrypt(t, key, nil, []byte("message"))

			sk, err := pgp.DecryptSessionKey(kr, pkesks(t, message))
			if err != nil {
				t.Fatalf("DecryptSessionKey() error = %v", err)
			}

			if got, want := fmt.Sprintf("%X", sk.Key), sqtest.SessionKey(t, key, message); got != want {
				t.Errorf("session key = %s, sq found %s", got, want)
			}

			if err = pgp.VerifyDetached(kr, data, sqtest.Sign(t, key, data)); err != nil {
				t.Errorf("VerifyDetached() error = %v", err)
			}

			text, err := pgp.VerifyCleartext(kr, sqtest.SignCleartext(t, key, data))
			if err != nil || !bytes.Equal(text, data) {
				t.Errorf("VerifyCleartext() = %q, %v, want %q", text, err, data)
			}

			nk := newOracleNodeKey(t, false)
			inline := sqtest.Encrypt(t, nk.cert, key, data)

			msg, err := pgp.Decrypt(inline, &pgp.Decryption{Keys: &pgp.Keyring{Keys: []*pgp.Key{nk.key}}, Verifiers: kr})
			if err != nil || !bytes.Equal(msg.Literal.Data, data) || msg.Verification != nil {
				t.Fatalf("Decrypt() = %v, error %v, want the data with its RSA signature verified", msg, err)
			}
		})
	}

	t.Run("locked rsa2k", func(t *testing.T) {

		t.Parallel()

		k, err := pgp.ReadKey(sqtest.GenerateKeySuite(t, "rfc4880", "rsa2k", oraclePassphrase))
		if err != nil {
			t.Fatal(err)
		}

		if _, err := k.Unlock([]byte("wrong passphrase")); !errors.Is(err, pgp.ErrBadPassphrase) {
			t.Errorf("Unlock(wrong) error = %v, want ErrBadPassphrase", err)
		}

		if _, err := k.Unlock([]byte(oraclePassphrase)); err != nil {
			t.Errorf("Unlock() error = %v", err)
		}
	})
}

// TestSqInspectsOurNodeKey has sq describe node keys we generate: their
// algorithms, flags and protection (row 7).
func TestSqInspectsOurNodeKey(t *testing.T) {

	t.Parallel()

	for _, aead := range []bool{false, true} {
		t.Run(fmt.Sprintf("aead=%t", aead), func(t *testing.T) {

			t.Parallel()

			secret := newOracleNodeKey(t, aead).secret
			lines := sqtest.InspectLines(t, secret)

			for _, want := range []string{
				"Public-key algo: EdDSA",
				"Key flags: certification, signing",
				"Public-key algo: ECDH",
				"Key flags: transport encryption, data-at-rest encryption",
				"Secret key: Encrypted",
			} {
				if !containsLine(lines, want) {
					t.Errorf("sq inspect has no line %q:\n%s", want, sqtest.Inspect(t, secret))
				}
			}

			want := []string{
				"Version: 4", "S2K: Iterated", "Hash: SHA256", "Hash bytes: 65536", "Sym. algo: AES-256",
				"Features: SEIPDv1",
			}
			absent := "AEAD preferences: AES256+GCM"

			if aead {
				want[len(want)-1] = "Features: SEIPDv1, SEIPDv2"
				want, absent = append(want, absent), "Features: SEIPDv1"
			}

			dump := sqtest.PacketDumpLines(t, secret)

			for _, line := range want {
				if !containsLine(dump, line) {
					t.Errorf("sq packet dump has no line %q", line)
				}
			}

			if containsLine(dump, absent) {
				t.Errorf("sq packet dump has the line %q", absent)
			}
		})
	}
}

// newOracleNodeKey returns a new node key, with AEAD preferences if aead
// is set.
func newOracleNodeKey(tb testing.TB, aead bool) *oracleKey {

	tb.Helper()

	key, err := pgp.GenerateNodeKey(rand.Reader, &pgp.NodeKeyParams{
		UserID:     nodeKeyUserID,
		Passphrase: []byte(oraclePassphrase),
		AEAD:       aead,
		Time:       time.Now().Add(-time.Minute),
	})
	if err != nil {
		tb.Fatalf("GenerateNodeKey() error = %v", err)
	}

	secret, err := key.Append(nil)
	if err != nil {
		tb.Fatal(err)
	}

	cert, err := key.Public().Append(nil)
	if err != nil {
		tb.Fatal(err)
	}

	return &oracleKey{key: key, secret: secret, cert: cert}
}

// readKeyring reads the keys in data, failing the test on an error.
func readKeyring(tb testing.TB, data []byte) *pgp.Keyring {

	tb.Helper()

	kr, err := pgp.ReadKeyring(data)
	if err != nil {
		tb.Fatalf("ReadKeyring() error = %v", err)
	}

	return kr
}

// randomData returns size random octets.
func randomData(tb testing.TB, size int) []byte {

	tb.Helper()

	data := make([]byte, size)
	if _, err := rand.Read(data); err != nil {
		tb.Fatal(err)
	}

	return data
}

// pkesks returns the PKESK packets of a binary message.
func pkesks(tb testing.TB, message []byte) []byte {

	tb.Helper()

	packets, err := packet.Parse(message)
	if err != nil {
		tb.Fatal(err)
	}

	var out []byte

	for _, p := range packets {
		if p.Tag() == packet.TagPKESK {
			if out, err = packet.Append(out, p); err != nil {
				tb.Fatal(err)
			}
		}
	}

	return out
}

// seipdOf returns the SEIPD packet of a binary message.
func seipdOf(tb testing.TB, message []byte) *packet.SEIPD {

	tb.Helper()

	packets, err := packet.Parse(message)
	if err != nil {
		tb.Fatal(err)
	}

	for _, p := range packets {
		if s, ok := p.(*packet.SEIPD); ok {
			return s
		}
	}

	tb.Fatal("message has no SEIPD packet")

	return nil
}

// containsLine reports whether lines holds want.
func containsLine(lines []string, want string) bool { return slices.Contains(lines, want) }
