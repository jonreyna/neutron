package srp

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"math/big"
	"strings"
	"testing"

	"github.com/jonreyna/neutron/internal/vectortest"
)

// srpInputs holds the inputs of an srp vector.json.
type srpInputs struct {
	// Version is the SRP auth version (3 or 4).
	Version int `json:"version"`
	// Password is the plaintext login password.
	Password string `json:"password"`
	// SaltBase64 is the standard-base64 10-byte SRP salt.
	SaltBase64 string `json:"salt_base64"`
	// SignedModulus is the cleartext-signed OpenPGP modulus.
	SignedModulus string `json:"signed_modulus"`
	// ServerEphemeralBase64 is the standard-base64 256-byte server ephemeral.
	ServerEphemeralBase64 string `json:"server_ephemeral_base64"`
	// ClientSecretHex is the hex-encoded 256-byte little-endian client secret.
	ClientSecretHex string `json:"client_secret_hex"`
}

// srpExpected holds the expected outputs of an srp vector.json.
type srpExpected struct {
	// ModulusBase64 is the expected standard-base64 256-byte modulus.
	ModulusBase64 string `json:"modulus_base64"`
	// ClientEphemeralBase64 is the expected base64 client ephemeral A.
	ClientEphemeralBase64 string `json:"client_ephemeral_base64"`
	// ClientProofBase64 is the expected base64 client proof M1.
	ClientProofBase64 string `json:"client_proof_base64"`
	// ServerProofBase64 is the expected base64 server proof M2.
	ServerProofBase64 string `json:"server_proof_base64"`
}

// keyPassphraseInputs holds the inputs of a key-passphrase vector.json.
type keyPassphraseInputs struct {
	// Password is the plaintext account or mailbox password.
	Password string `json:"password"`
	// SaltBase64 is the standard-base64 16-byte key salt.
	SaltBase64 string `json:"salt_base64"`
}

// keyPassphraseExpected holds the expected outputs of a key-passphrase
// vector.json.
type keyPassphraseExpected struct {
	// MailboxPassword is the expected 60-byte bcrypt mailbox password.
	MailboxPassword string `json:"mailbox_password"`
	// KeyPassphrase is the expected 31-byte salted key passphrase.
	KeyPassphrase string `json:"key_passphrase"`
}

// testServer implements the server side of Proton's SRP-6a handshake for
// end-to-end tests.
type testServer struct {
	// n is the SRP prime modulus.
	n *big.Int
	// verifier is v = 2^x mod N.
	verifier *big.Int
	// multiplier is k = H(g || N) mod N.
	multiplier *big.Int
	// secret is the server's random exponent b.
	secret *big.Int
	// ephemeralBytes is the 256-byte little-endian server ephemeral B.
	ephemeralBytes []byte
}

// testModulusTwo is the second Proton-signed modulus from ProtonMail/go-srp
// (srp_test.go TestNewAuth), including its trailing newline.
const testModulusTwo = "-----BEGIN PGP SIGNED MESSAGE-----\n" +
	"Hash: SHA256\n\n" +
	"o4ycZ14/7LfHkuSKWNlpQEh6bwLMVKvo0MFqVq9wHXwkZ/zMcqYaVhqNvLyDB0WY5Uv/Bo23JQsox52lM+4jPydw9/A9saAj8erLCc3ZaZHxOl/a8tlYTq7FeDrbhSSgivwTKJ5Y9otla/U8FATZBxqi7nqDihS5/7x/yK3VRnEsBG1i5DcY1UQK3KD9i9v7N2QTuGFYnRCv0MFsHzrQZWvUa1NsUhozU5PSV5s7hZkb/p6J3B9ybD6+LzuLS9fyLMcVdxzn2WUXG7JLeBbqsoECUfq9KP2waTzVLELOenWUV1wbioceJsaiP97ViwNJdnKx1ICoYu2c+z8ctVcqlw==\n" +
	"-----BEGIN PGP SIGNATURE-----\n" +
	"Version: ProtonMail\n" +
	"Comment: https://protonmail.com\n\n" +
	"wl4EARYIABAFAlwB1j0JEDUFhcTpUY8mAAB02wD5AOhMNS/K6/nvaeRhTr5n\n" +
	"iDGMalQccYlb58XzUEhqf3sBAOcTsz0fP3PVdMQYBbqcBl9Y6LGIG9DF4B4H\n" +
	"ZeLCoyYN\n" +
	"=cAxM\n" +
	"-----END PGP SIGNATURE-----\n"

// TestSRPVectors verifies modulus checking and deterministic SRP proofs for
// versions 3 and 4 against published ProtonMail/go-srp vectors.
func TestSRPVectors(t *testing.T) {

	t.Parallel()

	for _, vec := range vectortest.Load(t, "srp") {
		t.Run(vec.ID, func(t *testing.T) {

			t.Parallel()

			var in srpInputs
			var want srpExpected
			vec.Decode(t, &in, &want)

			modBytes, err := VerifyModulus([]byte(in.SignedModulus))
			if err != nil {
				t.Fatalf("VerifyModulus: %v", err)
			}

			if gotB64 := base64.StdEncoding.EncodeToString(modBytes); gotB64 != want.ModulusBase64 {
				t.Fatalf("modulus = %s, want %s", gotB64, want.ModulusBase64)
			}

			salt := decodeBase64(t, in.SaltBase64)
			serverEphemeral := decodeBase64(t, in.ServerEphemeralBase64)
			secret := fromLittleEndian(vectortest.Hex(t, in.ClientSecretHex))

			ch := &Challenge{
				Version:         in.Version,
				Password:        []byte(in.Password),
				Salt:            salt,
				SignedModulus:   []byte(in.SignedModulus),
				ServerEphemeral: serverEphemeral,
			}

			proofs, err := proveWithModulus(ch, modBytes, secret)
			if err != nil {
				t.Fatalf("proveWithModulus: %v", err)
			}

			if got := base64.StdEncoding.EncodeToString(proofs.ClientEphemeral); got != want.ClientEphemeralBase64 {
				t.Fatalf("client ephemeral = %s, want %s", got, want.ClientEphemeralBase64)
			}

			if got := base64.StdEncoding.EncodeToString(proofs.ClientProof); got != want.ClientProofBase64 {
				t.Fatalf("client proof = %s, want %s", got, want.ClientProofBase64)
			}

			if got := base64.StdEncoding.EncodeToString(proofs.ExpectedServerProof); got != want.ServerProofBase64 {
				t.Fatalf("server proof = %s, want %s", got, want.ServerProofBase64)
			}

			wantServerProof := decodeBase64(t, want.ServerProofBase64)
			if err := proofs.VerifyServer(wantServerProof); err != nil {
				t.Fatalf("VerifyServer(matching): %v", err)
			}

			tampered := append([]byte(nil), wantServerProof...)
			tampered[0] ^= 0x01
			if err := proofs.VerifyServer(tampered); !errors.Is(err, ErrServerProofMismatch) {
				t.Fatalf("VerifyServer(tampered) = %v, want ErrServerProofMismatch", err)
			}

			if err := proofs.VerifyServer(nil); !errors.Is(err, ErrServerProofMismatch) {
				t.Fatalf("VerifyServer(nil) = %v, want ErrServerProofMismatch", err)
			}
		})
	}
}

// TestKeyPassphraseVectors checks MailboxPassword and KeyPassphrase against
// published Proton vectors.
func TestKeyPassphraseVectors(t *testing.T) {

	t.Parallel()

	for _, vec := range vectortest.Load(t, "key-passphrase") {
		t.Run(vec.ID, func(t *testing.T) {

			t.Parallel()

			var in keyPassphraseInputs
			var want keyPassphraseExpected
			vec.Decode(t, &in, &want)

			salt := decodeBase64(t, in.SaltBase64)

			gotMailbox, err := MailboxPassword([]byte(in.Password), salt)
			if err != nil {
				t.Fatalf("MailboxPassword: %v", err)
			}

			if string(gotMailbox) != want.MailboxPassword {
				t.Fatalf("MailboxPassword = %q, want %q", gotMailbox, want.MailboxPassword)
			}

			gotKey, err := KeyPassphrase([]byte(in.Password), salt)
			if err != nil {
				t.Fatalf("KeyPassphrase: %v", err)
			}

			if string(gotKey) != want.KeyPassphrase {
				t.Fatalf("KeyPassphrase = %q, want %q", gotKey, want.KeyPassphrase)
			}
		})
	}
}

// TestVerifyModulus verifies valid moduli and rejects tampered signatures
// and framing violations.
func TestVerifyModulus(t *testing.T) {

	t.Parallel()

	tamperedSig := strings.Replace(testModulusTwo, "ZeLCoyYN", "ZeLCoyYM", 1)
	tamperedBody := strings.Replace(testModulusTwo, "o4ycZ14/", "o4ycZ14+", 1)

	cases := []struct {
		name    string
		input   string
		wantErr error
	}{
		{"valid second Proton modulus with trailing newline", testModulusTwo, nil},
		{"tampered signature", tamperedSig, ErrInvalidModulus},
		{"tampered modulus body", tamperedBody, ErrInvalidModulus},
		{"trailing data after signature", testModulusTwo + "extra", ErrMalformed},
		{"leading data before header", "extra\n" + testModulusTwo, ErrMalformed},
		{"duplicate end marker", testModulusTwo + cleartextEnd, ErrMalformed},
		{"empty input", "", ErrMalformed},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {

			t.Parallel()

			got, err := VerifyModulus([]byte(tc.input))
			if tc.wantErr == nil {
				if err != nil {
					t.Fatalf("VerifyModulus: %v", err)
				}

				if len(got) != ModulusBytes {
					t.Fatalf("modulus length = %d, want %d", len(got), ModulusBytes)
				}

				return
			}

			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("VerifyModulus error = %v, want %v", err, tc.wantErr)
			}
		})
	}
}

// TestParseModulusRejectsUnsafe checks that parseModulus enforces length,
// bit length, residue mod 8, safe primality and the Lucas test.
func TestParseModulusRejectsUnsafe(t *testing.T) {

	t.Parallel()

	valid, err := VerifyModulus([]byte(testModulusTwo))
	if err != nil {
		t.Fatalf("VerifyModulus: %v", err)
	}

	shortBitLen := append([]byte(nil), valid...)
	shortBitLen[ModulusBytes-1] &= 0x7f

	evenModulus := append([]byte(nil), valid...)
	evenModulus[0] &^= 0x01

	mod8One := append([]byte(nil), valid...)
	mod8One[0] = (mod8One[0] &^ 0x07) | 0x01

	mod8Five := append([]byte(nil), valid...)
	mod8Five[0] = (mod8Five[0] &^ 0x07) | 0x05

	mod8Seven := append([]byte(nil), valid...)
	mod8Seven[0] = (mod8Seven[0] &^ 0x07) | 0x07

	// 2^2047 + 7115 is a 2048-bit prime congruent to 3 mod 8 (so it passes
	// the Lucas check), but (N-1)/2 is composite.
	nonSafePrime := new(big.Int).Lsh(big.NewInt(1), ModulusBits-1)
	nonSafePrime.Add(nonSafePrime, big.NewInt(7115))

	// 2^2047 + 18891 is a 2048-bit composite congruent to 3 mod 8 whose half
	// (N-1)/2 = 2^2046 + 9445 is prime, so only the Lucas test rejects it.
	compositeWithPrimeHalf := new(big.Int).Lsh(big.NewInt(1), ModulusBits-1)
	compositeWithPrimeHalf.Add(compositeWithPrimeHalf, big.NewInt(18891))

	cases := []struct {
		name     string
		modulus  []byte
		wantText string
	}{
		{"too short", valid[:ModulusBytes-1], "bytes"},
		{"too long", append(append([]byte(nil), valid...), 0), "bytes"},
		{"fewer than 2048 bits", shortBitLen, "bit length"},
		{"even", evenModulus, "not 3 mod 8"},
		{"1 mod 8", mod8One, "not 3 mod 8"},
		{"5 mod 8", mod8Five, "not 3 mod 8"},
		{"7 mod 8", mod8Seven, "not 3 mod 8"},
		{"non-safe prime 3 mod 8", toLittleEndian(nonSafePrime), "safe prime"},
		{"composite with prime half", toLittleEndian(compositeWithPrimeHalf), "Lucas"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {

			t.Parallel()

			_, err := parseModulus(tc.modulus)
			if !errors.Is(err, ErrInvalidModulus) {
				t.Fatalf("parseModulus = %v, want ErrInvalidModulus", err)
			}

			if !strings.Contains(err.Error(), tc.wantText) {
				t.Fatalf("parseModulus error = %q, want substring %q", err.Error(), tc.wantText)
			}
		})
	}
}

// TestPasswordHelpersRejectInvalidInputs checks error sentinels and ensures
// secret passwords never appear in error messages.
func TestPasswordHelpersRejectInvalidInputs(t *testing.T) {

	t.Parallel()

	const probe = "planted-srp-probe-7c6b5a"

	validMod, err := VerifyModulus([]byte(testModulusTwo))
	if err != nil {
		t.Fatalf("VerifyModulus: %v", err)
	}

	validSalt := make([]byte, SaltSize)

	hashCases := []struct {
		name    string
		version int
		salt    []byte
		modulus []byte
		wantErr error
	}{
		{"version 0", 0, validSalt, validMod, ErrUnsupported},
		{"version 1", 1, validSalt, validMod, ErrUnsupported},
		{"version 2", 2, validSalt, validMod, ErrUnsupported},
		{"version 5", 5, validSalt, validMod, ErrUnsupported},
		{"short salt", Version4, make([]byte, SaltSize-1), validMod, ErrMalformed},
		{"long salt", Version4, make([]byte, KeySaltSize), validMod, ErrMalformed},
		{"bad modulus length", Version4, validSalt, validMod[:10], ErrMalformed},
	}

	for _, tc := range hashCases {
		t.Run("HashPassword/"+tc.name, func(t *testing.T) {

			t.Parallel()

			_, err := HashPassword(tc.version, []byte(probe), tc.salt, tc.modulus)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("HashPassword error = %v, want %v", err, tc.wantErr)
			}

			if strings.Contains(err.Error(), probe) {
				t.Fatalf("error leaked password: %v", err)
			}
		})
	}

	keyCases := []struct {
		name string
		salt []byte
	}{
		{"empty salt", nil},
		{"10-byte SRP salt", make([]byte, SaltSize)},
		{"15-byte salt", make([]byte, KeySaltSize-1)},
		{"17-byte salt", make([]byte, KeySaltSize+1)},
	}

	for _, tc := range keyCases {
		t.Run("KeyPassphrase/"+tc.name, func(t *testing.T) {

			t.Parallel()

			if _, err := MailboxPassword([]byte(probe), tc.salt); !errors.Is(err, ErrMalformed) {
				t.Fatalf("MailboxPassword error = %v, want ErrMalformed", err)
			}

			_, err := KeyPassphrase([]byte(probe), tc.salt)
			if !errors.Is(err, ErrMalformed) {
				t.Fatalf("KeyPassphrase error = %v, want ErrMalformed", err)
			}

			if strings.Contains(err.Error(), probe) {
				t.Fatalf("error leaked password: %v", err)
			}
		})
	}
}

// TestProveRejectsInvalidChallenges checks input validation in Prove.
func TestProveRejectsInvalidChallenges(t *testing.T) {

	t.Parallel()

	validMod, err := VerifyModulus([]byte(testModulusTwo))
	if err != nil {
		t.Fatalf("VerifyModulus: %v", err)
	}

	n := fromLittleEndian(validMod)
	nMinusOne := new(big.Int).Sub(n, big.NewInt(1))

	zeroEph := make([]byte, ModulusBytes)
	oneEph := toLittleEndian(big.NewInt(1))
	nMinusOneEph := toLittleEndian(nMinusOne)
	validEph := toLittleEndian(big.NewInt(42))

	cases := []struct {
		name    string
		ch      *Challenge
		wantErr error
	}{
		{"nil challenge", nil, ErrMalformed},
		{
			name: "short server ephemeral",
			ch: &Challenge{
				Version:         Version4,
				Password:        []byte("pw"),
				Salt:            make([]byte, SaltSize),
				SignedModulus:   []byte(testModulusTwo),
				ServerEphemeral: make([]byte, 10),
			},
			wantErr: ErrInvalidEphemeral,
		},
		{
			name: "zero server ephemeral",
			ch: &Challenge{
				Version:         Version4,
				Password:        []byte("pw"),
				Salt:            make([]byte, SaltSize),
				SignedModulus:   []byte(testModulusTwo),
				ServerEphemeral: zeroEph,
			},
			wantErr: ErrInvalidEphemeral,
		},
		{
			name: "one server ephemeral",
			ch: &Challenge{
				Version:         Version4,
				Password:        []byte("pw"),
				Salt:            make([]byte, SaltSize),
				SignedModulus:   []byte(testModulusTwo),
				ServerEphemeral: oneEph,
			},
			wantErr: ErrInvalidEphemeral,
		},
		{
			name: "N-1 server ephemeral",
			ch: &Challenge{
				Version:         Version4,
				Password:        []byte("pw"),
				Salt:            make([]byte, SaltSize),
				SignedModulus:   []byte(testModulusTwo),
				ServerEphemeral: nMinusOneEph,
			},
			wantErr: ErrInvalidEphemeral,
		},
		{
			name: "unsupported auth version",
			ch: &Challenge{
				Version:         2,
				Password:        []byte("pw"),
				Salt:            make([]byte, SaltSize),
				SignedModulus:   []byte(testModulusTwo),
				ServerEphemeral: validEph,
			},
			wantErr: ErrUnsupported,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {

			t.Parallel()

			if _, err := Prove(tc.ch); !errors.Is(err, tc.wantErr) {
				t.Fatalf("Prove error = %v, want %v", err, tc.wantErr)
			}
		})
	}
}

// TestEndToEndHandshake runs full randomized client-server SRP-6a exchanges
// using crypto/rand for versions 3 and 4, including wrong-password failure
// and ephemeral freshness.
func TestEndToEndHandshake(t *testing.T) {

	t.Parallel()

	modulusBytes, err := VerifyModulus([]byte(testModulusTwo))
	if err != nil {
		t.Fatalf("VerifyModulus: %v", err)
	}

	cases := []struct {
		name           string
		version        int
		serverPassword []byte
		clientPassword []byte
		wantMatch      bool
	}{
		{"v4 matching UTF-8 password", Version4, []byte("Password\nabc!!~~ä\r\n"), []byte("Password\nabc!!~~ä\r\n"), true},
		{"v3 matching ASCII password", Version3, []byte("correct horse battery staple"), []byte("correct horse battery staple"), true},
		{"v4 empty password", Version4, []byte(""), []byte(""), true},
		{"v4 long password over 72 bytes", Version4, bytes.Repeat([]byte("p"), 80), bytes.Repeat([]byte("p"), 80), true},
		{"v4 wrong password yields proof mismatch", Version4, []byte("right-password"), []byte("wrong-password"), false},
		{"v3 wrong password yields proof mismatch", Version3, []byte("right-password"), []byte("Right-password"), false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {

			t.Parallel()

			salt := make([]byte, SaltSize)
			if _, err := rand.Read(salt); err != nil {
				t.Fatalf("rand.Read: %v", err)
			}

			verifier, err := Verifier(tc.version, tc.serverPassword, salt, modulusBytes)
			if err != nil {
				t.Fatalf("Verifier: %v", err)
			}

			srv := newTestServer(t, modulusBytes, verifier)
			serverEphemeral := srv.challenge()

			ch := &Challenge{
				Version:         tc.version,
				Password:        tc.clientPassword,
				Salt:            salt,
				SignedModulus:   []byte(testModulusTwo),
				ServerEphemeral: serverEphemeral,
			}

			proofs, err := Prove(ch)
			if err != nil {
				t.Fatalf("Prove: %v", err)
			}

			serverProof, ok := srv.verify(proofs.ClientEphemeral, proofs.ClientProof)
			if tc.wantMatch {
				if !ok {
					t.Fatal("server rejected valid client proof")
				}

				if err := proofs.VerifyServer(serverProof); err != nil {
					t.Fatalf("VerifyServer: %v", err)
				}

				return
			}

			if ok {
				t.Fatal("server accepted proof for wrong password")
			}

			if err := proofs.VerifyServer(serverProof); !errors.Is(err, ErrServerProofMismatch) {
				t.Fatalf("VerifyServer(wrong password) = %v, want ErrServerProofMismatch", err)
			}
		})
	}

	t.Run("fresh client ephemerals", func(t *testing.T) {

		t.Parallel()

		salt := make([]byte, SaltSize)
		verifier, err := Verifier(Version4, []byte("pw"), salt, modulusBytes)
		if err != nil {
			t.Fatalf("Verifier: %v", err)
		}

		srv := newTestServer(t, modulusBytes, verifier)
		ch := &Challenge{
			Version:         Version4,
			Password:        []byte("pw"),
			Salt:            salt,
			SignedModulus:   []byte(testModulusTwo),
			ServerEphemeral: srv.challenge(),
		}

		first, err := Prove(ch)
		if err != nil {
			t.Fatalf("first Prove: %v", err)
		}

		second, err := Prove(ch)
		if err != nil {
			t.Fatalf("second Prove: %v", err)
		}

		if bytes.Equal(first.ClientEphemeral, second.ClientEphemeral) {
			t.Fatal("two Prove calls produced identical client ephemerals")
		}

		if bytes.Equal(first.ClientProof, second.ClientProof) {
			t.Fatal("two Prove calls produced identical client proofs")
		}
	})
}

// newTestServer creates a test SRP server with a fresh random secret.
func newTestServer(t *testing.T, modulusBytes, verifierBytes []byte) *testServer {

	t.Helper()

	n, err := parseModulus(modulusBytes)
	if err != nil {
		t.Fatalf("parseModulus: %v", err)
	}

	nMinusOne := new(big.Int).Sub(n, big.NewInt(1))

	k, err := computeMultiplier(modulusBytes, n, nMinusOne)
	if err != nil {
		t.Fatalf("computeMultiplier: %v", err)
	}

	b, err := chooseSecret(big.NewInt(int64(ModulusBits*2)), nMinusOne, nil)
	if err != nil {
		t.Fatalf("chooseSecret: %v", err)
	}

	return &testServer{
		n:          n,
		verifier:   fromLittleEndian(verifierBytes),
		multiplier: k,
		secret:     b,
	}
}

// challenge computes B = (k*v + 2^b) mod N in 256-byte little-endian form.
func (s *testServer) challenge() []byte {

	kv := new(big.Int).Mul(s.multiplier, s.verifier)
	gb := new(big.Int).Exp(big.NewInt(srpGenerator), s.secret, s.n)
	bigB := new(big.Int).Add(kv, gb)
	bigB.Mod(bigB, s.n)

	s.ephemeralBytes = toLittleEndian(bigB)

	return s.ephemeralBytes
}

// verify checks clientEphemeral and clientProof and returns the server's
// proof M2 along with whether the client proof matched.
func (s *testServer) verify(clientEphemeral, clientProof []byte) ([]byte, bool) {

	bigA := fromLittleEndian(clientEphemeral)
	u := computeScramblingParam(clientEphemeral, s.ephemeralBytes)

	vu := new(big.Int).Exp(s.verifier, u, s.n)
	base := new(big.Int).Mul(bigA, vu)
	base.Mod(base, s.n)

	shared := toLittleEndian(new(big.Int).Exp(base, s.secret, s.n))
	wantClientProof := computeClientProof(clientEphemeral, s.ephemeralBytes, shared)
	serverProof := computeServerProof(clientEphemeral, clientProof, shared)

	return serverProof, bytes.Equal(wantClientProof, clientProof)
}

// decodeBase64 decodes standard base64 in tests, failing on error.
func decodeBase64(t *testing.T, s string) []byte {

	t.Helper()

	out, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		t.Fatalf("base64 decode %q: %v", s, err)
	}

	return out
}
