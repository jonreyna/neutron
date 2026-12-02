package bcrypt_test

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/jonreyna/neutron/internal/bcrypt"
	"github.com/jonreyna/neutron/internal/vectortest"
)

// bcryptInputs holds the inputs of a bcrypt vector.json.
type bcryptInputs struct {
	// PasswordHex is the hex-encoded password bytes.
	PasswordHex string `json:"password_hex"`
	// Setting is the 29-byte bcrypt setting prefix.
	Setting string `json:"setting"`
}

// bcryptExpected holds the expected result of a bcrypt vector.json.
type bcryptExpected struct {
	// Hash is the expected 60-byte bcrypt hash string.
	Hash string `json:"hash"`
	// Error names the expected sentinel error text, when hashing must fail.
	Error string `json:"error"`
}

// TestHashVectors checks Hash and Compare against all published bcrypt
// vectors (OpenBSD, Openwall crypt_blowfish, x/crypto and Proton go-srp).
func TestHashVectors(t *testing.T) {

	t.Parallel()

	for _, vec := range vectortest.Load(t, "bcrypt") {
		t.Run(vec.ID, func(t *testing.T) {

			t.Parallel()

			var in bcryptInputs
			var want bcryptExpected
			vec.Decode(t, &in, &want)

			password := vectortest.Hex(t, in.PasswordHex)
			got, err := bcrypt.Hash(password, []byte(in.Setting))

			if want.Error != "" {
				if err == nil {
					t.Fatalf("Hash succeeded (%q), want error %q", got, want.Error)
				}

				if want.Error == "unsupported" && !errors.Is(err, bcrypt.ErrUnsupported) {
					t.Fatalf("Hash error = %v, want ErrUnsupported", err)
				}

				return
			}

			if err != nil {
				t.Fatalf("Hash: %v", err)
			}

			if string(got) != want.Hash {
				t.Fatalf("Hash = %q, want %q", got, want.Hash)
			}

			if cmpErr := bcrypt.Compare(got, password); cmpErr != nil {
				t.Fatalf("Compare(matching): %v", cmpErr)
			}

			// Flip one byte within the 72-byte password window to verify
			// mismatch detection.
			wrong := make([]byte, len(password)+1)
			copy(wrong, password)
			if len(password) > 0 {
				wrong = wrong[:len(password)]
				wrong[0] ^= 0x01
			} else {
				wrong[0] = 'x'
			}

			if cmpErr := bcrypt.Compare(got, wrong); !errors.Is(cmpErr, bcrypt.ErrMismatch) {
				t.Fatalf("Compare(wrong) = %v, want ErrMismatch", cmpErr)
			}

			// Passing the full 60-byte hash back as the setting must
			// reproduce the exact same hash.
			again, err := bcrypt.Hash(password, got)
			if err != nil {
				t.Fatalf("Hash(full hash as setting): %v", err)
			}

			if !bytes.Equal(again, got) {
				t.Fatalf("Hash(full hash) = %q, want %q", again, got)
			}
		})
	}
}

// TestHashRejectsInvalidSettings verifies error classification and ensures
// the password never appears in error messages.
func TestHashRejectsInvalidSettings(t *testing.T) {

	t.Parallel()

	const plantedSecret = "planted-secret-password-9f8e7d"

	cases := []struct {
		name    string
		setting string
		wantErr error
	}{
		{"empty", "", bcrypt.ErrMalformed},
		{"too short", "$2y$10$short", bcrypt.ErrMalformed},
		{"between setting and hash length", "$2y$10$PTTsDBs/mlLnSk6VmtFgheEXTRA", bcrypt.ErrMalformed},
		{"bad leading char", "%2y$10$PTTsDBs/mlLnSk6VmtFghe", bcrypt.ErrMalformed},
		{"bad major version", "$3a$10$PTTsDBs/mlLnSk6VmtFghe", bcrypt.ErrMalformed},
		{"missing dollar after minor", "$2y!10$PTTsDBs/mlLnSk6VmtFghe", bcrypt.ErrMalformed},
		{"missing dollar after cost", "$2y$10!PTTsDBs/mlLnSk6VmtFghe", bcrypt.ErrMalformed},
		{"unsupported minor 2x", "$2x$10$PTTsDBs/mlLnSk6VmtFghe", bcrypt.ErrUnsupported},
		{"unsupported minor 2z", "$2z$10$PTTsDBs/mlLnSk6VmtFghe", bcrypt.ErrUnsupported},
		{"non-digit cost", "$2y$ab$PTTsDBs/mlLnSk6VmtFghe", bcrypt.ErrMalformed},
		{"signed cost", "$2y$+4$PTTsDBs/mlLnSk6VmtFghe", bcrypt.ErrMalformed},
		{"cost below min", "$2y$03$PTTsDBs/mlLnSk6VmtFghe", bcrypt.ErrInvalidCost},
		{"cost zero", "$2y$00$PTTsDBs/mlLnSk6VmtFghe", bcrypt.ErrInvalidCost},
		{"cost above max", "$2y$32$PTTsDBs/mlLnSk6VmtFghe", bcrypt.ErrInvalidCost},
		{"invalid base64 plus in salt", "$2y$10$PTTsDBs+mlLnSk6VmtFghe", bcrypt.ErrMalformed},
		{"invalid base64 pad in salt", "$2y$10$PTTsDBs/mlLnSk6VmtFg==", bcrypt.ErrMalformed},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {

			t.Parallel()

			got, err := bcrypt.Hash([]byte(plantedSecret), []byte(tc.setting))
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("Hash(%q) error = %v, want %v", tc.setting, err, tc.wantErr)
			}

			if got != nil {
				t.Fatalf("Hash(%q) returned non-nil hash %q on error", tc.setting, got)
			}

			if strings.Contains(err.Error(), plantedSecret) {
				t.Fatalf("error leaked password: %v", err)
			}
		})
	}
}

// TestCompareRejectsMalformedHash checks that Compare validates hash length
// and propagates setting errors without leaking the password.
func TestCompareRejectsMalformedHash(t *testing.T) {

	t.Parallel()

	const plantedSecret = "planted-compare-secret-1a2b3c"

	cases := []struct {
		name    string
		hash    string
		wantErr error
	}{
		{"empty", "", bcrypt.ErrMalformed},
		{"prefix only", "$2y$10$PTTsDBs/mlLnSk6VmtFghe", bcrypt.ErrMalformed},
		{"truncated hash", "$2y$10$PTTsDBs/mlLnSk6VmtFgheNSiK/lSwtJsrBLLDK3kZYI7193nInq", bcrypt.ErrMalformed},
		{"oversized hash", "$2y$10$PTTsDBs/mlLnSk6VmtFgheNSiK/lSwtJsrBLLDK3kZYI7193nInqyX", bcrypt.ErrMalformed},
		{"unsupported version", "$2x$10$PTTsDBs/mlLnSk6VmtFgheNSiK/lSwtJsrBLLDK3kZYI7193nInqy", bcrypt.ErrUnsupported},
		{"invalid cost", "$2y$32$PTTsDBs/mlLnSk6VmtFgheNSiK/lSwtJsrBLLDK3kZYI7193nInqy", bcrypt.ErrInvalidCost},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {

			t.Parallel()

			err := bcrypt.Compare([]byte(tc.hash), []byte(plantedSecret))
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("Compare(%q) = %v, want %v", tc.hash, err, tc.wantErr)
			}

			if strings.Contains(err.Error(), plantedSecret) {
				t.Fatalf("error leaked password: %v", err)
			}
		})
	}
}

// TestBase64 checks EncodeBase64 and DecodeBase64 against the published
// x/crypto/bcrypt vector and edge cases.
func TestBase64(t *testing.T) {

	t.Parallel()

	cases := []struct {
		name    string
		raw     []byte
		encoded string
	}{
		{
			name:    "x/crypto 16-byte salt",
			raw:     []byte{101, 201, 101, 75, 19, 227, 199, 20, 239, 236, 133, 32, 30, 109, 243, 30},
			encoded: "XajjQvNhvvRt5GSeFk1xFe",
		},
		{
			name:    "empty",
			raw:     []byte{},
			encoded: "",
		},
		{
			name:    "all zeros 16 bytes",
			raw:     make([]byte, 16),
			encoded: "......................",
		},
		{
			name:    "all 0xff 3 bytes",
			raw:     []byte{0xff, 0xff, 0xff},
			encoded: "9999",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {

			t.Parallel()

			gotEnc := bcrypt.EncodeBase64(tc.raw)
			if gotEnc != tc.encoded {
				t.Fatalf("EncodeBase64 = %q, want %q", gotEnc, tc.encoded)
			}

			gotRaw, err := bcrypt.DecodeBase64(tc.encoded)
			if err != nil {
				t.Fatalf("DecodeBase64(%q): %v", tc.encoded, err)
			}

			if !bytes.Equal(gotRaw, tc.raw) {
				t.Fatalf("DecodeBase64 = %x, want %x", gotRaw, tc.raw)
			}
		})
	}

	invalidCases := []struct {
		name    string
		encoded string
	}{
		{"plus character", "Xajj+vNhvvRt5GSeFk1xFe"},
		{"padding equals", "XajjQvNhvvRt5GSeFk1xFe=="},
		{"illegal single char", "A"},
	}

	for _, tc := range invalidCases {
		t.Run("invalid/"+tc.name, func(t *testing.T) {

			t.Parallel()

			if _, err := bcrypt.DecodeBase64(tc.encoded); !errors.Is(err, bcrypt.ErrMalformed) {
				t.Fatalf("DecodeBase64(%q) = %v, want ErrMalformed", tc.encoded, err)
			}
		})
	}
}
