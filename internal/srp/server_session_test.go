package srp

import (
	"errors"
	"testing"
)

// TestServerSession verifies round-trip SRP-6a handshakes through
// [NewServerSession] and [Prove], rejecting wrong passwords and invalid
// client ephemerals.
func TestServerSession(t *testing.T) {

	t.Parallel()

	modulusBytes, err := VerifyModulus([]byte(testModulusTwo))
	if err != nil {
		t.Fatalf("VerifyModulus: %v", err)
	}

	salt := []byte("0123456789")
	verifier, err := Verifier(Version4, []byte("correct-password"), salt, modulusBytes)
	if err != nil {
		t.Fatalf("Verifier: %v", err)
	}

	cases := []struct {
		name      string
		password  string
		badEph    bool
		wantMatch bool
	}{
		{
			name:      "matching password succeeds",
			password:  "correct-password",
			wantMatch: true,
		},
		{
			name:      "wrong password fails",
			password:  "wrong-password",
			wantMatch: false,
		},
		{
			name:      "malformed client ephemeral fails",
			password:  "correct-password",
			badEph:    true,
			wantMatch: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {

			t.Parallel()

			sess, err := NewServerSession(modulusBytes, verifier)
			if err != nil {
				t.Fatalf("NewServerSession: %v", err)
			}

			proofs, err := Prove(&Challenge{
				Version:         Version4,
				Password:        []byte(tc.password),
				Salt:            salt,
				SignedModulus:   []byte(testModulusTwo),
				ServerEphemeral: sess.Ephemeral(),
			})
			if err != nil {
				t.Fatalf("Prove: %v", err)
			}

			clientEph := proofs.ClientEphemeral
			if tc.badEph {
				clientEph = make([]byte, ModulusBytes)
			}

			serverProof, ok := sess.Verify(clientEph, proofs.ClientProof)
			if ok != tc.wantMatch {
				t.Fatalf("Verify ok = %v, want %v", ok, tc.wantMatch)
			}

			if tc.wantMatch {
				if err := proofs.VerifyServer(serverProof); err != nil {
					t.Fatalf("VerifyServer: %v", err)
				}

				return
			}

			if serverProof != nil {
				t.Fatalf("serverProof = %d bytes on failure, want nil", len(serverProof))
			}
		})
	}

	t.Run("bad verifier length rejected", func(t *testing.T) {

		t.Parallel()

		if _, err := NewServerSession(modulusBytes, []byte("short")); !errors.Is(err, ErrMalformed) {
			t.Fatalf("NewServerSession(short verifier) = %v, want ErrMalformed", err)
		}
	})
}
