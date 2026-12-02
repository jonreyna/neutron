//go:build oracle

package sqtest

import (
	"fmt"
	"os"
	"testing"
)

// Sign returns sq's detached binary signature over data by a throwaway
// secret key.
func Sign(tb testing.TB, key, data []byte) []byte {

	tb.Helper()

	sig := tb.TempDir() + "/data.sig"
	Run(tb, nil, "sign", "--binary", "--signer-file", tempFile(tb, "key.pgp", key), "--signature-file", sig,
		tempFile(tb, "data", data))

	out, err := os.ReadFile(sig) //nolint:gosec // G304: a path in the test's temporary directory
	if err != nil {
		tb.Fatal(err)
	}

	return out
}

// SignCleartext returns text as a cleartext signed message by a
// throwaway secret key.
func SignCleartext(tb testing.TB, key, text []byte) []byte {

	tb.Helper()

	return Run(tb, text, "sign", "--cleartext", "--signer-file", tempFile(tb, "key.pgp", key))
}

// Verify checks a detached signature over data with cert and returns
// sq's error if the check fails.
func Verify(tb testing.TB, cert, data, signature []byte) error {

	tb.Helper()

	_, stderr, err := attempt(tb, nil, "verify", "--signer-file", tempFile(tb, "cert.pgp", cert),
		"--signature-file", tempFile(tb, "data.sig", signature), tempFile(tb, "data", data))
	if err != nil {
		return fmt.Errorf("sq verify: %w: %s", err, stderr)
	}

	return nil
}

// VerifyMessage decrypts a binary message with a throwaway secret key
// locked with password, checks its inline signature against cert, and
// returns the plaintext, or sq's error if either fails.
func VerifyMessage(tb testing.TB, key []byte, password string, cert, message []byte) ([]byte, error) {

	tb.Helper()

	stdout, stderr, err := attempt(tb, message, "--password-file", tempFile(tb, "password", []byte(password)),
		"decrypt", "--recipient-file", tempFile(tb, "key.pgp", key), "--signer-file", tempFile(tb, "cert.pgp", cert))
	if err != nil {
		return nil, fmt.Errorf("sq decrypt: %w: %s", err, stderr)
	}

	return stdout, nil
}
