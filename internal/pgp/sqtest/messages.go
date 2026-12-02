//go:build oracle

package sqtest

import (
	"fmt"
	"strings"
	"testing"
)

// DecryptLocked returns the plaintext of a message, decrypted by sq with
// a throwaway secret key locked with password.
func DecryptLocked(tb testing.TB, key []byte, password string, message []byte) []byte {

	tb.Helper()

	return Run(tb, message, "--password-file", tempFile(tb, "password", []byte(password)),
		"decrypt", "--recipient-file", tempFile(tb, "key.pgp", key))
}

// DecryptWithSessionKey returns the plaintext of a message, decrypted by
// sq with only its session key: the cipher ID and the key in hex, as in
// "9:1A2B...".
func DecryptWithSessionKey(tb testing.TB, cipher int, key, message []byte) []byte {

	tb.Helper()

	return Run(tb, message, "decrypt", "--session-key", fmt.Sprintf("%d:%X", cipher, key))
}

// SessionKey returns the session key sq finds in a message for a
// throwaway secret key, in uppercase hex.
func SessionKey(tb testing.TB, key, message []byte) string {

	tb.Helper()

	_, stderr := execute(tb, message, "decrypt", "--recipient-file", tempFile(tb, "key.pgp", key),
		"--dump-session-key", "--output", tb.TempDir()+"/plain")

	for line := range strings.Lines(stderr) {
		if _, key, ok := strings.Cut(line, "Session key: "); ok {
			return strings.ToUpper(strings.TrimSpace(key))
		}
	}

	tb.Fatalf("sq printed no session key: %s", stderr)

	return ""
}

// Encrypt returns a binary message sq encrypted to cert, signed inline
// with the throwaway secret key signer unless signer is nil.
func Encrypt(tb testing.TB, cert, signer, data []byte) []byte {

	tb.Helper()

	args := []string{"encrypt", "--binary", "--for-file", tempFile(tb, "cert.pgp", cert)}
	if signer == nil {
		args = append(args, "--without-signature")
	} else {
		args = append(args, "--signer-file", tempFile(tb, "signer.pgp", signer))
	}

	return Run(tb, data, args...)
}
