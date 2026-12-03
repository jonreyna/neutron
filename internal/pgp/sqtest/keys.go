//go:build oracle

package sqtest

import (
	"strings"
	"testing"
)

// GenerateKey returns a new throwaway secret key from sq key generate
// with the cv25519 cipher suite, for profile "rfc4880" (v4) or "rfc9580"
// (v6), unprotected or locked with password if it isn't empty.
func GenerateKey(tb testing.TB, profile, password string) []byte {

	tb.Helper()

	return GenerateKeySuite(tb, profile, "cv25519", password)
}

// GenerateKeySuite returns a new throwaway secret key from sq key
// generate with the cipher suite named suite (cv25519, rsa2k, rsa3k or
// rsa4k), as [GenerateKey] does.
func GenerateKeySuite(tb testing.TB, profile, suite, password string) []byte {

	tb.Helper()

	dir := tb.TempDir()
	args := []string{
		"key", "generate", "--own-key", "--profile", profile, "--cipher-suite", suite,
		"--userid", "<oracle@example.invalid>", "--output", "-", "--rev-cert", dir + "/rev.pgp",
	}

	if password == "" {
		args = append(args, "--without-password")
	} else {
		args = append(args, "--new-password-file", tempFile(tb, "password", []byte(password)))
	}

	return Run(tb, nil, args...)
}

// Inspect returns sq inspect's description of a key.
func Inspect(tb testing.TB, key []byte) string {

	tb.Helper()

	return string(Run(tb, nil, "inspect", tempFile(tb, "key.pgp", key)))
}

// InspectLines returns the trimmed lines of sq inspect's description of
// a key, such as "Key flags: certification, signing".
func InspectLines(tb testing.TB, key []byte) []string {

	tb.Helper()

	var lines []string

	for line := range strings.Lines(Inspect(tb, key)) {
		if line = strings.TrimSpace(line); line != "" {
			lines = append(lines, line)
		}
	}

	return lines
}
