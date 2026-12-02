//go:build oracle

package sqtest

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// keyFileMode keeps a key file sq reads private to the user.
const keyFileMode = 0o600

// Run runs sq --home=none with args, feeding it stdin, and returns what
// it wrote to stdout. It fails the test if sq isn't installed or exits
// with an error.
func Run(tb testing.TB, stdin []byte, args ...string) []byte {

	tb.Helper()

	stdout, _ := execute(tb, stdin, args...)

	return stdout
}

// execute runs sq --home=none with args and returns its stdout and
// stderr, failing the test if sq exits with an error.
func execute(tb testing.TB, stdin []byte, args ...string) ([]byte, string) {

	tb.Helper()

	stdout, stderr, err := attempt(tb, stdin, args...)
	if err != nil {
		tb.Fatalf("sq %v: %v: %s", args, err, stderr)
	}

	return stdout, stderr
}

// attempt runs sq --home=none --batch with args and returns its stdout,
// its stderr and the error it exited with, if any.
func attempt(tb testing.TB, stdin []byte, args ...string) ([]byte, string, error) {

	tb.Helper()

	path, err := exec.LookPath("sq")
	if err != nil {
		tb.Fatalf("the oracle tests need Sequoia's sq (pacman -S sequoia-sq): %v", err)
	}

	// G204: the path comes from LookPath and the arguments from the tests.
	args = append([]string{"--home=none", "--batch"}, args...)
	cmd := exec.CommandContext(tb.Context(), path, args...) //nolint:gosec // G204: see above
	cmd.Stdin = bytes.NewReader(stdin)

	var stdout, stderr bytes.Buffer

	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err = cmd.Run()

	return stdout.Bytes(), stderr.String(), err
}

// tempFile writes data to a new private file in the test's temporary
// directory and returns its path.
func tempFile(tb testing.TB, name string, data []byte) string {

	tb.Helper()

	path := filepath.Join(tb.TempDir(), name)
	if err := os.WriteFile(path, data, keyFileMode); err != nil {
		tb.Fatal(err)
	}

	return path
}

// Version returns sq's version line, such as "sq 1.4.1".
func Version(tb testing.TB) string {

	tb.Helper()

	stdout, stderr := execute(tb, nil, "version")

	for line := range strings.Lines(string(stdout) + stderr) {
		return strings.TrimSuffix(line, "\n")
	}

	return ""
}

// PacketDump returns sq packet dump's description of the binary OpenPGP
// data.
func PacketDump(tb testing.TB, data []byte) string {

	tb.Helper()

	return string(Run(tb, data, "packet", "dump"))
}

// PacketDumpLines returns the trimmed, non-empty lines of sq packet
// dump's description of the binary OpenPGP data, such as "Features:
// SEIPDv1".
func PacketDumpLines(tb testing.TB, data []byte) []string {

	tb.Helper()

	var lines []string

	for line := range strings.Lines(PacketDump(tb, data)) {
		if line = strings.TrimSpace(line); line != "" {
			lines = append(lines, line)
		}
	}

	return lines
}

// Decrypt returns the plaintext of the binary message, decrypted by sq
// with a throwaway secret key, armored or binary.
func Decrypt(tb testing.TB, key, message []byte) []byte {

	tb.Helper()

	return Run(tb, message, "decrypt", "--recipient-file", tempFile(tb, "key.pgp", key))
}
