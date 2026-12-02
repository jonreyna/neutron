package testutil

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// File and directory permissions for test fixture files.
const (
	// fixtureDirPerm grants owner-only access to fixture directories.
	fixtureDirPerm = 0o700
	// fixtureFilePerm grants owner read/write access to fixture files.
	fixtureFilePerm = 0o600
)

// WriteFile creates parent directories as needed and writes data to path,
// failing tb immediately on error.
func WriteFile(tb testing.TB, path string, data []byte) {

	tb.Helper()

	if err := os.MkdirAll(filepath.Dir(path), fixtureDirPerm); err != nil {
		tb.Fatalf("mkdir %s: %v", filepath.Dir(path), err)
	}

	if err := os.WriteFile(path, data, fixtureFilePerm); err != nil {
		tb.Fatalf("write %s: %v", path, err)
	}
}

// WriteTree creates a directory tree under root from a map of relative file
// paths to contents. Relative paths must be local to root.
func WriteTree(tb testing.TB, root string, files map[string]string) {

	tb.Helper()

	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}

	slices.Sort(names)

	for _, name := range names {
		if !filepath.IsLocal(name) {
			tb.Fatalf("fixture path %q is not local to root", name)
		}

		WriteFile(tb, filepath.Join(root, name), []byte(files[name]))
	}
}
