package vectortest

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// Load returns every vector of the given kind, sorted by path. It fails
// the test if it can't find the vectors or there are none of that kind.
func Load(tb testing.TB, kind string) []Vector {

	tb.Helper()

	vectors := LoadOptional(tb, kind)
	if len(vectors) == 0 {
		tb.Fatalf("found no vectors of kind %q", kind)
	}

	return vectors
}

// LoadOptional returns every vector of the given kind, sorted by path, or
// nil when none of that kind exist yet.
func LoadOptional(tb testing.TB, kind string) []Vector {

	tb.Helper()

	dir := vectorsDir(tb)

	paths, err := filepath.Glob(filepath.Join(dir, "*", "*", "vector.json"))
	if err != nil || len(paths) == 0 {
		tb.Fatalf("found no vectors under %s: %v", dir, err)
	}

	var vectors []Vector

	for _, path := range paths {
		raw, err := os.ReadFile(path) //nolint:gosec // G304: a glob result under the module's testdata
		if err != nil {
			tb.Fatal(err)
		}

		var v Vector

		if err := json.Unmarshal(raw, &v); err != nil {
			tb.Fatalf("%s: %v", path, err)
		}

		if v.Kind == kind {
			vectors = append(vectors, v)
		}
	}

	return vectors
}

// vectorsDir returns testdata/vectors in the module root: the nearest
// directory above the working directory that holds go.mod.
func vectorsDir(tb testing.TB) string {

	tb.Helper()

	dir, err := os.Getwd()
	if err != nil {
		tb.Fatal(err)
	}

	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return filepath.Join(dir, "testdata", "vectors")
		}

		parent := filepath.Dir(dir)
		if parent == dir {
			tb.Fatal("found no go.mod above the working directory")
		}

		dir = parent
	}
}
