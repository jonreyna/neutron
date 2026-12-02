package upload

import (
	"os"
	"testing"
)

// closeFile closes f and reports a failure on t.
func closeFile(t *testing.T, f *os.File) {

	t.Helper()

	if err := f.Close(); err != nil {
		t.Errorf("Close %s: %v", f.Name(), err)
	}
}
