package walk_test

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/jonreyna/neutron/internal/filter"
	"github.com/jonreyna/neutron/internal/walk"
)

// ExampleScanner demonstrates scanning one local directory on demand with
// exclude rules applied.
func ExampleScanner() {

	dir, err := os.MkdirTemp("", "neutron-walk-example-*")
	if err != nil {
		fmt.Println("error:", err)
		return
	}

	defer func() { _ = os.RemoveAll(dir) }()

	_ = os.WriteFile(filepath.Join(dir, "notes.txt"), []byte("hi"), 0o600)
	_ = os.Mkdir(filepath.Join(dir, ".cache"), 0o750)

	excludes, _ := filter.NewMatcher([]string{".cache/"})
	scanner, err := walk.New(dir, &walk.Config{Excludes: excludes})
	if err != nil {
		fmt.Println("error:", err)
		return
	}

	res, err := scanner.ScanDir("")
	if err != nil {
		fmt.Println("error:", err)
		return
	}

	fmt.Println(len(res.Files), res.Files[0].Name, len(res.Excluded), res.Excluded[0].Name)
	// Output:
	// 1 notes.txt 1 .cache
}
