package watch_test

import (
	"fmt"

	"github.com/jonreyna/neutron/internal/watch"
)

// ExampleDefaultEditorExcludes prints the built-in watch-mode temporary file
// exclude patterns.
func ExampleDefaultEditorExcludes() {

	fmt.Println(len(watch.DefaultEditorExcludes()))
	// Output:
	// 6
}
