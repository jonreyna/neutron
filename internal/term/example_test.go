//go:build linux

package term_test

import (
	"fmt"

	"github.com/jonreyna/neutron/internal/term"
)

// ExampleIsTerminal demonstrates checking whether a descriptor is a terminal.
func ExampleIsTerminal() {

	fmt.Println(term.IsTerminal(-1))
	// Output:
	// false
}
