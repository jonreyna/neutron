package filter_test

import (
	"fmt"

	"github.com/jonreyna/neutron/internal/filter"
)

// ExampleCheckName demonstrates validating local filenames before syncing to
// Proton Drive.
func ExampleCheckName() {

	fmt.Println(filter.CheckName("notes:2026.md") == nil)
	fmt.Println(filter.CheckName("badname.") == nil)
	// Output:
	// true
	// false
}

// ExampleMatcher demonstrates compiling and evaluating exclude patterns.
func ExampleMatcher() {

	m, err := filter.NewMatcher([]string{
		"**/node_modules/",
		"*.tmp",
	})
	if err != nil {
		fmt.Println("error:", err)
		return
	}

	pat, ok := m.MatchDir("web/app/node_modules")
	fmt.Println(ok, pat)
	// Output:
	// true **/node_modules/
}
