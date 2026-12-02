package main

import (
	"fmt"
	"os"
)

// main runs the command line and exits with the code its error maps to.
func main() {

	err := run(os.Args[1:], os.Stdout, os.Stderr)
	if err != nil {
		//nolint:errcheck // stderr is the last place left to report anything
		fmt.Fprintln(os.Stderr, "neutron:", err)
	}

	os.Exit(exitCodeOf(err))
}
