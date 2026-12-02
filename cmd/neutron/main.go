package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"syscall"
)

// main runs the command line with a context that SIGINT and SIGTERM
// cancel, and exits with the code its error maps to.
func main() {

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)

	err := run(ctx, os.Args[1:], &process{
		stdin:  os.Stdin,
		stdout: os.Stdout,
		stderr: os.Stderr,
		getenv: os.Getenv,
	})

	stop()

	if err != nil {
		//nolint:errcheck // stderr is the last place left to report anything
		fmt.Fprintln(os.Stderr, "neutron:", err)
	}

	os.Exit(exitCodeOf(err))
}
