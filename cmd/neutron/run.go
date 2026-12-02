package main

import (
	"errors"
	"fmt"
	"io"
)

// errNoCommand reports a command line without a command.
var errNoCommand = errors.New("no command")

// errUnknownCommand reports a command neutron doesn't have.
var errUnknownCommand = errors.New("unknown command")

// errNotImplemented reports a planned command that isn't built yet.
var errNotImplemented = errors.New("not implemented")

// run executes the command line in args, which excludes the program name.
// Normal output goes to stdout and diagnostics to stderr. The returned
// error maps to the exit code with [exitCodeOf].
func run(args []string, stdout, stderr io.Writer) error {

	if len(args) == 0 {
		return usageFailure(stderr, errNoCommand)
	}

	switch name := args[0]; name {
	case "help", "-h", "-help", "--help":
		return writeUsage(stdout)
	case "debug":
		return runDebug(args[1:], stdout, stderr)
	case "login", "probe", "sync", "watch", "status", "restore", "verify", "repair", "manifest":
		return fmt.Errorf("%s: %w", name, errNotImplemented)
	default:
		return usageFailure(stderr, fmt.Errorf("%w %q", errUnknownCommand, name))
	}
}

// usageFailure writes the usage to stderr and returns err as a usage
// error.
func usageFailure(stderr io.Writer, err error) error {

	if werr := writeUsage(stderr); werr != nil {
		return errorUsage(errors.Join(err, werr))
	}

	return errorUsage(err)
}
