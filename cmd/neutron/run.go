package main

import (
	"context"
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

// errUnexpectedArgument reports an argument left over after a command's
// flags.
var errUnexpectedArgument = errors.New("unexpected argument")

// run executes the command line in args, which excludes the program name.
// Command output goes to proc.stdout and diagnostics to proc.stderr;
// canceling ctx stops the command. The returned error maps to the exit
// code with [exitCodeOf].
func run(ctx context.Context, args []string, proc *process) error {

	if len(args) == 0 {
		return usageFailure(proc.stderr, errNoCommand)
	}

	switch name := args[0]; name {
	case "help", "-h", "-help", "--help":
		return writeUsage(proc.stdout)
	case "login":
		return runLogin(ctx, args[1:], proc)
	case "probe":
		return runProbe(ctx, args[1:], proc)
	case "sync":
		return runSync(ctx, args[1:], proc)
	case "manifest":
		return runManifest(args[1:], proc)
	case "debug":
		return runDebug(ctx, args[1:], proc.stdout, proc.stderr)
	case "watch", "status", "restore", "verify", "repair":
		return fmt.Errorf("%s: %w", name, errNotImplemented)
	default:
		return usageFailure(proc.stderr, fmt.Errorf("%w %q", errUnknownCommand, name))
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
