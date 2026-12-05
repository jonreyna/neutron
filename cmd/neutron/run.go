package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
)

// parentDirSegment is the POSIX parent directory path segment.
const parentDirSegment = ".."

// errNoCommand reports a command line without a command.
var errNoCommand = errors.New("no command")

// errUnknownCommand reports a command neutron doesn't have.
var errUnknownCommand = errors.New("unknown command")

// errUnexpectedArgument reports an argument left over after a command's
// flags.
var errUnexpectedArgument = errors.New("unexpected argument")

// errUnknownSessionStore reports a --session-store value other than auto,
// keyring or file.
var errUnknownSessionStore = errors.New("unknown session store")

// run executes the command line in args, which excludes the program name.
// Command output goes to proc.stdout and diagnostics to proc.stderr;
// canceling ctx stops the command. The returned error maps to the exit
// code with [exitCodeOf]. A command's -h has already printed its flags, so
// it returns nil.
func run(ctx context.Context, args []string, proc *process) error {

	if len(args) == 0 {
		return usageFailure(proc.stderr, errNoCommand)
	}

	name := args[0]
	rest := args[1:]

	if name == "help" || name == "-h" || name == "-help" || name == "--help" {
		return writeUsage(proc.stdout)
	}

	err := dispatchCommand(ctx, name, rest, proc)
	if errors.Is(err, flag.ErrHelp) {
		return nil
	}

	return err
}

// dispatchCommand routes a non-help command name to its handler.
func dispatchCommand(ctx context.Context, name string, args []string, proc *process) error {

	if handled, err := dispatchDriveCommand(ctx, name, args, proc); handled {
		return err
	}

	switch name {
	case "manifest":
		return runManifest(args, proc)
	case "status":
		return runStatus(args, proc)
	case "version":
		return runVersion(args, proc)
	case "debug":
		return runDebug(ctx, args, proc.stdout, proc.stderr)
	default:
		return usageFailure(proc.stderr, fmt.Errorf("%w %q", errUnknownCommand, name))
	}
}

// dispatchDriveCommand handles network-backed Drive commands.
func dispatchDriveCommand(ctx context.Context, name string, args []string, proc *process) (bool, error) {

	switch name {
	case "login":
		return true, runLogin(ctx, args, proc)
	case "probe":
		return true, runProbe(ctx, args, proc)
	case "sync":
		return true, runSync(ctx, args, proc)
	case "watch":
		return true, runWatch(ctx, args, proc)
	case "restore":
		return true, runRestore(ctx, args, proc)
	case "verify":
		return true, runVerify(ctx, args, proc)
	case "repair":
		return true, runRepair(ctx, args, proc)
	default:
		return false, nil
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
