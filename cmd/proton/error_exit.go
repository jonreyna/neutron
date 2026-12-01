package main

import "errors"

// errorExit is an error that carries the process exit code it maps to.
type errorExit struct {
	// err is the underlying error, printed to stderr.
	err error
	// code is the process exit code, one of the exit constants.
	code int
}

// Exit codes that run's errors map to. The full table is in the package
// documentation; codes join this block as commands start using them.
const (
	// exitFailed means some items failed, or the command doesn't exist yet.
	exitFailed = 1
	// exitUsage means the command line was wrong.
	exitUsage = 2
)

// errorUsage wraps err as a usage error, which exits with [exitUsage].
func errorUsage(err error) error { return &errorExit{err: err, code: exitUsage} }

// Error returns the underlying error's message.
func (e *errorExit) Error() string { return e.err.Error() }

// Unwrap returns the underlying error.
func (e *errorExit) Unwrap() error { return e.err }

// exitCodeOf returns the exit code for err: 0 for nil, the code of an
// [errorExit] anywhere in its chain, and [exitFailed] otherwise.
func exitCodeOf(err error) int {

	if err == nil {
		return 0
	}

	if exit, ok := errors.AsType[*errorExit](err); ok {
		return exit.code
	}

	return exitFailed
}
