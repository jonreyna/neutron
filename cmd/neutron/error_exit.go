package main

import (
	"context"
	"errors"

	"github.com/jonreyna/neutron/internal/drive"
	"github.com/jonreyna/neutron/internal/drive/account"
	"github.com/jonreyna/neutron/internal/profile"
)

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
	// exitQuota means the Drive storage quota ran out.
	exitQuota = 3
	// exitAuth means signing in failed or the profile has no usable
	// session.
	exitAuth = 4
	// exitHumanVerification means Proton asked for a CAPTCHA.
	exitHumanVerification = 5
	// exitLocked means another neutron process is using this profile.
	exitLocked = 6
	// exitCanceled means SIGINT or SIGTERM stopped the command.
	exitCanceled = 130
)

// errorUsage wraps err as a usage error, which exits with [exitUsage].
func errorUsage(err error) error { return &errorExit{err: err, code: exitUsage} }

// Error returns the underlying error's message.
func (e *errorExit) Error() string { return e.err.Error() }

// Unwrap returns the underlying error.
func (e *errorExit) Unwrap() error { return e.err }

// exitCodeOf returns the exit code for err: 0 for nil, the code of an
// [errorExit] anywhere in its chain, the code for the first sentinel in
// [exitCodeFor] that err wraps, and [exitFailed] otherwise.
func exitCodeOf(err error) int {

	if err == nil {
		return 0
	}

	if exit, ok := errors.AsType[*errorExit](err); ok {
		return exit.code
	}

	for _, ec := range exitCodeFor() {
		if errors.Is(err, ec.err) {
			return ec.code
		}
	}

	return exitFailed
}

// exitCodeFor lists the sentinel errors with their own exit codes, in the
// order exitCodeOf checks them. A canceled context comes first because the
// signal is what the user did last.
func exitCodeFor() []struct {
	err  error
	code int
} {

	return []struct {
		err  error
		code int
	}{
		{context.Canceled, exitCanceled},
		{drive.ErrHumanVerification, exitHumanVerification},
		{drive.ErrQuotaExceeded, exitQuota},
		{account.ErrWrongCredentials, exitAuth},
		{account.ErrWrongTwoFactorCode, exitAuth},
		{account.ErrWrongMailboxPassword, exitAuth},
		{account.ErrTwoFactorRequired, exitAuth},
		{account.ErrMailboxPasswordRequired, exitAuth},
		{account.ErrNoKeysUnlocked, exitAuth},
		{account.ErrSessionExpired, exitAuth},
		{account.ErrInvalidSession, exitAuth},
		{account.ErrBrowserSignInTimedOut, exitAuth},
		{account.ErrForkPayload, exitAuth},
		{profile.ErrNoSession, exitAuth},
		{profile.ErrSessionNotPrivate, exitAuth},
		{profile.ErrLocked, exitLocked},
	}
}
