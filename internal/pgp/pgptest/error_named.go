package pgptest

import (
	"errors"
	"testing"

	"github.com/jonreyna/neutron/internal/pgp"
)

// Error names the property tests expect, as vectors give them.
const (
	// nameBadSignature is the text of [pgp.ErrBadSignature].
	nameBadSignature = "bad signature"
	// nameKeyNotFound is the text of [pgp.ErrKeyNotFound].
	nameKeyNotFound = "key not found"
	// nameUnsupported is the text of [pgp.ErrUnsupported].
	nameUnsupported = "unsupported"
	// nameUnsigned is the text of [pgp.ErrUnsigned].
	nameUnsigned = "unsigned"
	// nameBadPassphrase is the text of [pgp.ErrBadPassphrase].
	nameBadPassphrase = "bad passphrase"
)

// errorNamed returns the pgp sentinel whose text is name, the form
// vectors give expected errors in. It fails the test for a name it
// doesn't know.
func errorNamed(tb testing.TB, name string) error {

	tb.Helper()

	for _, err := range []error{
		pgp.ErrUnsupported, pgp.ErrMalformed, pgp.ErrIntegrity, pgp.ErrBadSignature, pgp.ErrBadPassphrase,
		pgp.ErrKeyNotFound, pgp.ErrUnsigned, pgp.ErrLocked,
	} {
		if err.Error() == name {
			return err
		}
	}

	tb.Fatalf("no pgp error named %q", name)

	return nil
}

// checkError fails the test unless err matches the error named want, or
// is nil when want is empty.
func checkError(tb testing.TB, what string, err error, want string) {

	tb.Helper()

	switch {
	case want == "" && err != nil:
		tb.Fatalf("%s error = %v, want none", what, err)
	case want != "" && !errors.Is(err, errorNamed(tb, want)):
		tb.Fatalf("%s error = %v, want %s", what, err, want)
	default:
	}
}
