package pgp_test

import (
	"testing"

	"github.com/jonreyna/neutron/internal/pgp/pgptest"
)

// TestHarness runs the shared OpenPGP vectors and property tests against
// this package.
func TestHarness(t *testing.T) {

	t.Parallel()

	pgptest.Run(t, impl{})
}
