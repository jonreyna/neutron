// Package sqtest runs Sequoia's sq as a test oracle: an OpenPGP
// implementation written independently of this one, in another language.
// It is the one place that knows sq's command line, so a change to sq's
// flags is a one-file fix.
//
// Its functions exist only under the oracle build tag, and only tests
// call them:
//
//	go test -tags oracle ./...
//
// sq always runs with --home=none, so it never reads or writes a key
// store, and it only ever sees throwaway test data, never real keys.
// [Version] reports the sq version for the test log; the tests fail with
// a clear message when sq isn't installed.
package sqtest
