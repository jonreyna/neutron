package main

import "time"

// watchOptions holds parsed flags and merged profile defaults for
// "neutron watch".
type watchOptions struct {
	// sync holds shared source, destination, exclude, delete, and concurrency
	// options.
	sync syncOptions
	// quietPeriod is the quiet delay before uploading a coalesced path.
	quietPeriod time.Duration
	// maxDelay is the maximum wait for a continuously changing file.
	maxDelay time.Duration
	// remotePoll is the interval between Drive volume event polls.
	remotePoll time.Duration
	// reconcileEvery is the interval between full safety reconciles.
	reconcileEvery time.Duration
}
