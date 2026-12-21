package main

import (
	"net/http"
	"sync/atomic"
)

// watchStartupTransport fails the first failCount HTTP requests (or all
// requests when failCount < 0) with err before forwarding to base.
type watchStartupTransport struct {
	// base handles requests once transient failures finish.
	base http.RoundTripper
	// failCount limits how many requests fail; negative fails forever.
	failCount int32
	// err is returned on failed requests.
	err error
	// calls records total RoundTrip invocations.
	calls atomic.Int32
}

// RoundTrip simulates transient boot-time network failures before delegating
// to base.
func (transport *watchStartupTransport) RoundTrip(req *http.Request) (*http.Response, error) {

	call := transport.calls.Add(1)
	if transport.failCount < 0 || call <= transport.failCount {
		return nil, transport.err
	}

	resp, err := transport.base.RoundTrip(req)
	if err != nil {
		//nolint:wrapcheck // RoundTripper passes its base's error through; http.Client wraps it
		return nil, err
	}

	return resp, nil
}
