package main

import (
	"fmt"
	"net/http"
	"strings"
	"sync/atomic"
	"time"
)

// storageGetPeak records the most block downloads (GET /storage/blocks/)
// in flight at once, holding each one for hold so overlapping requests
// can be seen.
type storageGetPeak struct {
	// base sends actual HTTP requests.
	base http.RoundTripper
	// hold delays each block download before it is sent.
	hold time.Duration
	// inFlight counts block downloads in progress.
	inFlight atomic.Int32
	// peak is the highest inFlight value seen.
	peak atomic.Int32
}

// RoundTrip forwards req to base, tracking concurrent block downloads.
func (tr *storageGetPeak) RoundTrip(req *http.Request) (*http.Response, error) {

	if req.Method == http.MethodGet && strings.HasPrefix(req.URL.Path, "/storage/blocks/") {
		n := tr.inFlight.Add(1)
		defer tr.inFlight.Add(-1)

		for {
			old := tr.peak.Load()
			if n <= old || tr.peak.CompareAndSwap(old, n) {
				break
			}
		}

		time.Sleep(tr.hold)
	}

	resp, err := tr.base.RoundTrip(req)
	if err != nil {
		return nil, fmt.Errorf("round trip: %w", err)
	}

	return resp, nil
}
