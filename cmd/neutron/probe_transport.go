package main

import (
	"io"
	"net/http"
	"strings"
	"sync"
)

// probeTransport is the HTTP transport neutron probe sends every request
// through. It records each request's method, path, and status and the
// Retry-After and x-pm-drive-requirements response headers. It can also
// stop every request after a chosen one succeeds, so an upload fails at
// that point the way it would if neutron crashed there, rollback included.
type probeTransport struct {
	// base sends the requests that aren't stopped.
	base http.RoundTripper

	// mu guards the fields below.
	mu sync.Mutex
	// requests lists every request in the order its response arrived.
	requests []probeRequest
	// retryAfter lists every Retry-After header value seen, in order.
	retryAfter []string
	// driveRequirements is the last x-pm-drive-requirements value seen.
	driveRequirements string
	// cutAfter, while set, says which successful request starts the cut.
	cutAfter func(method, path string) bool
	// cutting is true once the cut has started: every request is stopped.
	cutting bool
	// cuts counts the requests stopped since the cut was armed.
	cuts int
}

const (
	// probeCutStatus is the status of a response the transport makes up for
	// a request it stopped. A 4xx isn't retried, so the stop costs no
	// backoff.
	probeCutStatus = http.StatusBadRequest
	// probeCutBody is the Proton-style error body of a stopped request.
	probeCutBody = `{"Error":"stopped by neutron probe to leave a draft behind"}`
	// headerRetryAfter is the Retry-After response header.
	headerRetryAfter = "Retry-After"
	// headerDriveRequirements is Proton's x-pm-drive-requirements header.
	headerDriveRequirements = "X-Pm-Drive-Requirements"
)

// newProbeTransport returns a probeTransport that sends through base.
func newProbeTransport(base http.RoundTripper) *probeTransport {
	return &probeTransport{base: base}
}

// RoundTrip sends req through t.base and records the response, or answers
// it with a made-up error response while a cut is in progress.
func (t *probeTransport) RoundTrip(req *http.Request) (*http.Response, error) {

	t.mu.Lock()
	cutting := t.cutting
	if cutting {
		t.cuts++
		t.requests = append(t.requests, probeRequest{method: req.Method, path: req.URL.Path, status: probeCutStatus})
	}
	t.mu.Unlock()

	if cutting {
		if req.Body != nil {
			//nolint:errcheck,gosec // G104: the body was never sent; RoundTrip must close it, and nothing is lost
			req.Body.Close()
		}

		return cutResponse(req), nil
	}

	resp, err := t.base.RoundTrip(req)
	if err != nil {
		//nolint:wrapcheck // a RoundTripper passes its base's error through; http.Client wraps it
		return nil, err
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	t.requests = append(t.requests, probeRequest{method: req.Method, path: req.URL.Path, status: resp.StatusCode})

	if v := resp.Header.Get(headerRetryAfter); v != "" {
		t.retryAfter = append(t.retryAfter, v)
	}

	if v := resp.Header.Get(headerDriveRequirements); v != "" {
		t.driveRequirements = v
	}

	if t.cutAfter != nil && resp.StatusCode < http.StatusMultipleChoices && t.cutAfter(req.Method, req.URL.Path) {
		t.cutting = true
	}

	return resp, nil
}

// armCut makes the transport stop every request after the first
// successful one that match accepts, until [probeTransport.disarmCut].
func (t *probeTransport) armCut(match func(method, path string) bool) {

	t.mu.Lock()
	t.cutAfter = match
	t.cutting = false
	t.cuts = 0
	t.mu.Unlock()
}

// disarmCut ends the cut and returns how many requests it stopped.
func (t *probeTransport) disarmCut() int {

	t.mu.Lock()
	defer t.mu.Unlock()

	cuts := t.cuts
	t.cutAfter = nil
	t.cutting = false
	t.cuts = 0

	return cuts
}

// mark returns a position in the request log for [probeTransport.since].
func (t *probeTransport) mark() int {

	t.mu.Lock()
	defer t.mu.Unlock()

	return len(t.requests)
}

// since returns whether a request after mark, with method and a path
// containing part, succeeded.
func (t *probeTransport) since(mark int, method, part string) bool {

	t.mu.Lock()
	defer t.mu.Unlock()

	for _, r := range t.requests[mark:] {
		if r.method == method && strings.Contains(r.path, part) && r.status < http.StatusMultipleChoices {
			return true
		}
	}

	return false
}

// headers returns the Retry-After values and the last
// x-pm-drive-requirements value seen so far.
func (t *probeTransport) headers() ([]string, string) {

	t.mu.Lock()
	defer t.mu.Unlock()

	return append([]string(nil), t.retryAfter...), t.driveRequirements
}

// cutResponse returns the made-up error response for a stopped request.
func cutResponse(req *http.Request) *http.Response {

	return &http.Response{
		Status:        http.StatusText(probeCutStatus),
		StatusCode:    probeCutStatus,
		Proto:         "HTTP/1.1",
		ProtoMajor:    1,
		ProtoMinor:    1,
		Header:        http.Header{"Content-Type": {"application/json"}},
		Body:          io.NopCloser(strings.NewReader(probeCutBody)),
		ContentLength: int64(len(probeCutBody)),
		Request:       req,
	}
}
