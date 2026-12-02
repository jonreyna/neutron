package main

// probeRequest is one HTTP request the probe's transport saw.
type probeRequest struct {
	// method is the HTTP method.
	method string
	// path is the URL path, without the query.
	path string
	// status is the response's HTTP status code. A request the transport
	// stopped records [probeCutStatus].
	status int
}
