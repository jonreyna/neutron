package api

import "net/http"

// httpResponse bundles the buffered body, status code, and headers from
// one HTTP round trip.
type httpResponse struct {
	// body holds the bounded response payload bytes.
	body []byte
	// status is the HTTP status code.
	status int
	// header holds the HTTP response headers.
	header http.Header
}
