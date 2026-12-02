package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"time"
)

// Error is an error response returned by Proton's HTTP or Drive API.
type Error struct {
	// Status is the HTTP status code returned by the server.
	Status int
	// Code is the Proton response code from the JSON body, or zero when
	// the body did not contain one.
	Code Code
	// Message is the server's Error text, falling back to the HTTP status.
	Message string
	// RetryAfter is the server's requested retry delay from the
	// Retry-After header, or zero if the header was absent or invalid.
	RetryAfter time.Duration
	// Details holds the raw JSON Details object from the response body, if
	// present.
	Details json.RawMessage
}

// nilErrorText is returned when Error() is called on a nil receiver.
const nilErrorText = "<nil>"

// ErrNotFound reports a missing Drive node or revision (Code 2501).
var ErrNotFound = errors.New("not found")

// ErrQuotaExceeded reports an exhausted Drive or account storage quota.
var ErrQuotaExceeded = errors.New("quota exceeded")

// ErrHumanVerification reports a Proton CAPTCHA or human verification gate.
var ErrHumanVerification = errors.New("human verification")

// ErrCursorExpired reports an expired Drive events cursor requiring a full
// refresh.
var ErrCursorExpired = errors.New("cursor expired")

// ErrUnauthorized reports an HTTP 401 unauthorized response.
var ErrUnauthorized = errors.New("unauthorized")

// Error formats the HTTP status, Proton code, and message for logging.
func (e *Error) Error() string {

	if e == nil {
		return nilErrorText
	}

	msg := e.Message
	if msg == "" {
		msg = http.StatusText(e.Status)
	}

	if e.Code != 0 {
		return fmt.Sprintf("proton api error (status %d, code %d): %s", e.Status, e.Code, msg)
	}

	return fmt.Sprintf("proton api error (status %d): %s", e.Status, msg)
}

// Unwrap maps known Proton error codes and HTTP statuses to sentinel errors
// so callers can test them with [errors.Is].
func (e *Error) Unwrap() error {

	if e == nil {
		return nil
	}

	if e.Code == CodeNotExists {
		return ErrNotFound
	}

	if e.Code == CodeHumanVerificationRequired {
		return ErrHumanVerification
	}

	if e.Code.IsQuota() {
		return ErrQuotaExceeded
	}

	if e.Status == http.StatusUnauthorized {
		return ErrUnauthorized
	}

	return nil
}
