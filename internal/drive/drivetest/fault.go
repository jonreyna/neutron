package drivetest

import (
	"net/http"

	"github.com/jonreyna/neutron/internal/drive/api"
)

// Fault describes one injected server failure rule matched in order by
// [Server].
type Fault struct {
	// Method optionally restricts the fault to one HTTP method. Empty
	// matches all methods.
	Method string
	// PathPrefix optionally restricts the fault to paths starting with
	// this prefix. Empty matches all paths.
	PathPrefix string
	// Remaining is the number of matching requests to fail; zero fails
	// indefinitely until faults are reset.
	Remaining int
	// Kind selects how the failure is delivered.
	Kind FaultKind
	// Status is the HTTP status code written for FaultStatus and
	// FaultAPIError.
	Status int
	// RetryAfter is the Retry-After header value sent on the response when
	// non-empty.
	RetryAfter string
	// Code is the Proton error code written for FaultAPIError.
	Code api.Code
	// Message is the Error text written for FaultAPIError.
	Message string
	// Details is an optional JSON object serialized into Details on
	// FaultAPIError responses.
	Details any
}

// FaultRateLimit returns a [Fault] that responds with HTTP 429 and
// retryAfter for count matching requests (0 for unlimited).
func FaultRateLimit(pathPrefix, retryAfter string, count int) Fault {

	return Fault{
		PathPrefix: pathPrefix,
		Remaining:  count,
		Kind:       FaultStatus,
		Status:     http.StatusTooManyRequests,
		RetryAfter: retryAfter,
		Message:    "too many requests",
	}
}

// FaultBadGateway returns a [Fault] that responds with HTTP 502 for count
// matching requests (0 for unlimited).
func FaultBadGateway(pathPrefix string, count int) Fault {

	return Fault{
		PathPrefix: pathPrefix,
		Remaining:  count,
		Kind:       FaultStatus,
		Status:     http.StatusBadGateway,
		Message:    "bad gateway",
	}
}

// FaultDrop returns a [Fault] that drops the TCP connection without a
// response for count matching requests (0 for unlimited).
func FaultDrop(pathPrefix string, count int) Fault {

	return Fault{
		PathPrefix: pathPrefix,
		Remaining:  count,
		Kind:       FaultDropConnection,
	}
}

// FaultCode returns a [Fault] that writes a Proton JSON error with status,
// code, and message for count matching requests (0 for unlimited).
func FaultCode(pathPrefix string, status int, code api.Code, message string, count int) Fault {

	return Fault{
		PathPrefix: pathPrefix,
		Remaining:  count,
		Kind:       FaultAPIError,
		Status:     status,
		Code:       code,
		Message:    message,
	}
}

// FaultHumanVerification returns a [Fault] that rejects requests with
// Proton's Code 9001 human verification challenge.
func FaultHumanVerification(pathPrefix string, count int) Fault {

	return FaultCode(
		pathPrefix,
		http.StatusUnprocessableEntity,
		api.CodeHumanVerificationRequired,
		"human verification required",
		count,
	)
}

// FaultQuota returns a [Fault] that rejects requests with the given Proton
// quota error code.
func FaultQuota(pathPrefix string, code api.Code, count int) Fault {

	return FaultCode(
		pathPrefix,
		http.StatusUnprocessableEntity,
		code,
		"storage quota exceeded",
		count,
	)
}
