package api

import (
	"net/http"
	"strconv"
	"strings"
	"time"
)

// DefaultRetryAfterDelay is the fallback wait duration when a 429 response
// omits Retry-After or sets it to zero.
const DefaultRetryAfterDelay = 10 * time.Second

// ParseRetryAfter parses an HTTP Retry-After header value per RFC 9110
// §10.2.3, accepting either non-negative delta-seconds or an HTTP-date
// relative to now. It returns the parsed duration (clamped to zero for
// past dates) and true when the header was valid.
func ParseRetryAfter(value string, now time.Time) (time.Duration, bool) {

	trimmed := strings.TrimSpace(value)
	if trimmed == "" {
		return 0, false
	}

	if secs, err := strconv.ParseInt(trimmed, 10, 64); err == nil {
		if secs < 0 {
			return 0, false
		}

		return time.Duration(secs) * time.Second, true
	}

	when, err := http.ParseTime(trimmed)
	if err != nil {
		return 0, false
	}

	if !when.After(now) {
		return 0, true
	}

	return when.Sub(now), true
}
