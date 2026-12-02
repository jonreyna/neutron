package api_test

import (
	"fmt"
	"net/http"
	"time"

	"github.com/jonreyna/neutron/internal/drive/api"
)

// ExampleAppVersion shows the x-pm-appversion header format sent by neutron.
func ExampleAppVersion() {
	fmt.Println(api.AppVersion("v0.1.0", "alpha", "9f8e7d6c5b4a"))
	// Output:
	// external-drive-jonreyna_neutron@0.1.0-alpha+9f8e7d6c
}

// ExampleParseRetryAfter shows parsing both delta-seconds and HTTP-date
// Retry-After header values.
func ExampleParseRetryAfter() {

	now := time.Date(2026, time.December, 1, 12, 0, 0, 0, time.UTC)

	d1, ok1 := api.ParseRetryAfter("12", now)
	d2, ok2 := api.ParseRetryAfter(now.Add(30*time.Second).Format(http.TimeFormat), now)

	fmt.Println(d1, ok1)
	fmt.Println(d2, ok2)
	// Output:
	// 12s true
	// 30s true
}
