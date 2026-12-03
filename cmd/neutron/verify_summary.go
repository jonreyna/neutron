package main

// verifySummary holds pass and fail counts for "neutron verify".
type verifySummary struct {
	// verified counts files that downloaded, decrypted, and matched SHA-1.
	verified int
	// failed counts files that failed any verification step.
	failed int
}
