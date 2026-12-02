package api

import "encoding/json"

// envelope decodes the common Proton JSON response header fields.
type envelope struct {
	// Code is Proton's application status code (1000/1001/1002 on success).
	Code Code `json:"Code"`
	// Error is Proton's human-readable error description, if any.
	Error string `json:"Error"`
	// Details holds optional structured error details (such as conflict IDs).
	Details json.RawMessage `json:"Details"`
}
