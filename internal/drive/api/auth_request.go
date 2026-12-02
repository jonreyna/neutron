package api

// AuthRequest is the request body for POST /auth/v4.
type AuthRequest struct {
	// Username is the Proton username or email address.
	Username string `json:"Username"`
	// ClientEphemeral is the base64-encoded 256-byte client ephemeral A.
	ClientEphemeral string `json:"ClientEphemeral"`
	// ClientProof is the base64-encoded 256-byte client SRP proof M1.
	ClientProof string `json:"ClientProof"`
	// SRPSession is the session handle returned by POST /auth/v4/info.
	SRPSession string `json:"SRPSession"` //nolint:tagliatelle // Proton wire field is literally "SRPSession"
}
