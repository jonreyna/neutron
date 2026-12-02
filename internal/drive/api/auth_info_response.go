package api

// AuthInfoResponse is the response body for POST /auth/v4/info.
type AuthInfoResponse struct {
	// Version is the SRP auth version (3 or 4).
	Version int `json:"Version"`
	// Modulus is the cleartext-signed OpenPGP SRP modulus.
	Modulus string `json:"Modulus"`
	// ServerEphemeral is the base64-encoded 256-byte SRP server ephemeral B.
	ServerEphemeral string `json:"ServerEphemeral"`
	// Salt is the base64-encoded 10-byte SRP login salt.
	Salt string `json:"Salt"`
	// SRPSession identifies this login challenge on POST /auth/v4.
	SRPSession string `json:"SRPSession"` //nolint:tagliatelle // Proton wire field is literally "SRPSession"
	// TwoFA reports which 2FA methods are enabled on the account.
	TwoFA AuthTwoFAInfo `json:"2FA"` //nolint:tagliatelle // Proton wire field is literally "2FA"
}
