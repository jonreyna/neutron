package api

// VerificationResponse is the response from the v2 revision verification
// endpoint.
type VerificationResponse struct {
	// VerificationCode is the base64-encoded 32-byte block verifier
	// challenge issued by Proton for this draft revision.
	VerificationCode string `json:"VerificationCode"`
	// ContentKeyPacket is the base64-encoded OpenPGP PKESK packet wrapping
	// the file's content session key.
	ContentKeyPacket string `json:"ContentKeyPacket"`
}
