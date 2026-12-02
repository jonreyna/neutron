package api

// VerifierToken carries the base64-encoded XOR block verifier token
// required by POST /drive/blocks.
type VerifierToken struct {
	// Token is base64(XOR(verificationCode[0..31], zeroPad(block, 32))).
	Token string `json:"Token"`
}
