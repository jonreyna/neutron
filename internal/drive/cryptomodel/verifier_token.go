package cryptomodel

import (
	"encoding/base64"
	"fmt"
)

// VerifierCodeSize is the fixed 32-byte length of Proton Drive's revision
// block verification challenge and XOR verifier token.
const VerifierCodeSize = 32

// ComputeVerifierToken computes Proton Drive's base64 block verifier token:
// base64(XOR(verificationCode[0..31], zeroPad(ciphertext, 32)[0..31])).
func ComputeVerifierToken(verificationCode, ciphertext []byte) (string, error) {

	if len(verificationCode) != VerifierCodeSize {
		return "", fmt.Errorf(
			"%w: got %d bytes, want %d",
			ErrInvalidVerifierCode,
			len(verificationCode),
			VerifierCodeSize,
		)
	}

	var token [VerifierCodeSize]byte
	for i := range VerifierCodeSize {
		var b byte
		if i < len(ciphertext) {
			b = ciphertext[i]
		}

		token[i] = verificationCode[i] ^ b
	}

	return base64.StdEncoding.EncodeToString(token[:]), nil
}
