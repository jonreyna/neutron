package bcrypt

import (
	"encoding/base64"
	"fmt"
)

// bcryptAlphabet is the 64-character alphabet bcrypt uses for salts and
// digests (./A-Za-z0-9, unpadded).
const bcryptAlphabet = "./ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"

// EncodeBase64 encodes src using bcrypt's base64 alphabet without padding.
func EncodeBase64(src []byte) string {
	return base64Encoding().EncodeToString(src)
}

// DecodeBase64 decodes an unpadded bcrypt base64 string into raw bytes,
// returning [ErrMalformed] if encoded contains invalid characters or a
// truncated final quantum.
func DecodeBase64(encoded string) ([]byte, error) {

	out, err := base64Encoding().DecodeString(encoded)
	if err != nil {
		return nil, fmt.Errorf("%w: bcrypt base64: %w", ErrMalformed, err)
	}

	return out, nil
}

// base64Encoding returns the unpadded bcrypt base64 encoding.
func base64Encoding() *base64.Encoding {
	return base64.NewEncoding(bcryptAlphabet).WithPadding(base64.NoPadding)
}
