package account

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/base64"
	"encoding/json"
	"fmt"
)

const (
	// forkKeySize is the AES-256 key size of the fork payload key.
	forkKeySize = 32
	// forkNonceSize is the GCM nonce size at the start of the payload.
	forkNonceSize = 12
	// forkTagSize is the GCM tag size at the end of the payload.
	forkTagSize = 16
	// forkAAD is the additional data Proton's account page binds to the
	// fork payload.
	forkAAD = "fork"
)

// openForkPayload decrypts the base64 fork payload with key and returns
// the salted key passphrase it holds. The payload is a GCM nonce, the
// ciphertext and the tag, with "fork" as additional data.
func openForkPayload(key []byte, payload string) ([]byte, error) {

	blob, err := base64.StdEncoding.DecodeString(payload)
	if err != nil {
		return nil, fmt.Errorf("%w: decode: %w", ErrForkPayload, err)
	}

	if len(blob) < forkNonceSize+forkTagSize {
		return nil, fmt.Errorf("%w: %d bytes is too short", ErrForkPayload, len(blob))
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrForkPayload, err)
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrForkPayload, err)
	}

	plain, err := gcm.Open(nil, blob[:forkNonceSize], blob[forkNonceSize:], []byte(forkAAD))
	if err != nil {
		return nil, fmt.Errorf("%w: decrypt: %w", ErrForkPayload, err)
	}

	defer clear(plain)

	var fp forkPayload
	if err := json.Unmarshal(plain, &fp); err != nil {
		return nil, fmt.Errorf("%w: parse: %w", ErrForkPayload, err)
	}

	if fp.KeyPassword == "" {
		return nil, fmt.Errorf("%w: no key password", ErrForkPayload)
	}

	return []byte(fp.KeyPassword), nil
}
