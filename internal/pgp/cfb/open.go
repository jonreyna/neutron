package cfb

import (
	"crypto/sha1" //nolint:gosec // G505: RFC 9580 §5.13.1 requires SHA-1 for the MDC
	"crypto/subtle"
	"errors"
	"fmt"

	"github.com/jonreyna/neutron/internal/pgp/packet"
)

// ErrIntegrity reports a v1 SEIPD body whose MDC doesn't match: the wrong
// session key, or data that was changed or truncated.
var ErrIntegrity = errors.New("integrity")

// Open decrypts the body of a v1 SEIPD packet after its version octet and
// returns the plaintext packets, without the prefix or the MDC. If the
// MDC is missing or wrong it returns [ErrIntegrity] and no plaintext.
func Open(alg packet.CipherAlgorithm, key, ciphertext []byte) ([]byte, error) {

	block, err := alg.NewBlock(key)
	if err != nil {
		return nil, fmt.Errorf("session key: %w", err)
	}

	size := block.BlockSize()
	if len(ciphertext) < size+repeatSize+mdcSize {
		return nil, ErrIntegrity
	}

	buf := make([]byte, len(ciphertext))
	NewDecrypter(block, make([]byte, size)).XORKeyStream(buf, ciphertext)

	covered := buf[:len(buf)-sha1.Size]
	sum := sha1.Sum(covered) //nolint:gosec // G401: RFC 9580 §5.13.1 requires SHA-1 for the MDC

	ok := subtle.ConstantTimeCompare(sum[:], buf[len(covered):]) &
		subtle.ConstantTimeByteEq(covered[len(covered)-2], mdcHeader) &
		subtle.ConstantTimeByteEq(covered[len(covered)-1], mdcLength)
	if ok != 1 {
		clear(buf)

		return nil, ErrIntegrity
	}

	return buf[size+repeatSize : len(buf)-mdcSize], nil
}
