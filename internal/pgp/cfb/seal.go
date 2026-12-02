package cfb

import (
	"crypto/sha1" //nolint:gosec // G505: RFC 9580 §5.13.1 requires SHA-1 for the MDC
	"fmt"
	"io"

	"github.com/jonreyna/neutron/internal/pgp/packet"
)

// MDC packet framing (RFC 9580 §5.13.1): an OpenPGP format header for
// packet type 19 with a 20-octet body.
const (
	// mdcHeader is the MDC packet's header octet.
	mdcHeader = 0xD3
	// mdcLength is the MDC packet's body length octet.
	mdcLength = 0x14
	// mdcSize is the whole MDC packet: header, length and SHA-1 digest.
	mdcSize = 2 + sha1.Size
	// repeatSize is the number of prefix octets repeated after it.
	repeatSize = 2
)

// Seal encrypts plaintext, a sequence of packets, as the body of a v1
// SEIPD packet after its version octet: the random prefix and its
// repeated octets, the plaintext and the MDC, all in CFB mode with a zero
// IV. The prefix comes from rand, which should be [crypto/rand.Reader].
func Seal(rand io.Reader, alg packet.CipherAlgorithm, key, plaintext []byte) ([]byte, error) {

	block, err := alg.NewBlock(key)
	if err != nil {
		return nil, fmt.Errorf("session key: %w", err)
	}

	size := block.BlockSize()
	buf := make([]byte, size, size+repeatSize+len(plaintext)+mdcSize)

	if _, err := io.ReadFull(rand, buf); err != nil {
		return nil, fmt.Errorf("read random prefix: %w", err)
	}

	buf = append(buf, buf[size-repeatSize:size]...)
	buf = append(buf, plaintext...)
	buf = append(buf, mdcHeader, mdcLength)

	sum := sha1.Sum(buf) //nolint:gosec // G401: RFC 9580 §5.13.1 requires SHA-1 for the MDC
	buf = append(buf, sum[:]...)

	NewEncrypter(block, make([]byte, size)).XORKeyStream(buf, buf)

	return buf, nil
}
