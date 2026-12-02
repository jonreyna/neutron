package cfb

import (
	"crypto/cipher"
	"crypto/sha1" //nolint:gosec // G505: RFC 9580 §5.13.1 requires SHA-1 for the MDC
	"fmt"
	"io"
	"slices"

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
	// seipdVersion is the version octet that starts a v1 SEIPD body.
	seipdVersion = 1
	// seipdVersionSize is the size of the version octet.
	seipdVersionSize = 1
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

	return appendSealed(make([]byte, 0, sealedLen(block, len(plaintext))), rand, block, plaintext)
}

// AppendSeal is [Seal], but it appends the whole v1 SEIPD packet, OpenPGP
// format header and version octet included, to b, and the plaintext is
// the concatenation of the parts in plaintext. It grows b once and
// encrypts in place, so the parts are never joined into a buffer of their
// own. The output is the octets [packet.Append] writes for a v1
// [packet.SEIPD] holding what Seal returns, given the same prefix.
func AppendSeal(b []byte, rand io.Reader, alg packet.CipherAlgorithm, key []byte, plaintext ...[]byte) ([]byte, error) {

	block, err := alg.NewBlock(key)
	if err != nil {
		return nil, fmt.Errorf("session key: %w", err)
	}

	n := seipdVersionSize + sealedLen(block, totalLen(plaintext))

	b, err = packet.AppendHeader(slices.Grow(b, packet.MaxHeaderSize+n), packet.TagSEIPD, n)
	if err != nil {
		return nil, fmt.Errorf("frame SEIPD packet: %w", err)
	}

	return appendSealed(append(b, seipdVersion), rand, block, plaintext...)
}

// sealedLen returns the length of the sealed body for n octets of
// plaintext: the prefix, its repeated octets, the plaintext and the MDC.
func sealedLen(block cipher.Block, n int) int { return block.BlockSize() + repeatSize + n + mdcSize }

// appendSealed appends the random prefix, its repeated octets, the
// concatenation of parts and the MDC to b, then encrypts what it appended
// in place. It grows b once, so buf, the sealed body, is built in b's
// spare capacity and never reallocates.
func appendSealed(b []byte, rand io.Reader, block cipher.Block, parts ...[]byte) ([]byte, error) {

	size := block.BlockSize()
	start := len(b)
	b = slices.Grow(b, sealedLen(block, totalLen(parts)))
	buf := b[start : start+size]

	if _, err := io.ReadFull(rand, buf); err != nil {
		return nil, fmt.Errorf("read random prefix: %w", err)
	}

	buf = append(buf, buf[size-repeatSize:size]...)
	for _, p := range parts {
		buf = append(buf, p...)
	}

	buf = append(buf, mdcHeader, mdcLength)

	sum := sha1.Sum(buf) //nolint:gosec // G401: RFC 9580 §5.13.1 requires SHA-1 for the MDC
	buf = append(buf, sum[:]...)

	NewEncrypter(block, make([]byte, size)).XORKeyStream(buf, buf)

	return b[:start+len(buf)], nil
}

// totalLen returns the combined length of parts.
func totalLen(parts [][]byte) int {

	n := 0
	for _, p := range parts {
		n += len(p)
	}

	return n
}
