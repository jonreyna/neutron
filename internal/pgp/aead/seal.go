package aead

import (
	"fmt"
	"io"
	"slices"

	"github.com/jonreyna/neutron/internal/pgp/packet"
)

// fieldsSize is the size of a v2 SEIPD body before the chunks: the
// version, cipher, AEAD mode and chunk size octets, and the salt.
const fieldsSize = 4 + saltSize

// Seal encrypts plaintext, a sequence of packets, into a v2 SEIPD packet
// with the given cipher, mode and chunk size octet (at most 16), under
// sessionKey. The salt comes from rand, which should be
// [crypto/rand.Reader]. An empty plaintext is one empty chunk, since a v2
// SEIPD packet has at least one.
func Seal(
	rand io.Reader, alg packet.CipherAlgorithm, mode packet.AEADAlgorithm, chunkSize uint8,
	sessionKey, plaintext []byte,
) (*packet.SEIPD, error) {

	p, k, err := newSealKey(rand, alg, mode, chunkSize, sessionKey)
	if err != nil {
		return nil, err
	}

	p.Data = k.appendChunks(make([]byte, 0, k.sealedLen(len(plaintext))), plaintext)

	return p, nil
}

// AppendSeal is [Seal], but it appends the whole SEIPD packet, OpenPGP
// format header included, to b, and the plaintext is the concatenation of
// the parts in plaintext. It grows b once, copies each chunk's plaintext
// straight to where its ciphertext goes and seals it there, so the parts
// are never joined into a buffer of their own. The output is the octets
// [packet.Append] writes for the packet Seal returns, given the same salt.
func AppendSeal(
	b []byte, rand io.Reader, alg packet.CipherAlgorithm, mode packet.AEADAlgorithm, chunkSize uint8,
	sessionKey []byte, plaintext ...[]byte,
) ([]byte, error) {

	p, k, err := newSealKey(rand, alg, mode, chunkSize, sessionKey)
	if err != nil {
		return nil, err
	}

	n := fieldsSize + k.sealedLen(totalLen(plaintext))

	b, err = packet.AppendHeader(slices.Grow(b, packet.MaxHeaderSize+n), packet.TagSEIPD, n)
	if err != nil {
		return nil, fmt.Errorf("frame SEIPD packet: %w", err)
	}

	if b, err = p.AppendBody(b); err != nil {
		return nil, fmt.Errorf("%s: %w", p.Tag(), err)
	}

	return k.appendChunks(b, plaintext...), nil
}

// newSealKey returns a v2 SEIPD packet header with a salt from rand and
// no data yet, and the message key it and sessionKey derive.
func newSealKey(
	rand io.Reader, alg packet.CipherAlgorithm, mode packet.AEADAlgorithm, chunkSize uint8, sessionKey []byte,
) (*packet.SEIPD, *messageKey, error) {

	p := &packet.SEIPD{
		Version:   seipdVersion,
		Cipher:    alg,
		AEAD:      mode,
		ChunkSize: chunkSize,
		Salt:      make([]byte, saltSize),
	}

	if _, err := io.ReadFull(rand, p.Salt); err != nil {
		return nil, nil, fmt.Errorf("read salt: %w", err)
	}

	k, err := newMessageKey(p, sessionKey)
	if err != nil {
		return nil, nil, err
	}

	return p, k, nil
}

// totalLen returns the combined length of parts.
func totalLen(parts [][]byte) int {

	n := 0
	for _, p := range parts {
		n += len(p)
	}

	return n
}
