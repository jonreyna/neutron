package aead

import (
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"slices"

	"github.com/jonreyna/neutron/internal/pgp/packet"
)

// messageKey is what a SEIPD v2 header and session key derive: the AEAD
// and the fixed parts of each chunk's nonce and additional data.
type messageKey struct {
	// aead encrypts and authenticates the chunks.
	aead cipher.AEAD
	// iv is the leftmost N - 64 bits of each nonce.
	iv []byte
	// ad is the additional data of every chunk: the packet type, version,
	// cipher, mode and chunk size octets.
	ad []byte
	// chunkLen is the plaintext length of every chunk but the last.
	chunkLen int
}

// SEIPD v2 constants (RFC 9580 §5.13.2).
const (
	// seipdHeader is the packet type octet in OpenPGP format, the first
	// octet of the HKDF info and of every chunk's additional data.
	seipdHeader = 0xC0 | byte(packet.TagSEIPD)
	// seipdVersion is the packet version.
	seipdVersion = 2
	// saltSize is the size of the HKDF salt.
	saltSize = 32
	// maxChunkSize is the largest chunk size octet RFC 9580 allows.
	maxChunkSize = 16
	// chunkSizeBias is added to the chunk size octet to get the base-2
	// logarithm of the chunk length.
	chunkSizeBias = 6
	// indexSize is the size of the chunk index at the end of each nonce,
	// and of the length in the final additional data.
	indexSize = 8
)

// newMessageKey derives the message key and IV for p's header fields
// from sessionKey.
func newMessageKey(p *packet.SEIPD, sessionKey []byte) (*messageKey, error) {

	if p.AEAD != packet.AEADGCM {
		return nil, fmt.Errorf("%w: AEAD mode %s", packet.ErrUnsupported, p.AEAD)
	}

	if p.ChunkSize > maxChunkSize {
		return nil, fmt.Errorf("%w: chunk size octet %d", packet.ErrMalformed, p.ChunkSize)
	}

	if len(p.Salt) != saltSize {
		return nil, fmt.Errorf("%w: salt of %d octets", packet.ErrMalformed, len(p.Salt))
	}

	if len(sessionKey) != p.Cipher.KeySize() {
		return nil, fmt.Errorf("%w: %d-octet session key for %s", packet.ErrMalformed, len(sessionKey), p.Cipher)
	}

	ad := []byte{seipdHeader, seipdVersion, byte(p.Cipher), byte(p.AEAD), p.ChunkSize}
	keySize := p.Cipher.KeySize()
	ivSize := p.AEAD.NonceSize() - indexSize

	okm, err := hkdf.Key(sha256.New, sessionKey, p.Salt, string(ad), keySize+ivSize)
	if err != nil {
		return nil, fmt.Errorf("derive message key: %w", err)
	}

	block, err := p.Cipher.NewBlock(okm[:keySize])
	if err != nil {
		return nil, fmt.Errorf("message key: %w", err)
	}

	gcm, err := newGCM(block)
	if err != nil {
		return nil, err
	}

	return &messageKey{aead: gcm, iv: okm[keySize:], ad: ad, chunkLen: 1 << (p.ChunkSize + chunkSizeBias)}, nil
}

// nonce returns the nonce of chunk index i: the IV, then i as a
// big-endian 64-bit value.
func (k *messageKey) nonce(i uint64) []byte {
	return binary.BigEndian.AppendUint64(append(make([]byte, 0, len(k.iv)+indexSize), k.iv...), i)
}

// sealedLen returns the length of the chunks, tags and final tag that
// seal n octets of plaintext. An empty plaintext is one empty chunk.
func (k *messageKey) sealedLen(n int) int {

	chunks := max(1, (n+k.chunkLen-1)/k.chunkLen)

	return n + (chunks+1)*k.aead.Overhead()
}

// appendChunks seals the concatenation of parts chunk by chunk and
// appends each chunk's ciphertext and tag, then the final tag, to b. Each
// chunk's plaintext is copied into b where its ciphertext goes and sealed
// there in place, which GCM allows when the two start at the same octet.
func (k *messageKey) appendChunks(b []byte, parts ...[]byte) []byte {

	src := partsCursor{parts: parts}

	var (
		i     uint64
		total uint64
	)

	for rest := totalLen(parts); i == 0 || rest > 0; i++ {
		n := min(rest, k.chunkLen)
		start := len(b)

		b = slices.Grow(b, n+k.aead.Overhead())[:start+n]
		chunk := b[start:]
		src.read(chunk)

		b = k.aead.Seal(b[:start], k.nonce(i), chunk, k.ad)
		rest -= n
		total += uint64(len(chunk))
	}

	return k.aead.Seal(b, k.nonce(i), nil, k.finalAD(total))
}

// finalAD returns the additional data of the final tag: the chunk
// additional data, then the total plaintext length.
func (k *messageKey) finalAD(total uint64) []byte {
	return binary.BigEndian.AppendUint64(append(make([]byte, 0, len(k.ad)+indexSize), k.ad...), total)
}

// newGCM returns block in GCM mode with the standard 12-octet nonce and
// 16-octet tag.
func newGCM(block cipher.Block) (cipher.AEAD, error) {

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("GCM: %w", err)
	}

	return gcm, nil
}
