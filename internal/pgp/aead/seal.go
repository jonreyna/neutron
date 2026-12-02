package aead

import (
	"fmt"
	"io"

	"github.com/jonreyna/neutron/internal/pgp/packet"
)

// Seal encrypts plaintext, a sequence of packets, into a v2 SEIPD packet
// with the given cipher, mode and chunk size octet (at most 16), under
// sessionKey. The salt comes from rand, which should be
// [crypto/rand.Reader]. An empty plaintext is one empty chunk, since a v2
// SEIPD packet has at least one.
func Seal(
	rand io.Reader, alg packet.CipherAlgorithm, mode packet.AEADAlgorithm, chunkSize uint8,
	sessionKey, plaintext []byte,
) (*packet.SEIPD, error) {

	p := &packet.SEIPD{
		Version:   seipdVersion,
		Cipher:    alg,
		AEAD:      mode,
		ChunkSize: chunkSize,
		Salt:      make([]byte, saltSize),
	}

	if _, err := io.ReadFull(rand, p.Salt); err != nil {
		return nil, fmt.Errorf("read salt: %w", err)
	}

	k, err := newMessageKey(p, sessionKey)
	if err != nil {
		return nil, err
	}

	tag := k.aead.Overhead()
	chunks := max(1, (len(plaintext)+k.chunkLen-1)/k.chunkLen)
	p.Data = make([]byte, 0, len(plaintext)+(chunks+1)*tag)

	var i uint64

	for rest := plaintext; i == 0 || len(rest) > 0; i++ {
		n := min(len(rest), k.chunkLen)
		p.Data = k.aead.Seal(p.Data, k.nonce(i), rest[:n], k.ad)
		rest = rest[n:]
	}

	p.Data = k.aead.Seal(p.Data, k.nonce(i), nil, k.finalAD(uint64(len(plaintext))))

	return p, nil
}
