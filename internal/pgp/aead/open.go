package aead

import (
	"errors"
	"fmt"

	"github.com/jonreyna/neutron/internal/pgp/packet"
)

// ErrIntegrity reports a v2 SEIPD packet that failed authentication: the
// wrong session key, or chunks that were changed, reordered or truncated.
var ErrIntegrity = errors.New("integrity")

// Open decrypts the v2 SEIPD packet p with sessionKey and returns the
// plaintext packets. It authenticates every chunk and the final tag
// before returning; on any failure it returns [ErrIntegrity] and no
// plaintext. A header it can't use returns [packet.ErrUnsupported] or
// [packet.ErrMalformed].
func Open(p *packet.SEIPD, sessionKey []byte) ([]byte, error) {

	if p.Version != seipdVersion {
		return nil, fmt.Errorf("%w: SEIPD version %d", packet.ErrUnsupported, p.Version)
	}

	k, err := newMessageKey(p, sessionKey)
	if err != nil {
		return nil, err
	}

	tag := k.aead.Overhead()
	if len(p.Data) < tag {
		return nil, ErrIntegrity
	}

	body, final := p.Data[:len(p.Data)-tag], p.Data[len(p.Data)-tag:]
	plaintext := make([]byte, 0, len(body))

	var i uint64

	for ; len(body) > 0; i++ {
		n := min(len(body), k.chunkLen+tag)
		if n < tag {
			return nil, ErrIntegrity
		}

		out, err := k.aead.Open(plaintext, k.nonce(i), body[:n], k.ad)
		if err != nil {
			clear(plaintext)

			return nil, ErrIntegrity
		}

		plaintext = out

		body = body[n:]
	}

	if _, err := k.aead.Open(nil, k.nonce(i), final, k.finalAD(uint64(len(plaintext)))); err != nil {
		clear(plaintext)

		return nil, ErrIntegrity
	}

	return plaintext, nil
}
