package pgp

import (
	"fmt"
	"io"
	"time"

	"github.com/jonreyna/neutron/internal/pgp/aead"
	"github.com/jonreyna/neutron/internal/pgp/cfb"
	"github.com/jonreyna/neutron/internal/pgp/deflate"
	"github.com/jonreyna/neutron/internal/pgp/packet"
)

// Message forms this package writes.
const (
	// seipdV1 is the SEIPD version for CFB with an MDC.
	seipdV1 = 1
	// seipdV2 is the SEIPD version for chunked AEAD.
	seipdV2 = 2
	// aeadChunkSize is the coded v2 SEIPD chunk size: 12 codes 256 KiB,
	// OpenPGP.js's default. D3 compares it with Proton's output.
	aeadChunkSize = 12
	// opsV3 is the One-Pass Signature version for a v4 signature.
	opsV3 = 3
	// opsLast marks the last One-Pass Signature before the data.
	opsLast = 1
)

// Encrypt encrypts data as e says and returns the binary message: a
// PKESK packet per recipient and a SEIPD packet holding the Literal Data
// packet, with One-Pass Signature and Signature packets around it when
// e.Signer is set, all compressed when e.Compression is set. Randomness
// comes from rand, which should be [crypto/rand.Reader].
func Encrypt(rand io.Reader, data []byte, e *Encryption) ([]byte, error) {

	sk, err := e.sessionKey(rand)
	if err != nil {
		return nil, err
	}

	inner, err := innerPackets(data, e)
	if err != nil {
		return nil, err
	}

	var out []byte

	for _, r := range e.Recipients {
		if out, err = appendPKESK(out, rand, sk, r, e.Time); err != nil {
			return nil, err
		}
	}

	seipd, err := seal(rand, sk, inner)
	if err != nil {
		return nil, err
	}

	return appendPacket(out, seipd)
}

// appendPKESK appends the PKESK packet that encrypts sk to recipient's
// encryption key valid at now.
func appendPKESK(b []byte, rand io.Reader, sk *SessionKey, recipient *Key, now time.Time) ([]byte, error) {

	c, err := recipient.EncryptionKey(now)
	if err != nil {
		return nil, err
	}

	p, err := newPKESK(rand, sk, c)
	if err != nil {
		return nil, err
	}

	return appendPacket(b, p)
}

// innerPackets returns the packets the SEIPD packet encrypts: the
// literal data, signed and compressed as e says.
func innerPackets(data []byte, e *Encryption) ([]byte, error) {

	b, err := literalPackets(data, e)
	if err != nil {
		return nil, err
	}

	if e.Compression == packet.CompressionUncompressed {
		return b, nil
	}

	compressed, err := deflate.Compress(e.Compression, b)
	if err != nil {
		return nil, fmt.Errorf("compress message: %w", err)
	}

	return appendPacket(nil, &packet.Compressed{Algorithm: e.Compression, Data: compressed})
}

// literalPackets returns the Literal Data packet for data, between a
// One-Pass Signature packet and a Signature packet when e.Signer is set.
func literalPackets(data []byte, e *Encryption) ([]byte, error) {

	lit := &packet.Literal{Format: e.literalFormat(), Data: data}
	if e.Signer == nil {
		return appendPacket(nil, lit)
	}

	c, err := e.Signer.SigningKey(e.Time)
	if err != nil {
		return nil, err
	}

	sig, err := signData(c, e.signatureType(), data, e.Time)
	if err != nil {
		return nil, err
	}

	ops := &packet.OnePassSignature{
		Version:   opsV3,
		Type:      sig.Type,
		Hash:      sig.Hash,
		Algorithm: sig.Algorithm,
		KeyID:     c.KeyID(),
		Nested:    opsLast,
	}

	var b []byte

	for _, p := range []packet.Interface{ops, lit, sig} {
		if b, err = appendPacket(b, p); err != nil {
			return nil, err
		}
	}

	return b, nil
}

// seal encrypts the inner packets with sk into a v1 SEIPD packet, or a
// v2 one if sk has an AEAD mode.
func seal(rand io.Reader, sk *SessionKey, inner []byte) (*packet.SEIPD, error) {

	if sk.AEAD == noAEAD {
		data, err := cfb.Seal(rand, sk.Cipher, sk.Key, inner)
		if err != nil {
			return nil, fmt.Errorf("seal v1 SEIPD: %w", err)
		}

		return &packet.SEIPD{Version: seipdV1, Data: data}, nil
	}

	p, err := aead.Seal(rand, sk.Cipher, sk.AEAD, aeadChunkSize, sk.Key, inner)
	if err != nil {
		return nil, fmt.Errorf("seal v2 SEIPD: %w", err)
	}

	return p, nil
}
