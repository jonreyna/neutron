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
//
// The message is written into one buffer, sized once, and data is copied
// only into it, where it is encrypted in place.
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

	return appendSEIPD(out, rand, sk, inner)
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

// innerPackets returns the packets the SEIPD packet encrypts, as parts
// to concatenate: the literal data, signed and compressed as e says.
// Uncompressed, data is one of the parts, not a copy.
func innerPackets(data []byte, e *Encryption) ([][]byte, error) {

	parts, err := literalPackets(data, e)
	if err != nil {
		return nil, err
	}

	if e.Compression == packet.CompressionUncompressed {
		return parts, nil
	}

	compressed, err := deflate.Compress(e.Compression, parts...)
	if err != nil {
		return nil, fmt.Errorf("compress message: %w", err)
	}

	b, err := appendPacket(nil, &packet.Compressed{Algorithm: e.Compression, Data: compressed})
	if err != nil {
		return nil, err
	}

	return [][]byte{b}, nil
}

// literalPackets returns the Literal Data packet for data, between a
// One-Pass Signature packet and a Signature packet when e.Signer is set,
// as parts to concatenate. data itself is one of the parts.
func literalPackets(data []byte, e *Encryption) ([][]byte, error) {

	if e.Signer == nil {
		head, err := appendLiteralHeader(nil, e.literalFormat(), len(data))
		if err != nil {
			return nil, err
		}

		return [][]byte{head, data}, nil
	}

	c, err := e.Signer.SigningKey(e.Time)
	if err != nil {
		return nil, err
	}

	sig, err := signData(c, e.signatureType(), data, e.Time)
	if err != nil {
		return nil, err
	}

	head, err := appendPacket(nil, &packet.OnePassSignature{
		Version:   opsV3,
		Type:      sig.Type,
		Hash:      sig.Hash,
		Algorithm: sig.Algorithm,
		KeyID:     c.KeyID(),
		Nested:    opsLast,
	})
	if err != nil {
		return nil, err
	}

	if head, err = appendLiteralHeader(head, e.literalFormat(), len(data)); err != nil {
		return nil, err
	}

	tail, err := appendPacket(nil, sig)
	if err != nil {
		return nil, err
	}

	return [][]byte{head, data, tail}, nil
}

// appendLiteralHeader appends what precedes n octets of data in a Literal
// Data packet in format with no file name or date: the packet header and
// the body fields before the data. The caller follows it with the data.
func appendLiteralHeader(b []byte, format byte, n int) ([]byte, error) {

	lit := &packet.Literal{Format: format}

	fields, err := lit.AppendBody(nil)
	if err != nil {
		return nil, fmt.Errorf("write %s packet: %w", lit.Tag(), err)
	}

	if b, err = packet.AppendHeader(b, lit.Tag(), len(fields)+n); err != nil {
		return nil, fmt.Errorf("write %s packet: %w", lit.Tag(), err)
	}

	return append(b, fields...), nil
}

// appendSEIPD appends the SEIPD packet that encrypts the concatenation of
// the inner parts with sk: v1, or v2 if sk has an AEAD mode.
func appendSEIPD(b []byte, rand io.Reader, sk *SessionKey, inner [][]byte) ([]byte, error) {

	if sk.AEAD == noAEAD {
		out, err := cfb.AppendSeal(b, rand, sk.Cipher, sk.Key, inner...)
		if err != nil {
			return nil, fmt.Errorf("seal v1 SEIPD: %w", err)
		}

		return out, nil
	}

	out, err := aead.AppendSeal(b, rand, sk.Cipher, sk.AEAD, aeadChunkSize, sk.Key, inner...)
	if err != nil {
		return nil, fmt.Errorf("seal v2 SEIPD: %w", err)
	}

	return out, nil
}
