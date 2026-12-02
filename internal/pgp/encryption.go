package pgp

import (
	"io"
	"time"

	"github.com/jonreyna/neutron/internal/pgp/packet"
)

// Encryption says how [Encrypt] writes a message.
type Encryption struct {
	// Recipients are the keys the session key is encrypted to, one PKESK
	// each, to the encryption key valid at Time. With none, the message
	// is the SEIPD packet alone and the caller keeps the session key, as
	// Drive does for file blocks.
	Recipients []*Key
	// SessionKey is the session key to use, such as a Drive file's for a
	// new revision. When it is nil, Encrypt generates an AES-256 key,
	// with GCM if AEAD is set.
	SessionKey *SessionKey
	// AEAD makes a generated session key use AES-256 with GCM, so the
	// message has v6 PKESKs and a v2 SEIPD packet. Without it the message
	// has v3 PKESKs and a v1 SEIPD packet. It is ignored when SessionKey
	// is set.
	AEAD bool
	// Signer, when set, signs the data inline with its signing key valid
	// at Time, which must be unlocked.
	Signer *Key
	// Text marks the data as UTF-8 text: the Literal Data format is 'u'
	// and an inline signature is a text signature.
	Text bool
	// Compression compresses the literal data and signature, with ZIP or
	// ZLIB. The zero value, [packet.CompressionUncompressed], writes no
	// Compressed Data packet.
	Compression packet.CompressionAlgorithm
	// Time is the signature creation time and the time the recipients'
	// and signer's keys must be valid at.
	Time time.Time
}

// sessionKey returns the session key to use: SessionKey if it is set,
// or a new one from rand.
func (e *Encryption) sessionKey(rand io.Reader) (*SessionKey, error) {

	if e.SessionKey != nil {
		if err := e.SessionKey.check(); err != nil {
			return nil, err
		}

		return e.SessionKey, nil
	}

	mode := noAEAD
	if e.AEAD {
		mode = packet.AEADGCM
	}

	return GenerateSessionKey(rand, packet.CipherAES256, mode)
}

// literalFormat returns the Literal Data format: 'u' for text and 'b'
// for binary data.
func (e *Encryption) literalFormat() byte {

	if e.Text {
		return 'u'
	}

	return 'b'
}

// signatureType returns the type of an inline signature: text for text
// and binary otherwise.
func (e *Encryption) signatureType() packet.SignatureType {

	if e.Text {
		return packet.SignatureText
	}

	return packet.SignatureBinary
}
