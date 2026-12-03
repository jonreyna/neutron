package pgp

import (
	"errors"
	"fmt"

	"github.com/jonreyna/neutron/internal/pgp/packet"
)

// Message is a message [Decrypt] read.
type Message struct {
	// Literal is the Literal Data packet: the data, with its format, file
	// name and date.
	Literal *packet.Literal
	// SessionKey is the session key that decrypted the message, with the
	// cipher and mode of its SEIPD packet.
	SessionKey *SessionKey
	// Signatures are the inline signatures.
	Signatures []*packet.Signature
	// Compression records the outer Compressed Data packet algorithm, or
	// [packet.CompressionUncompressed] when the decrypted payload was not
	// wrapped in a Compressed Data packet.
	Compression packet.CompressionAlgorithm
	// Verification is nil if one of the signatures verified with a key
	// in [Decryption.Verifiers]. Otherwise it says why not:
	// [ErrUnsigned], [ErrKeyNotFound], [ErrBadSignature] or
	// [ErrUnsupported]. The data is intact either way; the SEIPD packet's
	// integrity check already passed.
	Verification error
}

// ErrUnsigned reports a message without an inline signature.
var ErrUnsigned = errors.New("unsigned")

// add places one decrypted packet of a literal message and returns 1 for
// a One-Pass Signature packet, which the caller counts, and 0 otherwise.
func (m *Message) add(p packet.Interface) (int, error) {

	switch p := p.(type) {
	case *packet.OnePassSignature:
		return 1, nil
	case *packet.Literal:
		if m.Literal != nil {
			return 0, fmt.Errorf("%w: two Literal Data packets", ErrMalformed)
		}

		m.Literal = p
	case *packet.Signature:
		m.Signatures = append(m.Signatures, p)
	case *packet.Marker, *packet.Padding:
	case *packet.PublicKey, *packet.SecretKey, *packet.PKESK, *packet.SEIPD, *packet.Compressed, *packet.UserID,
		*packet.Opaque:
		return 0, fmt.Errorf("%w: %s packet in a literal message", ErrMalformed, p.Tag())
	default:
		return 0, fmt.Errorf("%w: %s packet in a literal message", ErrMalformed, p.Tag())
	}

	return 0, nil
}
