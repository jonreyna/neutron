package pgp

import (
	"fmt"

	"github.com/jonreyna/neutron/internal/pgp/armor"
	"github.com/jonreyna/neutron/internal/pgp/packet"
)

// VerifyCleartext checks a cleartext signed message (RFC 9580 §7) with
// the keys in kr and returns the text the signature covers: dash-escaping
// removed, lines joined by "\n", and each line's trailing spaces and tabs
// dropped, since they aren't signed. It returns the same errors as
// [VerifyDetached], and [ErrBadSignature] if a signature isn't a text
// signature, as the cleartext framework requires.
func VerifyCleartext(kr *Keyring, message []byte) ([]byte, error) {

	if err := checkKeyring(kr, "verification"); err != nil {
		return nil, err
	}

	msg, err := armor.DecodeCleartext(message)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrMalformed, err)
	}

	sigs, err := readSignatures(msg.Signature.Data)
	if err != nil {
		return nil, err
	}

	for _, sig := range sigs {
		if sig.Type != packet.SignatureText {
			return nil, fmt.Errorf("%w: a %s signature in a cleartext message", ErrBadSignature, sig.Type)
		}
	}

	text := cleartextSigned(msg.Text)
	if err := verifyData(kr, sigs, text); err != nil {
		return nil, err
	}

	return text, nil
}
