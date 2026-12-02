package pgp

import (
	"fmt"

	"github.com/jonreyna/neutron/internal/pgp/packet"
)

// VerifyDetached checks a detached signature, armored or binary, over
// data with the keys in kr. It returns nil if any signature in it
// verifies, [ErrKeyNotFound] if no key in kr made one,
// [ErrBadSignature] if one doesn't verify, and [ErrUnsupported] for a
// signature this package can't check.
func VerifyDetached(kr *Keyring, data, signature []byte) error {

	if err := checkKeyring(kr, "verification"); err != nil {
		return err
	}

	sigs, err := readSignatures(signature)
	if err != nil {
		return err
	}

	return verifyData(kr, sigs, data)
}

// readSignatures parses a block of Signature packets, armored or binary.
func readSignatures(data []byte) ([]*packet.Signature, error) {

	data, err := unarmor(data)
	if err != nil {
		return nil, err
	}

	packets, err := packet.Parse(data)
	if err != nil {
		return nil, fmt.Errorf("read signature: %w", err)
	}

	sigs := make([]*packet.Signature, 0, len(packets))

	for _, p := range packets {
		sig, ok := p.(*packet.Signature)
		if !ok {
			return nil, fmt.Errorf("%w: %s packet in a signature", ErrMalformed, p.Tag())
		}

		sigs = append(sigs, sig)
	}

	if len(sigs) == 0 {
		return nil, fmt.Errorf("%w: no signature", ErrMalformed)
	}

	return sigs, nil
}

// verifyData returns nil if any of sigs, made by a key in kr, verifies
// over data. Otherwise it returns the error of the last check it tried,
// or [ErrKeyNotFound] if no key in kr made any of them.
func verifyData(kr *Keyring, sigs []*packet.Signature, data []byte) error {

	err := fmt.Errorf("%w: no key in the keyring made the signature", ErrKeyNotFound)

	for _, sig := range sigs {
		signed, serr := signedData(sig.Type, data)
		if serr != nil {
			err = serr

			continue
		}

		for _, c := range kr.verificationKeys(sig) {
			verr := verifySignature(c, sig, signed)
			if verr == nil {
				return nil
			}

			err = verr
		}
	}

	return err
}
