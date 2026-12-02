package pgp

import (
	"fmt"

	"github.com/jonreyna/neutron/internal/pgp/eddsa"
	"github.com/jonreyna/neutron/internal/pgp/packet"
)

// ErrUnsupported reports an algorithm, cipher, mode, S2K type or packet
// version this package doesn't implement. It is [packet.ErrUnsupported],
// so the packet layer's errors match it too.
var ErrUnsupported = packet.ErrUnsupported

// ErrMalformed reports input that doesn't follow the OpenPGP format. It
// is [packet.ErrMalformed], so the packet layer's errors match it too.
var ErrMalformed = packet.ErrMalformed

// ErrBadSignature reports a signature that doesn't verify. It is
// [eddsa.ErrBadSignature], so the primitive's errors match it too.
var ErrBadSignature = eddsa.ErrBadSignature

// ReadKey parses one transferable public or secret key, armored or
// binary, and verifies its self-signatures with the primary key.
// Protected secret keys stay locked until [Key.Unlock]; unprotected ones
// are ready to use. Self-signatures that don't verify,
// or that use an algorithm this package doesn't implement, are kept but
// ignored, so the components they bind aren't valid. It returns
// [ErrMalformed] if data doesn't hold exactly one key.
func ReadKey(data []byte) (*Key, error) {

	keys, err := readKeys(data)
	if err != nil {
		return nil, err
	}

	if len(keys) != 1 {
		return nil, fmt.Errorf("%w: found %d keys, want 1", ErrMalformed, len(keys))
	}

	return keys[0], nil
}

// readKeys parses a sequence of transferable keys, armored or binary,
// and verifies each one's self-signatures.
func readKeys(data []byte) ([]*Key, error) {

	data, err := unarmor(data)
	if err != nil {
		return nil, err
	}

	packets, err := packet.Parse(data)
	if err != nil {
		return nil, fmt.Errorf("read key: %w", err)
	}

	var s keyGroupState

	for i, p := range packets {
		if err := s.add(p); err != nil {
			return nil, fmt.Errorf("read key: packet %d: %w", i, err)
		}
	}

	if len(s.keys) == 0 {
		return nil, fmt.Errorf("%w: no key", ErrMalformed)
	}

	for _, k := range s.keys {
		verifySelfSignatures(k)
	}

	return s.keys, nil
}
