package pgp

import (
	"fmt"

	"github.com/jonreyna/neutron/internal/pgp/packet"
)

// Decryption says how [Decrypt] reads a message.
type Decryption struct {
	// Keys are the unlocked keys to decrypt the session key with. They
	// are unused when SessionKey is set.
	Keys *Keyring
	// SessionKey is the session key to decrypt with instead of the
	// PKESKs, as Drive does for file blocks, which carry none.
	SessionKey *SessionKey
	// Verifiers are the keys an inline signature is checked with. When
	// it is nil, [Message.Verification] reports [ErrKeyNotFound].
	Verifiers *Keyring
}

// sessionKey returns the session key for a message: SessionKey if it is
// set, or the one in the first PKESK that matches seipd's version and a
// key in Keys. RFC 9580 §10.3.2.1 pairs v3 PKESKs with v1 SEIPD packets
// and v6 PKESKs with v2.
func (d *Decryption) sessionKey(pkesks []*packet.PKESK, seipd *packet.SEIPD) (*SessionKey, error) {

	if d.SessionKey != nil {
		return d.SessionKey, nil
	}

	if err := checkKeyring(d.Keys, "decryption"); err != nil {
		return nil, err
	}

	version := uint8(pkeskV3)
	if seipd.Version == seipdV2 {
		version = pkeskV6
	}

	sk, err := decryptPKESKs(d.Keys, pkesks, version)
	if err != nil {
		return nil, fmt.Errorf("decrypt message: %w", err)
	}

	return sk, nil
}
