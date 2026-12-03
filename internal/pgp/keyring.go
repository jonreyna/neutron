package pgp

import (
	"bytes"
	"errors"
	"fmt"

	"github.com/jonreyna/neutron/internal/pgp/packet"
)

// Keyring is a set of keys to decrypt or verify with, such as a Proton
// address's keys, primary first.
type Keyring struct {
	// Keys are the keys, in order of preference.
	Keys []*Key
}

// ErrKeyNotFound reports that no key fits: no PKESK is for a key in the
// keyring, no key made a signature, or a key has no valid component for
// the job.
var ErrKeyNotFound = errors.New("key not found")

// ReadKeyring parses one or more concatenated transferable keys, armored
// or binary, as [ReadKey] does.
func ReadKeyring(data []byte) (*Keyring, error) {

	keys, err := readKeys(data)
	if err != nil {
		return nil, err
	}

	return &Keyring{Keys: keys}, nil
}

// Unlock returns a copy of the keyring with every key unlocked with
// passphrase, as [Key.Unlock] does.
func (kr *Keyring) Unlock(passphrase []byte) (*Keyring, error) {

	out := &Keyring{Keys: make([]*Key, 0, len(kr.Keys))}

	for _, k := range kr.Keys {
		unlocked, err := k.Unlock(passphrase)
		if err != nil {
			return nil, err
		}

		out.Keys = append(out.Keys, unlocked)
	}

	return out, nil
}

// decryptionKeys returns the components that p may be for: the
// recipient it names, or every component of its algorithm if it is
// anonymous. Any component decrypts, whatever its flags, validity or
// expiration, so old messages stay readable; a locked one fails with
// [ErrLocked].
func (kr *Keyring) decryptionKeys(p *packet.PKESK) []*KeyComponent {

	var out []*KeyComponent

	for _, k := range kr.Keys {
		for _, c := range k.components() {
			if c.Public.Algorithm == p.Algorithm && recipientMatches(p, c) {
				out = append(out, c)
			}
		}
	}

	return out
}

// verificationKeys returns the components that may have made sig: those
// it names as issuer, or every one if it names none, limited to valid,
// unrevoked components flagged for signing with an algorithm this
// package verifies.
func (kr *Keyring) verificationKeys(sig *packet.Signature) []*KeyComponent {

	var out []*KeyComponent

	for _, k := range kr.Keys {
		for _, c := range k.components() {
			if c.Valid && !c.Revoked && c.Flags&KeyFlagsSign != 0 && c.canVerify() && issuedBy(sig, c) {
				out = append(out, c)
			}
		}
	}

	return out
}

// issuedBy reports whether sig names c as its issuer, by fingerprint or
// else by Key ID, or names no issuer at all.
func issuedBy(sig *packet.Signature, c *KeyComponent) bool {

	if fp, ok := issuerFingerprint(sig); ok {
		return bytes.Equal(fp, c.fingerprint)
	}

	if id, ok := anySubpacket(sig, packet.SubpacketIssuerKeyID); ok {
		return bytes.Equal(id, c.keyID)
	}

	return true
}

// recipientMatches reports whether p names c as its recipient, or names
// no recipient at all.
func recipientMatches(p *packet.PKESK, c *KeyComponent) bool {

	if p.Version == pkeskV3 {
		return bytes.Equal(p.KeyID, make([]byte, len(p.KeyID))) || bytes.Equal(p.KeyID, c.keyID)
	}

	return p.Fingerprint == nil || bytes.Equal(p.Fingerprint, c.fingerprint)
}

// issuerFingerprint returns the fingerprint in sig's Issuer Fingerprint
// subpacket, without its version octet.
func issuerFingerprint(sig *packet.Signature) ([]byte, bool) {

	data, ok := anySubpacket(sig, packet.SubpacketIssuerFingerprint)
	if !ok || len(data) < 2 {
		return nil, false
	}

	return data[1:], true
}

// checkKeyring returns [ErrKeyNotFound] for a nil or empty keyring.
func checkKeyring(kr *Keyring, what string) error {

	if kr == nil || len(kr.Keys) == 0 {
		return fmt.Errorf("%w: no %s keys", ErrKeyNotFound, what)
	}

	return nil
}
