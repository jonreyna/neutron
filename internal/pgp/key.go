package pgp

import (
	"cmp"
	"errors"
	"fmt"
	"slices"
	"time"
)

// Key is a transferable public or secret key (RFC 9580 §10.1 and
// §10.2): a primary key, its User IDs and its subkeys, with their
// self-signatures. [ReadKey] reads one and [GenerateNodeKey] makes one.
type Key struct {
	// Primary is the primary key.
	Primary *KeyComponent
	// Identities are the User IDs, in the order read.
	Identities []*KeyIdentity
	// Subkeys are the subkeys, in the order read.
	Subkeys []*KeyComponent
}

// keyV4 is the key version this package encrypts and signs with.
const keyV4 = 4

// ErrBadPassphrase reports a passphrase that doesn't unlock a secret
// key.
var ErrBadPassphrase = errors.New("bad passphrase")

// Fingerprint returns the primary key's fingerprint.
func (k *Key) Fingerprint() []byte { return k.Primary.Fingerprint() }

// Unlock returns a copy of k with every secret key decrypted with
// passphrase, leaving k as it is. It returns [ErrBadPassphrase] if the
// passphrase is wrong, [ErrUnsupported] for protection this package
// doesn't implement (AEAD, Argon2), and [ErrMalformed] if a secret key
// doesn't match its public key. Components without a secret key are
// copied as they are.
func (k *Key) Unlock(passphrase []byte) (*Key, error) {

	out := &Key{Identities: k.Identities, Subkeys: make([]*KeyComponent, 0, len(k.Subkeys))}

	var err error
	if out.Primary, err = k.Primary.unlock(passphrase); err != nil {
		return nil, fmt.Errorf("unlock key %X: %w", k.Primary.fingerprint, err)
	}

	for _, sub := range k.Subkeys {
		unlocked, err := sub.unlock(passphrase)
		if err != nil {
			return nil, fmt.Errorf("unlock subkey %X: %w", sub.fingerprint, err)
		}

		out.Subkeys = append(out.Subkeys, unlocked)
	}

	return out, nil
}

// Public returns a copy of k without its secret keys: the certificate
// to share with others.
func (k *Key) Public() *Key {

	out := &Key{
		Primary:    k.Primary.public(),
		Identities: k.Identities,
		Subkeys:    make([]*KeyComponent, 0, len(k.Subkeys)),
	}
	for _, sub := range k.Subkeys {
		out.Subkeys = append(out.Subkeys, sub.public())
	}

	return out
}

// Append appends the key's packets to b: Secret Key packets where it
// has them, locked as they were read or generated, and Public Key
// packets otherwise.
func (k *Key) Append(b []byte) ([]byte, error) {

	b, err := k.Primary.appendPackets(b)
	if err != nil {
		return nil, err
	}

	for _, id := range k.Identities {
		if b, err = id.appendPackets(b); err != nil {
			return nil, err
		}
	}

	for _, sub := range k.Subkeys {
		if b, err = sub.appendPackets(b); err != nil {
			return nil, err
		}
	}

	return b, nil
}

// EncryptionKey returns the component to encrypt to at now: the newest
// valid encryption subkey this package can use, or else the primary key.
// It returns [ErrKeyNotFound] if there is none.
func (k *Key) EncryptionKey(now time.Time) (*KeyComponent, error) {

	if c := k.newest(now, KeyFlagsEncrypt, (*KeyComponent).canEncrypt); c != nil {
		return c, nil
	}

	return nil, fmt.Errorf("%w: no valid encryption key in %X", ErrKeyNotFound, k.Primary.fingerprint)
}

// SigningKey returns the component to sign with at now: the newest
// valid signing subkey this package can use, or else the primary key.
// It returns [ErrKeyNotFound] if there is none.
func (k *Key) SigningKey(now time.Time) (*KeyComponent, error) {

	if c := k.newest(now, KeyFlagsSign, (*KeyComponent).canSign); c != nil {
		return c, nil
	}

	return nil, fmt.Errorf("%w: no valid signing key in %X", ErrKeyNotFound, k.Primary.fingerprint)
}

// components returns the primary key followed by the subkeys.
func (k *Key) components() []*KeyComponent { return append([]*KeyComponent{k.Primary}, k.Subkeys...) }

// newest returns the newest subkey usable for flags at now whose
// algorithm supported accepts, or else the primary key if it qualifies,
// or nil.
func (k *Key) newest(now time.Time, flags KeyFlags, supported func(*KeyComponent) bool) *KeyComponent {

	subs := slices.Clone(k.Subkeys)
	slices.SortStableFunc(subs, func(a, b *KeyComponent) int { return cmp.Compare(b.Public.Created, a.Public.Created) })

	for _, c := range append(subs, k.Primary) {
		if c.usable(now, flags) && supported(c) {
			return c
		}
	}

	return nil
}
