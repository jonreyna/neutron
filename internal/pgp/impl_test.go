//nolint:wrapcheck // the adapter hands pgp's errors to the harness unchanged, which matches them with errors.Is
package pgp_test

import (
	"crypto/rand"
	"time"

	"github.com/jonreyna/neutron/internal/pgp"
	"github.com/jonreyna/neutron/internal/pgp/packet"
	"github.com/jonreyna/neutron/internal/pgp/pgptest"
)

// impl puts package pgp behind [pgptest.Interface]. Randomness comes
// from crypto/rand and times from the clock.
type impl struct{}

// nodeKeyUserID is the User ID of the node keys impl generates.
const nodeKeyUserID = "Drive key"

// ReadKey reads key, unlocks it if passphrase isn't nil, and describes
// it.
func (impl) ReadKey(key, passphrase []byte) (*pgptest.KeyInfo, error) {

	k, err := pgp.ReadKey(key)
	if err != nil {
		return nil, err
	}

	if passphrase != nil {
		if k, err = k.Unlock(passphrase); err != nil {
			return nil, err
		}
	}

	info := &pgptest.KeyInfo{Primary: componentInfo(k.Primary)}

	for _, id := range k.Identities {
		if id.Valid {
			info.UserIDs = append(info.UserIDs, id.UserID.ID)
		}
	}

	for _, sub := range k.Subkeys {
		info.Subkeys = append(info.Subkeys, componentInfo(sub))
	}

	return info, nil
}

// GenerateNodeKey generates a node key and returns it locked.
func (impl) GenerateNodeKey(passphrase []byte, aead bool) ([]byte, error) {

	k, err := pgp.GenerateNodeKey(rand.Reader, &pgp.NodeKeyParams{
		UserID:     nodeKeyUserID,
		Passphrase: passphrase,
		AEAD:       aead,
		Time:       time.Now(),
	})
	if err != nil {
		return nil, err
	}

	return k.Append(nil)
}

// Encrypt writes a message as e says.
func (impl) Encrypt(e *pgptest.Encryption) ([]byte, error) {

	enc := &pgp.Encryption{
		SessionKey:  e.SessionKey,
		AEAD:        e.AEAD,
		Text:        e.Text,
		Compression: e.Compression,
		Time:        time.Now(),
	}

	if e.Recipient != nil {
		k, err := pgp.ReadKey(e.Recipient)
		if err != nil {
			return nil, err
		}

		enc.Recipients = []*pgp.Key{k.Public()}
	}

	if e.Signer != nil {
		k, err := unlockedKey(e.Signer, e.SignerPassphrase)
		if err != nil {
			return nil, err
		}

		enc.Signer = k
	}

	return pgp.Encrypt(rand.Reader, e.Data, enc)
}

// EncryptSessionKey encrypts sk to publicKey.
func (impl) EncryptSessionKey(publicKey []byte, sk *pgp.SessionKey) ([]byte, error) {

	k, err := pgp.ReadKey(publicKey)
	if err != nil {
		return nil, err
	}

	return pgp.EncryptSessionKey(rand.Reader, sk, k, time.Now())
}

// Decrypt reads a message as d says.
func (impl) Decrypt(d *pgptest.Decryption) (*pgptest.Decrypted, error) {

	dec := &pgp.Decryption{SessionKey: d.SessionKey}

	if d.Key != nil {
		k, err := unlockedKey(d.Key, d.Passphrase)
		if err != nil {
			return nil, err
		}

		dec.Keys = &pgp.Keyring{Keys: []*pgp.Key{k}}
	}

	if d.Verifier != nil {
		k, err := pgp.ReadKey(d.Verifier)
		if err != nil {
			return nil, err
		}

		dec.Verifiers = &pgp.Keyring{Keys: []*pgp.Key{k}}
	}

	msg, err := pgp.Decrypt(d.Message, dec)
	if err != nil {
		return nil, err
	}

	return &pgptest.Decrypted{Data: msg.Literal.Data, SessionKey: msg.SessionKey, Verification: msg.Verification}, nil
}

// DecryptSessionKey decrypts the session key in pkesks.
func (impl) DecryptSessionKey(key, passphrase, pkesks []byte) (*pgp.SessionKey, error) {

	k, err := unlockedKey(key, passphrase)
	if err != nil {
		return nil, err
	}

	return pgp.DecryptSessionKey(&pgp.Keyring{Keys: []*pgp.Key{k}}, pkesks)
}

// SignDetached signs data with key.
func (impl) SignDetached(key, passphrase, data []byte, t packet.SignatureType) ([]byte, error) {

	k, err := unlockedKey(key, passphrase)
	if err != nil {
		return nil, err
	}

	return pgp.SignDetached(k, data, t, time.Now())
}

// VerifyDetached checks signature over data with key.
func (impl) VerifyDetached(key, data, signature []byte) error {

	kr, err := pgp.ReadKeyring(key)
	if err != nil {
		return err
	}

	return pgp.VerifyDetached(kr, data, signature)
}

// VerifyCleartext checks a cleartext signed message with key.
func (impl) VerifyCleartext(key, message []byte) ([]byte, error) {

	kr, err := pgp.ReadKeyring(key)
	if err != nil {
		return nil, err
	}

	return pgp.VerifyCleartext(kr, message)
}

// unlockedKey reads key and unlocks it with passphrase, which an
// unprotected key ignores.
func unlockedKey(key, passphrase []byte) (*pgp.Key, error) {

	k, err := pgp.ReadKey(key)
	if err != nil {
		return nil, err
	}

	return k.Unlock(passphrase)
}

// componentInfo describes c.
func componentInfo(c *pgp.KeyComponent) pgptest.ComponentInfo {

	return pgptest.ComponentInfo{
		Fingerprint: c.Fingerprint(),
		Version:     int(c.Public.Version),
		Algorithm:   c.Public.Algorithm,
		Flags:       uint8(c.Flags),
		Valid:       c.Valid,
	}
}
