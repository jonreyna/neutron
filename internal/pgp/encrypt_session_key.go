package pgp

import (
	"fmt"
	"io"
	"time"

	"github.com/jonreyna/neutron/internal/pgp/packet"
	"github.com/jonreyna/neutron/internal/pgp/x25519"
)

// EncryptSessionKey encrypts sk to recipient's encryption key valid at
// now and returns the binary PKESK packet: v3 for a session key without
// AEAD, and v6 for one with. Drive stores a file's content key this way,
// apart from its blocks. The ephemeral key comes from rand, which should
// be [crypto/rand.Reader].
func EncryptSessionKey(rand io.Reader, sk *SessionKey, recipient *Key, now time.Time) ([]byte, error) {

	if err := sk.check(); err != nil {
		return nil, err
	}

	c, err := recipient.EncryptionKey(now)
	if err != nil {
		return nil, err
	}

	p, err := newPKESK(rand, sk, c)
	if err != nil {
		return nil, err
	}

	return appendPacket(nil, p)
}

// newPKESK returns the PKESK packet that encrypts sk to c.
func newPKESK(rand io.Reader, sk *SessionKey, c *KeyComponent) (*packet.PKESK, error) {

	params, point, err := ecdhParams(c)
	if err != nil {
		return nil, err
	}

	version := sk.pkeskVersion()

	m := sk.payload(version)
	defer clear(m)

	ct, err := x25519.Encrypt(rand, point, params, m)
	if err != nil {
		return nil, fmt.Errorf("encrypt session key to %X: %w", c.fingerprint, err)
	}

	fields, err := ct.AppendFields(nil)
	if err != nil {
		return nil, fmt.Errorf("encrypt session key to %X: %w", c.fingerprint, err)
	}

	p := &packet.PKESK{Version: version, Algorithm: c.Public.Algorithm, Fields: fields}
	if version == pkeskV3 {
		p.KeyID = c.KeyID()
	} else {
		p.KeyVersion, p.Fingerprint = c.Public.Version, c.Fingerprint()
	}

	return p, nil
}

// ecdhParams returns the KDF parameters and public point of an ECDH
// component this package can encrypt to.
func ecdhParams(c *KeyComponent) (*x25519.Params, []byte, error) {

	if !c.canEncrypt() {
		return nil, nil, fmt.Errorf("%w: key %X: %s encryption", ErrUnsupported, c.fingerprint, c.Public.Algorithm)
	}

	m, err := c.material()
	if err != nil {
		return nil, nil, err
	}

	params, err := x25519.ParseParams(&m, c.fingerprint)
	if err != nil {
		return nil, nil, fmt.Errorf("key %X: %w", c.fingerprint, err)
	}

	return params, m.MPIs[0].Bytes, nil
}
