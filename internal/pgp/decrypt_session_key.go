package pgp

import (
	"errors"
	"fmt"

	"github.com/jonreyna/neutron/internal/pgp/aeskw"
	"github.com/jonreyna/neutron/internal/pgp/packet"
	"github.com/jonreyna/neutron/internal/pgp/pkcs1"
	"github.com/jonreyna/neutron/internal/pgp/x25519"
)

// anyPKESK accepts PKESK packets of every version.
const anyPKESK = 0

// DecryptSessionKey decrypts the session key in one or more PKESK
// packets, armored or binary, with the unlocked keys in kr. A v6 PKESK
// carries no cipher or mode, so its session key gets the AES cipher of
// its key size and GCM; [Decrypt] corrects both from the SEIPD packet.
// It returns [ErrKeyNotFound] if no PKESK is for a key in kr, and
// [ErrLocked] if the key it is for is locked.
func DecryptSessionKey(kr *Keyring, packets []byte) (*SessionKey, error) {

	if err := checkKeyring(kr, "decryption"); err != nil {
		return nil, err
	}

	data, err := unarmor(packets)
	if err != nil {
		return nil, err
	}

	parsed, err := packet.Parse(data)
	if err != nil {
		return nil, fmt.Errorf("read PKESK: %w", err)
	}

	pkesks := make([]*packet.PKESK, 0, len(parsed))

	for _, p := range parsed {
		switch p := p.(type) {
		case *packet.PKESK:
			pkesks = append(pkesks, p)
		case *packet.Marker, *packet.Padding:
		case *packet.PublicKey, *packet.SecretKey, *packet.Signature, *packet.OnePassSignature, *packet.SEIPD,
			*packet.Literal, *packet.Compressed, *packet.UserID, *packet.Opaque:
			return nil, fmt.Errorf("%w: %s packet among PKESKs", ErrMalformed, p.Tag())
		default:
			return nil, fmt.Errorf("%w: %s packet among PKESKs", ErrMalformed, p.Tag())
		}
	}

	return decryptPKESKs(kr, pkesks, anyPKESK)
}

// decryptPKESKs returns the session key from the first of pkesks of the
// given version (or of any, with anyPKESK) that a key in kr decrypts.
func decryptPKESKs(kr *Keyring, pkesks []*packet.PKESK, version uint8) (*SessionKey, error) {

	err := fmt.Errorf("%w: no PKESK for a key in the keyring", ErrKeyNotFound)

	for _, p := range pkesks {
		if version != anyPKESK && p.Version != version {
			continue
		}

		for _, c := range kr.decryptionKeys(p) {
			sk, derr := decryptPKESK(c, p)
			if derr == nil {
				return sk, nil
			}

			err = derr
		}
	}

	return nil, err
}

// decryptPKESK decrypts the session key in p with c's unlocked secret
// key.
func decryptPKESK(c *KeyComponent, p *packet.PKESK) (*SessionKey, error) {

	if c.isRSA() {
		return decryptRSAPKESK(c, p)
	}

	params, _, err := ecdhParams(c)
	if err != nil {
		return nil, err
	}

	scalar, err := c.secretScalar()
	if err != nil {
		return nil, err
	}

	ct, err := x25519.ParseCiphertext(p.Fields)
	if err != nil {
		return nil, fmt.Errorf("PKESK fields: %w", err)
	}

	m, err := x25519.Decrypt(scalar, ct, params)
	if errors.Is(err, aeskw.ErrIntegrity) {
		return nil, fmt.Errorf("%w: decrypt session key with %X: %w", ErrIntegrity, c.fingerprint, err)
	}

	if err != nil {
		return nil, fmt.Errorf("decrypt session key with %X: %w", c.fingerprint, err)
	}

	defer clear(m)

	return parseSessionKey(p.Version, m)
}

// decryptRSAPKESK decrypts the session key in an RSA PKESK with c's
// unlocked RSA secret key. Every decryption failure is [ErrIntegrity],
// with no detail, so the result says nothing about the padding.
func decryptRSAPKESK(c *KeyComponent, p *packet.PKESK) (*SessionKey, error) {

	priv, err := c.rsaPrivate()
	if err != nil {
		return nil, err
	}

	m, err := pkcs1.Decrypt(priv, p.Fields)
	if errors.Is(err, pkcs1.ErrDecrypt) {
		return nil, fmt.Errorf("%w: decrypt session key with %X", ErrIntegrity, c.fingerprint)
	}

	if err != nil {
		return nil, fmt.Errorf("decrypt session key with %X: %w", c.fingerprint, err)
	}

	defer clear(m)

	return parseSessionKey(p.Version, m)
}
