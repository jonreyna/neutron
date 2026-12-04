package pkcs1

import (
	"crypto/rsa"
	"errors"
	"fmt"

	"github.com/jonreyna/neutron/internal/pgp/packet"
)

// ErrDecrypt reports an RSA PKESK that doesn't decrypt: a bad padding or a
// ciphertext out of range. It says nothing more, so a caller can't learn
// which.
var ErrDecrypt = errors.New("decrypt")

// Decrypt decrypts an RSA PKESK's fields, the single MPI m^e mod n, with
// priv and PKCS #1 v1.5 padding, and returns the plaintext: for a v3
// PKESK the cipher octet, the session key and its checksum. It returns
// [packet.ErrMalformed] if fields isn't one MPI no longer than the
// modulus, and [ErrDecrypt] for any decryption failure.
func Decrypt(priv *rsa.PrivateKey, fields []byte) ([]byte, error) {

	mpis, err := packet.ParseMPIs(fields, "m^e mod n")
	if err != nil {
		return nil, fmt.Errorf("RSA PKESK fields: %w", err)
	}

	ct, err := leftPad(mpis[0].Bytes, priv.Size())
	if err != nil {
		return nil, err
	}

	// RFC 9580 §5.1.3 defines RSA PKESKs with PKCS #1 v1.5 padding, so
	// reading them needs it; the package comment says why no padding
	// oracle is exposed.
	m, err := rsa.DecryptPKCS1v15(nil, priv, ct) //nolint:staticcheck // SA1019: OpenPGP RSA PKESKs use PKCS #1 v1.5
	if err != nil {
		return nil, ErrDecrypt
	}

	return m, nil
}

// leftPad returns b left-padded with zeros to size octets, as RSA
// operations take their input. It returns [packet.ErrMalformed] if b is
// longer than size.
func leftPad(b []byte, size int) ([]byte, error) {

	if len(b) > size {
		return nil, fmt.Errorf("%w: RSA value of %d octets for a %d-octet modulus", packet.ErrMalformed, len(b), size)
	}

	out := make([]byte, size)
	copy(out[size-len(b):], b)

	return out, nil
}
