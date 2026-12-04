package pkcs1

import (
	"crypto"
	"crypto/rsa"
	"errors"
	"fmt"
)

// ErrBadSignature reports an RSA signature that doesn't verify.
var ErrBadSignature = errors.New("bad signature")

// Verify checks the RSA signature s, the magnitude of the MPI m^d mod n,
// over digest, which hash h produced, with PKCS #1 v1.5 padding (RFC 9580
// §5.2.3.1). It returns [ErrBadSignature] if it doesn't verify.
func Verify(pub *rsa.PublicKey, h crypto.Hash, digest, s []byte) error {

	sig, err := leftPad(s, pub.Size())
	if err != nil {
		return err
	}

	if err := rsa.VerifyPKCS1v15(pub, h, digest, sig); err != nil {
		return fmt.Errorf("%w: %w", ErrBadSignature, err)
	}

	return nil
}
