package pgp

import (
	"fmt"

	"github.com/jonreyna/neutron/internal/pgp/eddsa"
	"github.com/jonreyna/neutron/internal/pgp/packet"
)

// signSignature completes sig, made by newSignature, by signing signed
// and sig's trailer with c's unlocked secret key.
func signSignature(c *KeyComponent, sig *packet.Signature, signed []byte) error {

	if !c.canSign() {
		return fmt.Errorf("%w: key %X: %s signatures", ErrUnsupported, c.fingerprint, c.Public.Algorithm)
	}

	seed, err := c.secretScalar()
	if err != nil {
		return err
	}

	digest, err := signatureDigest(sig, signed)
	if err != nil {
		return err
	}

	es, err := eddsa.Sign(seed, digest)
	if err != nil {
		return fmt.Errorf("key %X: %w", c.fingerprint, err)
	}

	copy(sig.HashPrefix[:], digest)
	sig.Material = es.S.Append(es.R.Append(nil))

	return nil
}
