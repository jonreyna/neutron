package pkcs1

import (
	"crypto/rsa"
	"fmt"
	"math/big"

	"github.com/jonreyna/neutron/internal/pgp/packet"
)

// ParsePrivate returns the RSA private key for pub from an unlocked secret
// key's fields: the MPIs d, p, q and u, where u is p⁻¹ mod q (RFC 9580
// §5.6.1). It returns [packet.ErrMalformed] if the fields don't have that
// shape or don't belong to pub.
func ParsePrivate(pub *rsa.PublicKey, fields []byte) (*rsa.PrivateKey, error) {

	mpis, err := packet.ParseMPIs(fields, "d", "p", "q", "u")
	if err != nil {
		return nil, fmt.Errorf("RSA secret fields: %w", err)
	}

	d := new(big.Int).SetBytes(mpis[0].Bytes)
	p := new(big.Int).SetBytes(mpis[1].Bytes)
	q := new(big.Int).SetBytes(mpis[2].Bytes)
	u := new(big.Int).SetBytes(mpis[3].Bytes)

	priv := &rsa.PrivateKey{PublicKey: *pub, D: d, Primes: []*big.Int{p, q}}
	if err := priv.Validate(); err != nil {
		return nil, fmt.Errorf("%w: RSA secret key doesn't match its public key: %w", packet.ErrMalformed, err)
	}

	if new(big.Int).Mod(new(big.Int).Mul(u, p), q).Cmp(big.NewInt(1)) != 0 {
		return nil, fmt.Errorf("%w: RSA secret key's u isn't p⁻¹ mod q", packet.ErrMalformed)
	}

	priv.Precompute()

	return priv, nil
}
