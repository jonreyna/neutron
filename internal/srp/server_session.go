package srp

import (
	"crypto/subtle"
	"fmt"
	"math/big"
)

// ServerSession holds the server-side state for one Proton SRP-6a login
// handshake. It is used by offline test servers to authenticate clients
// against a verifier computed by [Verifier].
type ServerSession struct {
	// n is the validated 2048-bit safe prime modulus.
	n *big.Int
	// nMinusOne is N - 1, used to validate client ephemerals.
	nMinusOne *big.Int
	// verifier is the password verifier v = 2^x mod N.
	verifier *big.Int
	// secret is the server's random ephemeral exponent b.
	secret *big.Int
	// ephemeralBytes is the 256-byte little-endian server ephemeral B.
	ephemeralBytes []byte
}

// NewServerSession creates a server-side SRP-6a handshake using a
// validated 256-byte little-endian modulus and 256-byte verifier computed
// by [Verifier]. It draws a fresh random server secret from crypto/rand.
func NewServerSession(modulus, verifier []byte) (*ServerSession, error) {

	n, err := parseModulus(modulus)
	if err != nil {
		return nil, err
	}

	if len(verifier) != ModulusBytes {
		return nil, fmt.Errorf("%w: SRP verifier of %d bytes", ErrMalformed, len(verifier))
	}

	nMinusOne := new(big.Int).Sub(n, big.NewInt(1))

	k, err := computeMultiplier(modulus, n, nMinusOne)
	if err != nil {
		return nil, err
	}

	lowerBound := big.NewInt(int64(ModulusBits * 2)) //nolint:mnd // SRP requires b > 2*bitLength so 2^b > N
	secret, err := chooseSecret(lowerBound, nMinusOne, nil)
	if err != nil {
		return nil, err
	}

	v := fromLittleEndian(verifier)
	kv := new(big.Int).Mul(k, v)
	gb := new(big.Int).Exp(big.NewInt(srpGenerator), secret, n)
	bigB := new(big.Int).Add(kv, gb)
	bigB.Mod(bigB, n)

	return &ServerSession{
		n:              n,
		nMinusOne:      nMinusOne,
		verifier:       v,
		secret:         secret,
		ephemeralBytes: toLittleEndian(bigB),
	}, nil
}

// Ephemeral returns a copy of the 256-byte little-endian server ephemeral B
// sent to the client in /auth/v4/info.
func (s *ServerSession) Ephemeral() []byte {

	out := make([]byte, len(s.ephemeralBytes))
	copy(out, s.ephemeralBytes)

	return out
}

// Verify checks clientEphemeral (A) and clientProof (M1) against the
// session's verifier and secret. It returns the 256-byte server proof M2
// and true when the client proof matches in constant time.
func (s *ServerSession) Verify(clientEphemeral, clientProof []byte) ([]byte, bool) {

	bigA, err := parseEphemeral(clientEphemeral, s.nMinusOne)
	if err != nil {
		return nil, false
	}

	u := computeScramblingParam(clientEphemeral, s.ephemeralBytes)
	if u.Sign() == 0 {
		return nil, false
	}

	vu := new(big.Int).Exp(s.verifier, u, s.n)
	base := new(big.Int).Mul(bigA, vu)
	base.Mod(base, s.n)

	shared := toLittleEndian(new(big.Int).Exp(base, s.secret, s.n))
	defer clear(shared)

	wantClientProof := computeClientProof(clientEphemeral, s.ephemeralBytes, shared)
	defer clear(wantClientProof)

	if subtle.ConstantTimeCompare(wantClientProof, clientProof) != 1 {
		return nil, false
	}

	return computeServerProof(clientEphemeral, clientProof, shared), true
}
