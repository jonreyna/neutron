package srp

import (
	"crypto/rand"
	"errors"
	"fmt"
	"math/big"
)

// ErrInvalidEphemeral reports an SRP ephemeral that has the wrong length or
// falls outside the safe range (1, N-1).
var ErrInvalidEphemeral = errors.New("invalid ephemeral")

// Prove verifies the signed modulus in c, derives the password hash,
// generates a fresh client ephemeral from crypto/rand, and computes the
// client and expected server SRP proofs.
func Prove(c *Challenge) (*Proofs, error) {

	if c == nil {
		return nil, fmt.Errorf("%w: nil SRP challenge", ErrMalformed)
	}

	modulusBytes, err := VerifyModulus(c.SignedModulus)
	if err != nil {
		return nil, err
	}

	return proveWithModulus(c, modulusBytes, nil)
}

// proveWithModulus computes proofs using an already-validated 256-byte
// modulus. When fixedSecret is nil, a random client secret is drawn from
// crypto/rand; tests pass a non-nil fixedSecret for deterministic vectors.
func proveWithModulus(c *Challenge, modulusBytes []byte, fixedSecret *big.Int) (*Proofs, error) {

	n, err := parseModulus(modulusBytes)
	if err != nil {
		return nil, err
	}

	nMinusOne := new(big.Int).Sub(n, big.NewInt(1))

	serverEphemeral, err := parseEphemeral(c.ServerEphemeral, nMinusOne)
	if err != nil {
		return nil, err
	}

	multiplier, err := computeMultiplier(modulusBytes, n, nMinusOne)
	if err != nil {
		return nil, err
	}

	hashedPassword, err := HashPassword(c.Version, c.Password, c.Salt, modulusBytes)
	if err != nil {
		return nil, err
	}

	defer clear(hashedPassword)

	eph, err := clientEphemeral(n, nMinusOne, c.ServerEphemeral, fixedSecret)
	if err != nil {
		return nil, err
	}

	shared := computeSharedSecret(hashedPassword, serverEphemeral, multiplier, eph.secret, eph.scrambling, n, nMinusOne)
	defer clear(shared)

	clientProof := computeClientProof(eph.public, c.ServerEphemeral, shared)
	serverProof := computeServerProof(eph.public, clientProof, shared)

	return &Proofs{
		ClientEphemeral:     eph.public,
		ClientProof:         clientProof,
		ExpectedServerProof: serverProof,
	}, nil
}

// parseEphemeral checks that raw is 256 bytes and represents an integer in
// (1, N-1).
func parseEphemeral(raw []byte, nMinusOne *big.Int) (*big.Int, error) {

	if len(raw) != ModulusBytes {
		return nil, fmt.Errorf("%w: server ephemeral of %d bytes", ErrInvalidEphemeral, len(raw))
	}

	b := fromLittleEndian(raw)
	if b.Cmp(big.NewInt(1)) <= 0 || b.Cmp(nMinusOne) >= 0 {
		return nil, fmt.Errorf("%w: server ephemeral out of range", ErrInvalidEphemeral)
	}

	return b, nil
}

// computeMultiplier computes the SRP-6a multiplier k = H(g || N) mod N and
// verifies 1 < k < N-1.
func computeMultiplier(modulusBytes []byte, n, nMinusOne *big.Int) (*big.Int, error) {

	genBytes := toLittleEndian(big.NewInt(srpGenerator))
	buf := make([]byte, 0, len(genBytes)+len(modulusBytes))
	buf = append(buf, genBytes...)
	buf = append(buf, modulusBytes...)

	k := fromLittleEndian(expandHash(buf))
	k.Mod(k, n)

	if k.Cmp(big.NewInt(1)) <= 0 || k.Cmp(nMinusOne) >= 0 {
		return nil, fmt.Errorf("%w: SRP multiplier out of range", ErrInvalidModulus)
	}

	return k, nil
}

// clientEphemeral generates (or uses fixedSecret) a client secret a in
// (2*ModulusBits, N-1), computes A = 2^a mod N, and computes the non-zero
// scrambling parameter u = H(A || B).
func clientEphemeral(n, nMinusOne *big.Int, serverEphemeral []byte, fixedSecret *big.Int) (ephemeralState, error) {

	lowerBound := big.NewInt(int64(ModulusBits * 2)) //nolint:mnd // SRP requires a > 2*bitLength so 2^a > N
	gen := big.NewInt(srpGenerator)

	for {
		secret, err := chooseSecret(lowerBound, nMinusOne, fixedSecret)
		if err != nil {
			return ephemeralState{}, err
		}

		ephemeralBytes := toLittleEndian(new(big.Int).Exp(gen, secret, n))
		u := computeScramblingParam(ephemeralBytes, serverEphemeral)

		if u.Sign() != 0 {
			return ephemeralState{
				secret:     secret,
				public:     ephemeralBytes,
				scrambling: u,
			}, nil
		}

		if fixedSecret != nil {
			return ephemeralState{}, fmt.Errorf("%w: zero scrambling parameter", ErrInvalidEphemeral)
		}
	}
}

// chooseSecret returns fixedSecret (validated against bounds) or draws a
// uniform random integer strictly between lowerBound and nMinusOne.
func chooseSecret(lowerBound, nMinusOne, fixedSecret *big.Int) (*big.Int, error) {

	if fixedSecret != nil {
		if fixedSecret.Cmp(lowerBound) <= 0 || fixedSecret.Cmp(nMinusOne) >= 0 {
			return nil, fmt.Errorf("%w: client secret out of range", ErrInvalidEphemeral)
		}

		return new(big.Int).Set(fixedSecret), nil
	}

	for {
		a, err := rand.Int(rand.Reader, nMinusOne)
		if err != nil {
			return nil, fmt.Errorf("generate SRP secret: %w", err)
		}

		if a.Cmp(lowerBound) > 0 {
			return a, nil
		}
	}
}

// computeScramblingParam returns u = H(A || B) as an integer.
func computeScramblingParam(clientEphemeral, serverEphemeral []byte) *big.Int {

	buf := make([]byte, 0, len(clientEphemeral)+len(serverEphemeral))
	buf = append(buf, clientEphemeral...)
	buf = append(buf, serverEphemeral...)

	return fromLittleEndian(expandHash(buf))
}

// computeSharedSecret computes S = ((B - k * 2^x) mod N)^((u*x + a) mod (N-1))
// mod N and encodes it in 256-byte little-endian form.
func computeSharedSecret(
	hashedPassword []byte,
	serverEphemeral, multiplier, secret, scramblingParam, n, nMinusOne *big.Int,
) []byte {

	x := fromLittleEndian(hashedPassword)
	v := new(big.Int).Exp(big.NewInt(srpGenerator), x, n)
	kv := new(big.Int).Mul(multiplier, v)
	kv.Mod(kv, n)

	base := new(big.Int).Sub(serverEphemeral, kv)
	base.Mod(base, n)

	exp := new(big.Int).Mul(scramblingParam, x)
	exp.Add(exp, secret)
	exp.Mod(exp, nMinusOne)

	shared := new(big.Int).Exp(base, exp, n)

	return toLittleEndian(shared)
}

// computeClientProof computes M1 = H(A || B || S).
func computeClientProof(clientEphemeral, serverEphemeral, shared []byte) []byte {

	buf := make([]byte, 0, len(clientEphemeral)+len(serverEphemeral)+len(shared))
	buf = append(buf, clientEphemeral...)
	buf = append(buf, serverEphemeral...)
	buf = append(buf, shared...)
	defer clear(buf)

	return expandHash(buf)
}

// computeServerProof computes M2 = H(A || M1 || S).
func computeServerProof(clientEphemeral, clientProof, shared []byte) []byte {

	buf := make([]byte, 0, len(clientEphemeral)+len(clientProof)+len(shared))
	buf = append(buf, clientEphemeral...)
	buf = append(buf, clientProof...)
	buf = append(buf, shared...)
	defer clear(buf)

	return expandHash(buf)
}
