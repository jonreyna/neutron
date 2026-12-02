package srp

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"math/big"

	"github.com/jonreyna/neutron/internal/pgp"
)

// SRP modulus parameters.
const (
	// ModulusBits is the required bit length of Proton's SRP modulus.
	ModulusBits = 2048
	// ModulusBytes is the byte length of Proton's SRP modulus.
	ModulusBytes = ModulusBits / 8
	// srpGenerator is the fixed SRP group generator Proton uses.
	srpGenerator = 2
	// primalityChecks is the Miller-Rabin round count for (N-1)/2.
	primalityChecks = 20
	// mod8Mask extracts N mod 8 from the low word of N.
	mod8Mask = 7
	// wantMod8 is the required residue N mod 8 so 2 generates the full group.
	wantMod8 = 3
	// cleartextBegin is the mandatory opening line of a signed modulus.
	cleartextBegin = "-----BEGIN PGP SIGNED MESSAGE-----"
	// cleartextEnd is the mandatory closing line of a signed modulus.
	cleartextEnd = "-----END PGP SIGNATURE-----"
)

// ModulusPublicKey is Proton's armored OpenPGP public key
// (proton@srp.modulus) used to verify cleartext-signed SRP moduli.
// Source: ProtonMail/go-srp (MIT).
const ModulusPublicKey = "-----BEGIN PGP PUBLIC KEY BLOCK-----\r\n\r\n" +
	"xjMEXAHLgxYJKwYBBAHaRw8BAQdAFurWXXwjTemqjD7CXjXVyKf0of7n9Ctm\r\n" +
	"L8v9enkzggHNEnByb3RvbkBzcnAubW9kdWx1c8J3BBAWCgApBQJcAcuDBgsJ\r\n" +
	"BwgDAgkQNQWFxOlRjyYEFQgKAgMWAgECGQECGwMCHgEAAPGRAP9sauJsW12U\r\n" +
	"MnTQUZpsbJb53d0Wv55mZIIiJL2XulpWPQD/V6NglBd96lZKBmInSXX/kXat\r\n" +
	"Sv+y0io+LR8i2+jV+AbOOARcAcuDEgorBgEEAZdVAQUBAQdAeJHUz1c9+KfE\r\n" +
	"kSIgcBRE3WuXC4oj5a2/U3oASExGDW4DAQgHwmEEGBYIABMFAlwBy4MJEDUF\r\n" +
	"hcTpUY8mAhsMAAD/XQD8DxNI6E78meodQI+wLsrKLeHn32iLvUqJbVDhfWSU\r\n" +
	"WO4BAMcm1u02t4VKw++ttECPt+HUgPUq5pqQWe5Q2cW4TMsE\r\n" +
	"=Y4Mw\r\n" +
	"-----END PGP PUBLIC KEY BLOCK-----"

// ErrMalformed reports an SRP input that breaks the expected format or
// length (extra data around a signed modulus, bad base64, wrong salt size).
var ErrMalformed = errors.New("malformed")

// ErrInvalidModulus reports an SRP modulus whose signature fails
// verification or whose mathematical parameters are unsafe.
var ErrInvalidModulus = errors.New("invalid modulus")

// VerifyModulus checks the cleartext OpenPGP signature on signedModulus
// against [ModulusPublicKey], decodes the base64 modulus, validates its
// mathematical properties, and returns the 256-byte little-endian modulus.
func VerifyModulus(signedModulus []byte) ([]byte, error) {

	kr, err := pgp.ReadKeyring([]byte(ModulusPublicKey))
	if err != nil {
		return nil, fmt.Errorf("read modulus public key: %w", err)
	}

	return verifyModulusWithKey(kr, signedModulus)
}

// verifyModulusWithKey checks signedModulus against kr and validates the
// decoded modulus.
func verifyModulusWithKey(kr *pgp.Keyring, signedModulus []byte) ([]byte, error) {

	if err := checkCleartextFraming(signedModulus); err != nil {
		return nil, err
	}

	text, err := pgp.VerifyCleartext(kr, signedModulus)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidModulus, err)
	}

	decoded, err := base64.StdEncoding.DecodeString(string(bytes.TrimSpace(text)))
	if err != nil {
		return nil, fmt.Errorf("%w: modulus base64: %w", ErrMalformed, err)
	}

	if _, err := parseModulus(decoded); err != nil {
		return nil, err
	}

	return decoded, nil
}

// checkCleartextFraming rejects any non-whitespace before the signed
// message header or after its closing signature line, matching go-srp's
// strict modulus framing check.
func checkCleartextFraming(signed []byte) error {

	trimmed := bytes.TrimSpace(signed)
	if !bytes.HasPrefix(trimmed, []byte(cleartextBegin)) {
		return fmt.Errorf("%w: unexpected data before signed modulus", ErrMalformed)
	}

	end := []byte(cleartextEnd)
	if !bytes.HasSuffix(trimmed, end) || bytes.Count(trimmed, end) != 1 {
		return fmt.Errorf("%w: unexpected data after signed modulus", ErrMalformed)
	}

	return nil
}

// parseModulus decodes a 256-byte little-endian modulus and checks that it
// is a 2048-bit safe prime congruent to 3 mod 8 with generator 2.
func parseModulus(modulus []byte) (*big.Int, error) {

	if len(modulus) != ModulusBytes {
		return nil, fmt.Errorf("%w: modulus of %d bytes", ErrInvalidModulus, len(modulus))
	}

	n := fromLittleEndian(modulus)
	if n.BitLen() != ModulusBits {
		return nil, fmt.Errorf("%w: modulus bit length %d", ErrInvalidModulus, n.BitLen())
	}

	// N must be 3 mod 8 so that 2 is a quadratic non-residue mod N and
	// (N-1)/2 is odd, ensuring 2 generates the full multiplicative group.
	if n.Uint64()&mod8Mask != wantMod8 {
		return nil, fmt.Errorf("%w: modulus is not 3 mod 8", ErrInvalidModulus)
	}

	half := new(big.Int).Rsh(n, 1)
	if !half.ProbablyPrime(primalityChecks) {
		return nil, fmt.Errorf("%w: modulus is not a safe prime", ErrInvalidModulus)
	}

	// Lucas primality check with base 2: 2^((N-1)/2) == N-1 (mod N) proves N
	// is prime given (N-1)/2 is prime, and confirms 2 is a generator.
	nMinusOne := new(big.Int).Sub(n, big.NewInt(1))
	if new(big.Int).Exp(big.NewInt(srpGenerator), half, n).Cmp(nMinusOne) != 0 {
		return nil, fmt.Errorf("%w: modulus failed Lucas primality test", ErrInvalidModulus)
	}

	return n, nil
}
