package srp

import (
	"math/big"
)

// Verifier computes the 256-byte little-endian SRP password verifier
// v = 2^x mod N for version (3 or 4), password, 10-byte salt and validated
// 256-byte modulus.
func Verifier(version int, password, salt, modulus []byte) ([]byte, error) {

	n, err := parseModulus(modulus)
	if err != nil {
		return nil, err
	}

	hashed, err := HashPassword(version, password, salt, modulus)
	if err != nil {
		return nil, err
	}

	defer clear(hashed)

	x := fromLittleEndian(hashed)
	v := new(big.Int).Exp(big.NewInt(srpGenerator), x, n)

	return toLittleEndian(v), nil
}
