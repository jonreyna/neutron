package packet

import (
	"crypto/aes"
	"crypto/cipher"
	"fmt"
)

// CipherAlgorithm is a symmetric key algorithm ID (RFC 9580 §9.3).
type CipherAlgorithm uint8

// The CipherAlgorithm values this package knows.
const (
	// CipherPlaintext means unencrypted.
	CipherPlaintext CipherAlgorithm = 0
	// CipherIDEA is IDEA.
	CipherIDEA CipherAlgorithm = 1
	// CipherTripleDES is TripleDES.
	CipherTripleDES CipherAlgorithm = 2
	// CipherCAST5 is CAST5.
	CipherCAST5 CipherAlgorithm = 3
	// CipherBlowfish is Blowfish.
	CipherBlowfish CipherAlgorithm = 4
	// CipherAES128 is AES with a 128-bit key.
	CipherAES128 CipherAlgorithm = 7
	// CipherAES192 is AES with a 192-bit key.
	CipherAES192 CipherAlgorithm = 8
	// CipherAES256 is AES with a 256-bit key.
	CipherAES256 CipherAlgorithm = 9
	// CipherTwofish is Twofish with a 256-bit key.
	CipherTwofish CipherAlgorithm = 10
	// CipherCamellia128 is Camellia with a 128-bit key.
	CipherCamellia128 CipherAlgorithm = 11
	// CipherCamellia192 is Camellia with a 192-bit key.
	CipherCamellia192 CipherAlgorithm = 12
	// CipherCamellia256 is Camellia with a 256-bit key.
	CipherCamellia256 CipherAlgorithm = 13
)

// String returns the name RFC 9580 gives the value, or the type and
// number for a value this package doesn't know.
func (c CipherAlgorithm) String() string {

	switch c {
	case CipherPlaintext:
		return "Plaintext"
	case CipherIDEA:
		return "IDEA"
	case CipherTripleDES:
		return "TripleDES"
	case CipherCAST5:
		return "CAST5"
	case CipherBlowfish:
		return "Blowfish"
	case CipherAES128:
		return "AES128"
	case CipherAES192:
		return "AES192"
	case CipherAES256:
		return "AES256"
	case CipherTwofish:
		return "Twofish"
	case CipherCamellia128:
		return "Camellia128"
	case CipherCamellia192:
		return "Camellia192"
	case CipherCamellia256:
		return "Camellia256"
	default:
		return fmt.Sprintf("CipherAlgorithm(%d)", uint8(c))
	}
}

// BlockSize returns the cipher's block size in octets, or 0 for
// [CipherPlaintext] and unknown values.
func (c CipherAlgorithm) BlockSize() int {

	const (
		block64  = 8
		block128 = 16
	)

	switch c {
	case CipherIDEA, CipherTripleDES, CipherCAST5, CipherBlowfish:
		return block64
	case CipherAES128, CipherAES192, CipherAES256, CipherTwofish,
		CipherCamellia128, CipherCamellia192, CipherCamellia256:
		return block128
	case CipherPlaintext:
		return 0
	default:
		return 0
	}
}

// KeySize returns the cipher's key size in octets, or 0 for
// [CipherPlaintext] and unknown values.
func (c CipherAlgorithm) KeySize() int {

	const (
		key128 = 16
		key192 = 24
		key256 = 32
	)

	switch c {
	case CipherIDEA, CipherCAST5, CipherBlowfish, CipherAES128, CipherCamellia128:
		return key128
	case CipherTripleDES, CipherAES192, CipherCamellia192:
		return key192
	case CipherAES256, CipherTwofish, CipherCamellia256:
		return key256
	case CipherPlaintext:
		return 0
	default:
		return 0
	}
}

// NewBlock returns the block cipher c keyed with key. Only the AES
// ciphers are supported; the others return [ErrUnsupported]. A key of the
// wrong size returns [ErrMalformed].
func (c CipherAlgorithm) NewBlock(key []byte) (cipher.Block, error) {

	switch c {
	case CipherAES128, CipherAES192, CipherAES256:
		if len(key) != c.KeySize() {
			return nil, fmt.Errorf("%w: %d-octet key for %s", ErrMalformed, len(key), c)
		}

		block, err := aes.NewCipher(key)
		if err != nil {
			return nil, fmt.Errorf("%s key: %w", c, err)
		}

		return block, nil
	case CipherPlaintext, CipherIDEA, CipherTripleDES, CipherCAST5, CipherBlowfish, CipherTwofish,
		CipherCamellia128, CipherCamellia192, CipherCamellia256:
		return nil, fmt.Errorf("%w: cipher %s", ErrUnsupported, c)
	default:
		return nil, fmt.Errorf("%w: cipher %s", ErrUnsupported, c)
	}
}
