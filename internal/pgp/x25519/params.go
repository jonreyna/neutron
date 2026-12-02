package x25519

import (
	"fmt"

	"github.com/jonreyna/neutron/internal/pgp/packet"
)

// Params are the parts of the recipient key the KDF needs.
type Params struct {
	// Hash is the KDF hash: SHA2-256, SHA2-384 or SHA2-512.
	Hash packet.HashAlgorithm
	// Cipher is the AES cipher whose key wraps the session key.
	Cipher packet.CipherAlgorithm
	// Fingerprint is the recipient subkey's fingerprint: 20 octets for a
	// v4 key and 32 for v6.
	Fingerprint []byte
}

// Wire forms.
const (
	// curveOID is the Curve25519Legacy OID, without its length octet.
	curveOID = "\x2B\x06\x01\x04\x01\x97\x55\x01\x05\x01"
	// pointSize is a native X25519 public key or scalar.
	pointSize = 32
	// pointPrefix marks the native point form of a public key MPI.
	pointPrefix = 0x40
	// kdfFieldsSize is the KDF parameters without their length octet: the
	// reserved octet 1, the hash and the cipher.
	kdfFieldsSize = 3
	// kdfReserved is the reserved first octet of the KDF parameters.
	kdfReserved = 1
)

// ParseParams reads the KDF parameters from an ECDH key's material and
// pairs them with the key's fingerprint. It returns
// [packet.ErrUnsupported] for a curve other than Curve25519Legacy and
// [packet.ErrMalformed] for KDF fields it can't read.
func ParseParams(m *packet.KeyMaterial, fingerprint []byte) (*Params, error) {

	if string(m.OID) != curveOID {
		return nil, fmt.Errorf("%w: ECDH curve OID %X", packet.ErrUnsupported, m.OID)
	}

	if len(m.KDF) != kdfFieldsSize || m.KDF[0] != kdfReserved {
		return nil, fmt.Errorf("%w: ECDH KDF parameters %X", packet.ErrMalformed, m.KDF)
	}

	return &Params{
		Hash:        packet.HashAlgorithm(m.KDF[1]),
		Cipher:      packet.CipherAlgorithm(m.KDF[2]),
		Fingerprint: fingerprint,
	}, nil
}

// kek derives the key encryption key from the shared secret (RFC 9580
// §11.4 and §11.5): the hash of 00 00 00 01, the secret and the KDF
// parameters, cut to the cipher's key size.
func (p *Params) kek(shared []byte) ([]byte, error) {

	switch p.Hash {
	case packet.HashSHA256, packet.HashSHA384, packet.HashSHA512:
	case packet.HashMD5, packet.HashSHA1, packet.HashRIPEMD160, packet.HashSHA224, packet.HashSHA3256,
		packet.HashSHA3512:
		return nil, fmt.Errorf("%w: ECDH KDF hash %s", packet.ErrUnsupported, p.Hash)
	default:
		return nil, fmt.Errorf("%w: ECDH KDF hash %s", packet.ErrUnsupported, p.Hash)
	}

	switch p.Cipher {
	case packet.CipherAES128, packet.CipherAES192, packet.CipherAES256:
	case packet.CipherPlaintext, packet.CipherIDEA, packet.CipherTripleDES, packet.CipherCAST5,
		packet.CipherBlowfish, packet.CipherTwofish, packet.CipherCamellia128, packet.CipherCamellia192,
		packet.CipherCamellia256:
		return nil, fmt.Errorf("%w: ECDH key wrap cipher %s", packet.ErrUnsupported, p.Cipher)
	default:
		return nil, fmt.Errorf("%w: ECDH key wrap cipher %s", packet.ErrUnsupported, p.Cipher)
	}

	h, err := p.Hash.New()
	if err != nil {
		return nil, fmt.Errorf("ECDH KDF: %w", err)
	}

	h.Write([]byte{0, 0, 0, 1})
	h.Write(shared)
	h.Write(p.kdfParam())

	return h.Sum(nil)[:p.Cipher.KeySize()], nil
}

// kdfParam returns the KDF parameter octets: the curve OID with its
// length, the algorithm ID, the KDF fields with their length, the padded
// "Anonymous Sender" string and the recipient's fingerprint.
func (p *Params) kdfParam() []byte {

	const sender = "Anonymous Sender    "

	b := make([]byte, 0, 1+len(curveOID)+1+1+kdfFieldsSize+len(sender)+len(p.Fingerprint))
	b = append(b, byte(len(curveOID)))
	b = append(b, curveOID...)
	b = append(b, byte(packet.PublicKeyECDH), kdfFieldsSize, kdfReserved, byte(p.Hash), byte(p.Cipher))
	b = append(b, sender...)

	return append(b, p.Fingerprint...)
}
