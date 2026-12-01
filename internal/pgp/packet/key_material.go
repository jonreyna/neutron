package packet

import "fmt"

// KeyMaterial is algorithm-specific public key material split into its
// fields (RFC 9580 §5.5.5).
type KeyMaterial struct {
	// MPIs are the material's integers in wire order: n and e for RSA;
	// p, q, g and y for DSA; p, g and y for Elgamal; and the EC point for
	// ECDH, ECDSA and EdDSALegacy.
	MPIs []MPI
	// OID is the curve OID, without its length octet, for ECDH, ECDSA
	// and EdDSALegacy.
	OID []byte
	// KDF holds the ECDH KDF parameters without their length octet:
	// normally the reserved value 1, a hash ID and a cipher ID.
	KDF []byte
	// Native is the fixed-size public key of X25519, X448, Ed25519 and
	// Ed448.
	Native []byte
}

// Native key sizes in octets (RFC 9580 §5.5.5.7 to §5.5.5.10).
const (
	// x25519KeySize is the size of an X25519 or Ed25519 public key.
	x25519KeySize = 32
	// x448KeySize is the size of an X448 public key.
	x448KeySize = 56
	// ed448KeySize is the size of an Ed448 public key.
	ed448KeySize = 57
	// reservedFieldLength marks a reserved value of the 1-octet length of
	// a curve OID or KDF parameters.
	reservedFieldLength = 0xFF
)

// ParseKeyMaterial parses the public key material for alg at the start of
// data and returns it with its length in octets.
func ParseKeyMaterial(alg PublicKeyAlgorithm, data []byte) (KeyMaterial, int, error) {

	c := newCursor(data)

	var m KeyMaterial

	switch alg {
	case PublicKeyRSA, PublicKeyRSAEncryptOnly, PublicKeyRSASignOnly:
		m.MPIs = readMPIs(c, "n", "e")
	case PublicKeyDSA:
		m.MPIs = readMPIs(c, "p", "q", "g", "y")
	case PublicKeyElgamal:
		m.MPIs = readMPIs(c, "p", "g", "y")
	case PublicKeyECDSA, PublicKeyEdDSALegacy:
		m.OID = readCountedField(c, "curve OID")
		m.MPIs = readMPIs(c, "point")
	case PublicKeyECDH:
		m.OID = readCountedField(c, "curve OID")
		m.MPIs = readMPIs(c, "point")
		m.KDF = readCountedField(c, "KDF parameters")
	case PublicKeyX25519, PublicKeyEd25519, PublicKeyX448, PublicKeyEd448:
		m.Native = c.bytes(nativeKeySize(alg), "public key")
	default:
		return KeyMaterial{}, 0, fmt.Errorf("%w: public key algorithm %s", ErrUnsupported, alg)
	}

	if c.err != nil {
		return KeyMaterial{}, 0, fmt.Errorf("%s key material: %w", alg, c.err)
	}

	return m, c.off, nil
}

// nativeKeySize returns the size of a fixed-size public key, or 0 for an
// algorithm that doesn't use one.
func nativeKeySize(alg PublicKeyAlgorithm) int {

	switch alg {
	case PublicKeyX25519, PublicKeyEd25519:
		return x25519KeySize
	case PublicKeyX448:
		return x448KeySize
	case PublicKeyEd448:
		return ed448KeySize
	case PublicKeyRSA, PublicKeyRSAEncryptOnly, PublicKeyRSASignOnly, PublicKeyElgamal, PublicKeyDSA,
		PublicKeyECDH, PublicKeyECDSA, PublicKeyEdDSALegacy:
		return 0
	default:
		return 0
	}
}

// readMPIs reads one MPI per name, in order.
func readMPIs(c *cursor, names ...string) []MPI {

	mpis := make([]MPI, 0, len(names))
	for _, name := range names {
		mpis = append(mpis, c.mpi(name))
	}

	return mpis
}

// readCountedField reads a field with a 1-octet length whose values 0 and
// 0xFF are reserved, as curve OIDs and KDF parameters have.
func readCountedField(c *cursor, what string) []byte {

	n := c.u8(what + " length")
	if c.err == nil && (n == 0 || n == reservedFieldLength) {
		c.fail(fmt.Errorf("%w: %s length %d is reserved", ErrMalformed, what, n))

		return nil
	}

	return c.bytes(int(n), what)
}
