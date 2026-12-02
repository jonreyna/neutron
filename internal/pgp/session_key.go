package pgp

import (
	"encoding/binary"
	"fmt"
	"io"
	"slices"

	"github.com/jonreyna/neutron/internal/pgp/packet"
)

// SessionKey is the symmetric key that encrypts one message's data (RFC
// 9580 §5.1). A Drive file's revisions all share its session key.
type SessionKey struct {
	// Cipher is the cipher: AES-128, AES-192 or AES-256.
	Cipher packet.CipherAlgorithm
	// AEAD is the mode of a v2 SEIPD packet, or 0 for a v1 SEIPD packet
	// (CFB with an MDC). [packet.AEADGCM] is the only mode supported.
	AEAD packet.AEADAlgorithm
	// Key is the key, as long as Cipher's key size.
	Key []byte
}

// Session key wire forms (RFC 9580 §5.1).
const (
	// noAEAD is the AEAD value of a session key for a v1 SEIPD packet.
	noAEAD packet.AEADAlgorithm = 0
	// checksumSize is the size of a session key's checksum.
	checksumSize = 2
	// pkeskV3 is the PKESK version before a v1 SEIPD packet.
	pkeskV3 = 3
	// pkeskV6 is the PKESK version before a v2 SEIPD packet.
	pkeskV6 = 6
)

// GenerateSessionKey returns a random session key for cipher, used
// with the AEAD mode mode, or with 0 for a v1 SEIPD packet. Randomness
// comes from rand, which should be [crypto/rand.Reader].
func GenerateSessionKey(rand io.Reader, cipher packet.CipherAlgorithm, mode packet.AEADAlgorithm) (*SessionKey, error) {

	sk := &SessionKey{Cipher: cipher, AEAD: mode, Key: make([]byte, cipher.KeySize())}
	if err := sk.check(); err != nil {
		return nil, err
	}

	if _, err := io.ReadFull(rand, sk.Key); err != nil {
		return nil, fmt.Errorf("read session key: %w", err)
	}

	return sk, nil
}

// parseSessionKey reads what a PKESK of the given version encrypts. A
// v6 PKESK carries no cipher, so the cipher follows from the key size
// and the mode is GCM, the only one supported; the SEIPD packet has the
// last word.
func parseSessionKey(version uint8, m []byte) (*SessionKey, error) {

	sk := &SessionKey{AEAD: packet.AEADGCM}

	if version == pkeskV3 {
		if len(m) == 0 {
			return nil, fmt.Errorf("%w: empty session key", ErrMalformed)
		}

		sk.Cipher, sk.AEAD, m = packet.CipherAlgorithm(m[0]), noAEAD, m[1:]
	}

	if len(m) < checksumSize {
		return nil, fmt.Errorf("%w: session key of %d octets", ErrMalformed, len(m))
	}

	key, sum := m[:len(m)-checksumSize], binary.BigEndian.Uint16(m[len(m)-checksumSize:])
	if checksum(key) != sum {
		return nil, fmt.Errorf("%w: session key checksum", ErrMalformed)
	}

	if version == pkeskV6 {
		sk.Cipher = cipherForKeySize(len(key))
	}

	sk.Key = slices.Clone(key)

	if err := sk.check(); err != nil {
		return nil, err
	}

	return sk, nil
}

// check returns [ErrUnsupported] for a cipher or mode this package
// doesn't use, and [ErrMalformed] for a key of the wrong size.
func (sk *SessionKey) check() error {

	switch sk.Cipher {
	case packet.CipherAES128, packet.CipherAES192, packet.CipherAES256:
	case packet.CipherPlaintext, packet.CipherIDEA, packet.CipherTripleDES, packet.CipherCAST5,
		packet.CipherBlowfish, packet.CipherTwofish, packet.CipherCamellia128, packet.CipherCamellia192,
		packet.CipherCamellia256:
		return fmt.Errorf("%w: session key cipher %s", ErrUnsupported, sk.Cipher)
	default:
		return fmt.Errorf("%w: session key cipher %s", ErrUnsupported, sk.Cipher)
	}

	switch sk.AEAD {
	case noAEAD, packet.AEADGCM:
	case packet.AEADEAX, packet.AEADOCB:
		return fmt.Errorf("%w: AEAD mode %s", ErrUnsupported, sk.AEAD)
	default:
		return fmt.Errorf("%w: AEAD mode %s", ErrUnsupported, sk.AEAD)
	}

	if len(sk.Key) != sk.Cipher.KeySize() {
		return fmt.Errorf("%w: %s session key of %d octets", ErrMalformed, sk.Cipher, len(sk.Key))
	}

	return nil
}

// payload returns what a PKESK of the given version encrypts: for v3
// the cipher ID, the key and its checksum, and for v6 the key and its
// checksum.
func (sk *SessionKey) payload(version uint8) []byte {

	b := make([]byte, 0, 1+len(sk.Key)+checksumSize)
	if version == pkeskV3 {
		b = append(b, byte(sk.Cipher))
	}

	b = append(b, sk.Key...)

	return binary.BigEndian.AppendUint16(b, checksum(sk.Key))
}

// pkeskVersion returns the PKESK version that goes with the session
// key's SEIPD version: 3 for v1 and 6 for v2.
func (sk *SessionKey) pkeskVersion() uint8 {

	if sk.AEAD == noAEAD {
		return pkeskV3
	}

	return pkeskV6
}

// checksum returns the sum of key's octets modulo 65536.
func checksum(key []byte) uint16 {

	var sum uint16
	for _, b := range key {
		sum += uint16(b)
	}

	return sum
}

// cipherForKeySize returns the AES cipher with a key of n octets, or
// [packet.CipherPlaintext] if there is none.
func cipherForKeySize(n int) packet.CipherAlgorithm {

	for _, c := range []packet.CipherAlgorithm{packet.CipherAES128, packet.CipherAES192, packet.CipherAES256} {
		if c.KeySize() == n {
			return c
		}
	}

	return packet.CipherPlaintext
}
