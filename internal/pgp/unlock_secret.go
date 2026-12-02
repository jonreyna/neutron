package pgp

import (
	"crypto/sha1" //nolint:gosec // G505: RFC 9580 §5.5.3 checks S2K usage 254 with SHA-1
	"crypto/subtle"
	"encoding/binary"
	"fmt"

	"github.com/jonreyna/neutron/internal/pgp/cfb"
	"github.com/jonreyna/neutron/internal/pgp/packet"
	"github.com/jonreyna/neutron/internal/pgp/s2k"
)

// unlockSecret returns the plain algorithm-specific secret fields of
// sec, decrypting them with passphrase if they are protected. It returns
// [ErrBadPassphrase] when the check value doesn't match, and
// [ErrUnsupported] for AEAD protection and the ciphers and S2K types this
// package doesn't implement.
func unlockSecret(sec *packet.SecretKey, passphrase []byte) ([]byte, error) {

	switch sec.Usage {
	case packet.S2KUsageNone:
		return plainSecret(sec)
	case packet.S2KUsageCFB, packet.S2KUsageMalleableCFB:
		return decryptSecret(sec, passphrase)
	case packet.S2KUsageAEAD:
		return nil, fmt.Errorf("%w: secret key protection %s", ErrUnsupported, sec.Usage)
	default:
		return nil, fmt.Errorf("%w: secret key protection %s", ErrUnsupported, sec.Usage)
	}
}

// plainSecret returns the fields of unprotected secret material, after
// checking a v4 key's 2-octet checksum.
func plainSecret(sec *packet.SecretKey) ([]byte, error) {

	if sec.Public.Version != keyV4 {
		return append([]byte(nil), sec.Secret...), nil
	}

	fields, err := splitChecksum(sec.Secret)
	if err != nil {
		return nil, fmt.Errorf("%w: unprotected secret key checksum", ErrMalformed)
	}

	return fields, nil
}

// decryptSecret decrypts CFB-protected secret material and checks it:
// with SHA-1 for usage 254, and with the 2-octet checksum for usage 255.
func decryptSecret(sec *packet.SecretKey, passphrase []byte) ([]byte, error) {

	key, err := s2k.Derive(&sec.S2K, passphrase, sec.Cipher.KeySize())
	if err != nil {
		return nil, fmt.Errorf("derive secret key protection key: %w", err)
	}

	defer clear(key)

	block, err := sec.Cipher.NewBlock(key)
	if err != nil {
		return nil, fmt.Errorf("secret key protection cipher: %w", err)
	}

	plain := make([]byte, len(sec.Secret))
	cfb.NewDecrypter(block, sec.IV).XORKeyStream(plain, sec.Secret)

	var fields []byte
	if sec.Usage == packet.S2KUsageCFB {
		fields, err = splitSHA1(plain)
	} else {
		fields, err = splitChecksum(plain)
	}

	if err != nil {
		clear(plain)

		return nil, err
	}

	return fields, nil
}

// splitSHA1 returns plain without its trailing SHA-1, or
// [ErrBadPassphrase] if the hash doesn't match.
func splitSHA1(plain []byte) ([]byte, error) {

	if len(plain) < sha1.Size {
		return nil, fmt.Errorf("%w: secret key shorter than its SHA-1", ErrMalformed)
	}

	fields := plain[:len(plain)-sha1.Size]
	// G401: RFC 9580 §5.5.3 checks S2K usage 254 with SHA-1.
	sum := sha1.Sum(fields) //nolint:gosec // G401: see above

	if subtle.ConstantTimeCompare(sum[:], plain[len(fields):]) != 1 {
		return nil, ErrBadPassphrase
	}

	return fields, nil
}

// splitChecksum returns plain without its trailing 2-octet checksum, or
// [ErrBadPassphrase] if the checksum doesn't match.
func splitChecksum(plain []byte) ([]byte, error) {

	if len(plain) < checksumSize {
		return nil, fmt.Errorf("%w: secret key shorter than its checksum", ErrMalformed)
	}

	fields := plain[:len(plain)-checksumSize]
	if checksum(fields) != binary.BigEndian.Uint16(plain[len(fields):]) {
		return nil, ErrBadPassphrase
	}

	return fields, nil
}
