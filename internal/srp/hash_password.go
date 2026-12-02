package srp

import (
	"errors"
	"fmt"

	"github.com/jonreyna/neutron/internal/bcrypt"
)

// Password hashing constants.
const (
	// Version3 is Proton's salted SRP auth version 3.
	Version3 = 3
	// Version4 is Proton's current SRP auth version 4.
	Version4 = 4
	// SaltSize is the raw SRP login salt length in bytes for versions 3 and 4.
	SaltSize = 10
	// KeySaltSize is the raw key and mailbox salt length in bytes.
	KeySaltSize = bcrypt.SaltSize
	// srpSaltSuffix is appended to the 10-byte SRP salt to form the 16-byte
	// bcrypt salt.
	srpSaltSuffix = "proton"
	// protonBcryptPrefix is the bcrypt version and cost Proton uses.
	protonBcryptPrefix = "$2y$10$"
)

// ErrUnsupported reports an SRP auth version this package doesn't
// implement (anything other than versions 3 and 4).
var ErrUnsupported = errors.New("unsupported")

// HashPassword computes Proton's 256-byte SRP password hash for auth
// versions 3 and 4: bcrypt($2y$10$, base64(salt || "proton"), password)
// concatenated with modulus and passed through expanded SHA-512.
func HashPassword(version int, password, salt, modulus []byte) ([]byte, error) {

	if version != Version3 && version != Version4 {
		return nil, fmt.Errorf("%w: SRP auth version %d", ErrUnsupported, version)
	}

	if len(salt) != SaltSize {
		return nil, fmt.Errorf("%w: SRP salt of %d bytes", ErrMalformed, len(salt))
	}

	if len(modulus) != ModulusBytes {
		return nil, fmt.Errorf("%w: modulus of %d bytes", ErrMalformed, len(modulus))
	}

	var fullSalt [bcrypt.SaltSize]byte
	copy(fullSalt[:SaltSize], salt)
	copy(fullSalt[SaltSize:], srpSaltSuffix)

	setting := protonBcryptPrefix + bcrypt.EncodeBase64(fullSalt[:])

	hashed, err := bcrypt.Hash(password, []byte(setting))
	if err != nil {
		return nil, fmt.Errorf("hash SRP password: %w", err)
	}

	defer clear(hashed)

	combined := make([]byte, 0, len(hashed)+len(modulus))
	combined = append(combined, hashed...)
	combined = append(combined, modulus...)
	defer clear(combined)

	return expandHash(combined), nil
}

// MailboxPassword computes the 60-byte bcrypt ($2y$10$) mailbox password
// hash from password and a 16-byte raw salt.
func MailboxPassword(password, salt []byte) ([]byte, error) {

	if len(salt) != KeySaltSize {
		return nil, fmt.Errorf("%w: key salt of %d bytes", ErrMalformed, len(salt))
	}

	setting := protonBcryptPrefix + bcrypt.EncodeBase64(salt)

	hashed, err := bcrypt.Hash(password, []byte(setting))
	if err != nil {
		return nil, fmt.Errorf("hash mailbox password: %w", err)
	}

	return hashed, nil
}

// KeyPassphrase derives the 31-byte salted key passphrase used to unlock
// Proton user keys from password and a 16-byte raw key salt. It returns the
// trailing 31-byte digest of [MailboxPassword].
func KeyPassphrase(password, salt []byte) ([]byte, error) {

	hashed, err := MailboxPassword(password, salt)
	if err != nil {
		return nil, err
	}

	defer clear(hashed)

	passphrase := make([]byte, bcrypt.DigestSize)
	copy(passphrase, hashed[bcrypt.DigestOffset:])

	return passphrase, nil
}
