package pgp

import (
	"crypto/sha1" //nolint:gosec // G505: RFC 9580 §5.5.3 checks S2K usage 254 with SHA-1
	"errors"
	"fmt"
	"io"

	"github.com/jonreyna/neutron/internal/pgp/cfb"
	"github.com/jonreyna/neutron/internal/pgp/packet"
	"github.com/jonreyna/neutron/internal/pgp/s2k"
)

// Secret key protection this package writes: S2K usage 254, AES-256 and
// iterated and salted S2K with SHA2-256, never Argon2 (rclone#9844).
const (
	// lockCipher encrypts the secret material.
	lockCipher = packet.CipherAES256
	// lockHash is the S2K hash.
	lockHash = packet.HashSHA256
	// lockSaltSize is the S2K salt size.
	lockSaltSize = 8
	// lockCount is the coded S2K octet count: 224 codes 16,777,216
	// octets, OpenPGP.js's default. D3 compares it with Proton's keys.
	lockCount = 224
)

// errEmptyPassphrase reports an attempt to lock a key with an empty
// passphrase.
var errEmptyPassphrase = errors.New("empty passphrase")

// lockSecret returns the Secret Key packet for pub with the secret
// fields encrypted under passphrase. Salt and IV come from rand.
func lockSecret(rand io.Reader, pub *packet.PublicKey, fields, passphrase []byte) (*packet.SecretKey, error) {

	if len(passphrase) == 0 {
		return nil, errEmptyPassphrase
	}

	spec := packet.S2K{
		Type:  packet.S2KIteratedSalted,
		Hash:  lockHash,
		Salt:  make([]byte, lockSaltSize),
		Count: lockCount,
	}
	iv := make([]byte, lockCipher.BlockSize())

	if _, err := io.ReadFull(rand, spec.Salt); err != nil {
		return nil, fmt.Errorf("read S2K salt: %w", err)
	}

	if _, err := io.ReadFull(rand, iv); err != nil {
		return nil, fmt.Errorf("read secret key IV: %w", err)
	}

	key, err := s2k.Derive(&spec, passphrase, lockCipher.KeySize())
	if err != nil {
		return nil, fmt.Errorf("derive secret key protection key: %w", err)
	}

	defer clear(key)

	block, err := lockCipher.NewBlock(key)
	if err != nil {
		return nil, fmt.Errorf("secret key protection cipher: %w", err)
	}

	// G401: RFC 9580 §5.5.3 checks S2K usage 254 with SHA-1.
	sum := sha1.Sum(fields) //nolint:gosec // G401: see above
	plain := append(append(make([]byte, 0, len(fields)+len(sum)), fields...), sum[:]...)

	defer clear(plain)

	ciphertext := make([]byte, len(plain))
	cfb.NewEncrypter(block, iv).XORKeyStream(ciphertext, plain)

	return &packet.SecretKey{
		Public: *pub,
		Usage:  packet.S2KUsageCFB,
		Cipher: lockCipher,
		S2K:    spec,
		IV:     iv,
		Secret: ciphertext,
	}, nil
}
