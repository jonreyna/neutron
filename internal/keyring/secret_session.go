package keyring

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	"math/big"

	"github.com/jonreyna/neutron/internal/dbus"
)

// secretSession is an open Secret Service session: its object path and
// the AES-128 key that secrets cross the bus under.
type secretSession struct {
	path dbus.ObjectPath
	key  []byte
}

const (
	// dhAlgorithm names the session algorithm in OpenSession.
	dhAlgorithm = "dh-ietf1024-sha256-aes128-cbc-pkcs7"
	// dhPrimeHex is the 1024-bit MODP prime of RFC 2409's second Oakley
	// group, whose generator is 2.
	dhPrimeHex = "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1" +
		"29024E088A67CC74020BBEA63B139B22514A08798E3404DD" +
		"EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245" +
		"E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED" +
		"EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE65381" +
		"FFFFFFFFFFFFFFFF"
	// dhGenerator is the group's generator.
	dhGenerator = 2
	// dhPrimeLen is the prime's length in octets, to which the shared
	// secret is padded before key derivation.
	dhPrimeLen = 128
	// sessionKeyLen is the AES-128 key's length in octets.
	sessionKeyLen = 16
	// minExponent is the smallest private exponent dhKeyPair picks; the
	// largest is p-2.
	minExponent = 2
	// hexBase is the base dhPrimeHex is written in.
	hexBase = 16
)

// dhPrime returns the group's prime.
func dhPrime() *big.Int {

	p, ok := new(big.Int).SetString(dhPrimeHex, hexBase)
	if !ok {
		//nolint:forbidigo // dhPrimeHex is a constant, and TestDHPrime checks that it parses
		panic("keyring: dhPrimeHex isn't hexadecimal")
	}

	return p
}

// dhKeyPair returns a random private exponent in [2, p-2] and its public
// key. math/big doesn't promise constant time; the exchange only ever
// crosses a local socket to a service of the same user.
func dhKeyPair() (dhKeys, error) {

	p := dhPrime()

	priv, err := rand.Int(rand.Reader, new(big.Int).Sub(p, big.NewInt(minExponent+1)))
	if err != nil {
		return dhKeys{}, fmt.Errorf("generate DH key: %w", err)
	}

	priv.Add(priv, big.NewInt(minExponent))

	return dhKeys{priv: priv, pub: new(big.Int).Exp(big.NewInt(dhGenerator), priv, p)}, nil
}

// dhSessionKey returns the AES-128 key both sides derive from priv and
// the peer's public key: the shared secret, padded to the prime's length,
// through HKDF-SHA256 with no salt and no info.
func dhSessionKey(priv, peer *big.Int) ([]byte, error) {

	p := dhPrime()

	if peer.Cmp(big.NewInt(1)) <= 0 || peer.Cmp(new(big.Int).Sub(p, big.NewInt(1))) >= 0 {
		return nil, errBadPublicKey
	}

	shared := new(big.Int).Exp(peer, priv, p).FillBytes(make([]byte, dhPrimeLen))
	defer clear(shared)

	key, err := hkdf.Key(sha256.New, shared, nil, "", sessionKeyLen)
	if err != nil {
		return nil, fmt.Errorf("derive session key: %w", err)
	}

	return key, nil
}

// encrypt encrypts plain under the session key with a random IV.
func (s *secretSession) encrypt(plain []byte) (encryptedSecret, error) {

	block, err := aes.NewCipher(s.key)
	if err != nil {
		return encryptedSecret{}, fmt.Errorf("session cipher: %w", err)
	}

	out := encryptedSecret{iv: make([]byte, aes.BlockSize)}
	if _, err := rand.Read(out.iv); err != nil {
		return encryptedSecret{}, fmt.Errorf("generate IV: %w", err)
	}

	padded := pkcs7Pad(plain)
	defer clear(padded)

	out.ciphertext = make([]byte, len(padded))
	cipher.NewCBCEncrypter(block, out.iv).CryptBlocks(out.ciphertext, padded)

	return out, nil
}

// decrypt returns the plaintext of ciphertext, encrypted under the
// session key with iv.
func (s *secretSession) decrypt(iv, ciphertext []byte) ([]byte, error) {

	if len(iv) != aes.BlockSize || len(ciphertext) == 0 || len(ciphertext)%aes.BlockSize != 0 {
		return nil, fmt.Errorf("%w: %d-octet IV, %d-octet ciphertext", errBadSecret, len(iv), len(ciphertext))
	}

	block, err := aes.NewCipher(s.key)
	if err != nil {
		return nil, fmt.Errorf("session cipher: %w", err)
	}

	padded := make([]byte, len(ciphertext))
	cipher.NewCBCDecrypter(block, iv).CryptBlocks(padded, ciphertext)

	plain, ok := pkcs7Unpad(padded)
	if !ok {
		clear(padded)

		return nil, fmt.Errorf("%w: padding", errBadSecret)
	}

	return plain, nil
}

// pkcs7Pad returns b padded to a whole number of AES blocks with PKCS #7:
// n octets of value n, always at least one.
func pkcs7Pad(b []byte) []byte {

	n := aes.BlockSize - len(b)%aes.BlockSize
	out := make([]byte, len(b), len(b)+n)
	copy(out, b)

	for range n {
		out = append(out, byte(n))
	}

	return out
}

// pkcs7Unpad returns b without its PKCS #7 padding, or false if the
// padding isn't valid.
func pkcs7Unpad(b []byte) ([]byte, bool) {

	if len(b) == 0 {
		return nil, false
	}

	n := int(b[len(b)-1])
	if n == 0 || n > aes.BlockSize || n > len(b) {
		return nil, false
	}

	for _, c := range b[len(b)-n:] {
		if int(c) != n {
			return nil, false
		}
	}

	return b[:len(b)-n], true
}
