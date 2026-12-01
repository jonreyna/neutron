package packet

import "fmt"

// SecretKey is a Secret Key or Secret Subkey packet (RFC 9580 §5.5.3),
// version 4 or 6. This package only frames it: decrypting and parsing
// the secret material belong to package pgp.
type SecretKey struct {
	// Public holds the public key fields. Its Subkey field says whether
	// this is a Secret Subkey packet.
	Public PublicKey
	// Usage is the S2K usage octet: whether and how the secret material
	// is protected.
	Usage S2KUsage
	// Cipher encrypts the secret material. It is unused when Usage is
	// [S2KUsageNone].
	Cipher CipherAlgorithm
	// AEAD is the AEAD mode when Usage is [S2KUsageAEAD].
	AEAD AEADAlgorithm
	// S2K turns the passphrase into the key. It is unused when Usage is
	// [S2KUsageNone].
	S2K S2K
	// IV is the CFB IV, or the AEAD nonce when Usage is [S2KUsageAEAD].
	IV []byte
	// Secret is the secret material as stored. With [S2KUsageNone] it is
	// the plain algorithm-specific fields, followed in v4 by their
	// 2-octet checksum. Otherwise it is the ciphertext, ending in the AEAD
	// tag with [S2KUsageAEAD].
	Secret []byte
}

// parseSecretKey parses a Secret Key or Secret Subkey packet body.
func parseSecretKey(body []byte, subkey bool) (*SecretKey, error) {

	c := newCursor(body)
	k := &SecretKey{Public: readPublicHead(c, subkey)}

	if k.Public.Version == version4 && c.err == nil {
		// A v4 key's public material has no length, so its algorithm must
		// be known to find where it ends.
		_, n, err := ParseKeyMaterial(k.Public.Algorithm, c.data[c.off:])
		if err != nil {
			c.fail(err)
		}

		k.Public.Material = c.bytes(n, "public key material")
	}

	k.Usage = S2KUsage(c.u8("S2K usage"))
	k.readProtection(c)
	k.Secret = c.rest()

	if err := c.done("secret key"); err != nil {
		return nil, err
	}

	return k, nil
}

// Tag returns [TagSecretSubkey] for a subkey and [TagSecretKey]
// otherwise.
func (k *SecretKey) Tag() Tag {

	if k.Public.Subkey {
		return TagSecretSubkey
	}

	return TagSecretKey
}

// AppendBody appends the packet body to b.
func (k *SecretKey) AppendBody(b []byte) ([]byte, error) {

	b, err := k.Public.AppendBody(b)
	if err != nil {
		return nil, err
	}

	b = append(b, byte(k.Usage))
	if k.Usage == S2KUsageNone {
		return append(b, k.Secret...), nil
	}

	params, err := k.appendParams(nil)
	if err != nil {
		return nil, err
	}

	if k.Public.Version == version6 {
		n, err := narrow[uint8](len(params), "S2K parameters")
		if err != nil {
			return nil, err
		}

		b = append(b, n)
	}

	b = append(b, params...)

	return append(b, k.Secret...), nil
}

// readProtection reads the S2K parameter fields that follow the usage
// octet. A v6 key frames them with two extra lengths, which must match.
func (k *SecretKey) readProtection(c *cursor) {

	if c.err != nil || k.Usage == S2KUsageNone {
		return
	}

	v6 := k.Public.Version == version6

	var n, start int
	if v6 {
		n = int(c.u8("S2K parameters length"))
		start = c.off
	}

	if !k.readCipherFields(c) {
		return
	}

	k.S2K = k.readSpecifier(c)
	k.IV = c.bytes(k.ivSize(c), "IV")

	if v6 && c.err == nil && c.off-start != n {
		c.fail(fmt.Errorf("%w: S2K parameters length %d, fields took %d", ErrMalformed, n, c.off-start))
	}
}

// readCipherFields reads the cipher and, for AEAD, the mode. It reports
// whether the usage octet allows the key to be read further.
func (k *SecretKey) readCipherFields(c *cursor) bool {

	switch k.Usage {
	case S2KUsageCFB:
		k.Cipher = CipherAlgorithm(c.u8("cipher"))
	case S2KUsageMalleableCFB:
		if k.Public.Version == version6 {
			c.fail(fmt.Errorf("%w: v6 secret key with MalleableCFB", ErrMalformed))

			return false
		}

		k.Cipher = CipherAlgorithm(c.u8("cipher"))
	case S2KUsageAEAD:
		k.Cipher = CipherAlgorithm(c.u8("cipher"))
		k.AEAD = AEADAlgorithm(c.u8("AEAD mode"))
	case S2KUsageNone:
		return false
	default:
		c.fail(fmt.Errorf("%w: S2K usage %d (a legacy cipher ID)", ErrUnsupported, uint8(k.Usage)))

		return false
	}

	return true
}

// ivSize returns the size of the IV or nonce for the key's protection,
// failing c if the cipher or mode is unknown or Argon2 is used without
// AEAD.
func (k *SecretKey) ivSize(c *cursor) int {

	if c.err != nil {
		return 0
	}

	if k.S2K.Type == S2KArgon2 && k.Usage != S2KUsageAEAD {
		c.fail(fmt.Errorf("%w: Argon2 S2K without AEAD", ErrMalformed))

		return 0
	}

	size := k.Cipher.BlockSize()
	if k.Usage == S2KUsageAEAD {
		size = k.AEAD.NonceSize()
	}

	if size == 0 {
		c.fail(fmt.Errorf("%w: cipher %s with AEAD mode %s", ErrUnsupported, k.Cipher, k.AEAD))
	}

	return size
}

// appendParams appends the S2K parameter fields that follow the usage
// octet, with the v6 specifier length when the key is v6.
func (k *SecretKey) appendParams(b []byte) ([]byte, error) {

	b = append(b, byte(k.Cipher))
	if k.Usage == S2KUsageAEAD {
		b = append(b, byte(k.AEAD))
	}

	spec, err := k.S2K.appendTo(nil)
	if err != nil {
		return nil, err
	}

	if k.Public.Version == version6 {
		n, err := narrow[uint8](len(spec), "S2K specifier")
		if err != nil {
			return nil, err
		}

		b = append(b, n)
	}

	b = append(b, spec...)

	return append(b, k.IV...), nil
}

// readSpecifier reads an S2K Specifier, preceded in a v6 key by its
// length, which must match.
func (k *SecretKey) readSpecifier(c *cursor) S2K {

	if k.Public.Version != version6 {
		return readS2K(c)
	}

	n := int(c.u8("S2K specifier length"))
	start := c.off
	s := readS2K(c)

	if c.err == nil && c.off-start != n {
		c.fail(fmt.Errorf("%w: S2K specifier length %d, specifier took %d", ErrMalformed, n, c.off-start))
	}

	return s
}
