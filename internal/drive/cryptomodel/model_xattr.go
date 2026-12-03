package cryptomodel

import (
	"fmt"

	"github.com/jonreyna/neutron/internal/pgp"
	"github.com/jonreyna/neutron/internal/pgp/armor"
	"github.com/jonreyna/neutron/internal/pgp/packet"
)

// EncryptXAttr encodes in.XAttr as JSON, compresses it with ZLIB, encrypts
// it without AEAD to in.NodeKey with an inline binary signature by
// in.SigningKey, armors it as a PGP MESSAGE, and verifies its length is at
// most [MaxXAttrChars] (65,535 characters).
func (m *Model) EncryptXAttr(in *EncryptXAttrInput) (string, error) {

	if in == nil || in.XAttr == nil || in.NodeKey == nil || in.SigningKey == nil {
		return "", fmt.Errorf("%w: xattr, node key, and signing key are required", errMissingInput)
	}

	rawJSON, err := EncodeXAttr(in.XAttr)
	if err != nil {
		return "", err
	}

	raw, err := pgp.Encrypt(m.rand, rawJSON, &pgp.Encryption{
		Recipients:  []*pgp.Key{in.NodeKey.Public()},
		Signer:      in.SigningKey,
		Compression: packet.CompressionZLIB,
		Time:        m.timestamp(),
	})
	if err != nil {
		return "", fmt.Errorf("encrypt xattr: %w", err)
	}

	armored, err := armorBlock(armor.TypeMessage, raw)
	if err != nil {
		return "", fmt.Errorf("armor xattr: %w", err)
	}

	if len(armored) > MaxXAttrChars {
		return "", fmt.Errorf("%w: %d chars exceeds %d limit", ErrXAttrTooLarge, len(armored), MaxXAttrChars)
	}

	return armored, nil
}

// DecryptXAttr decrypts and decompresses in.ArmoredXAttr with in.NodeKey,
// verifies its inline signature best-effort against in.VerifyKeys, and
// decodes the JSON payload into [XAttr].
func (*Model) DecryptXAttr(in *DecryptXAttrInput) (*DecryptedXAttr, error) {

	if in == nil || in.NodeKey == nil {
		return nil, fmt.Errorf("%w: node key is required", errMissingInput)
	}

	msg, err := pgp.Decrypt([]byte(in.ArmoredXAttr), &pgp.Decryption{
		Keys:      &pgp.Keyring{Keys: []*pgp.Key{in.NodeKey}},
		Verifiers: in.VerifyKeys,
	})
	if err != nil {
		return nil, fmt.Errorf("decrypt xattr: %w", err)
	}

	if in.RequireCompressed && msg.Compression == packet.CompressionUncompressed {
		return nil, ErrUncompressedXAttr
	}

	parsed, err := DecodeXAttr(msg.Literal.Data)
	if err != nil {
		return nil, err
	}

	if in.SortLegacyBlockSizes {
		SortLegacyBlockSizes(&parsed)
	}

	return &DecryptedXAttr{
		XAttr:     parsed,
		RawJSON:   msg.Literal.Data,
		VerifyErr: msg.Verification,
	}, nil
}
