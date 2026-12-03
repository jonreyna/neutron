package cryptomodel

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"time"
	"unicode/utf8"

	"github.com/jonreyna/neutron/internal/pgp"
	"github.com/jonreyna/neutron/internal/pgp/armor"
	"github.com/jonreyna/neutron/internal/pgp/packet"
)

// Model implements [Interface] for Proton Drive's current OpenPGP crypto
// format ("openpgp-v1.5", writer format version 1). It writes AEAD content
// for new files, keeps all metadata non-AEAD, and reads both AEAD and
// legacy formats. Model is safe for concurrent use.
type Model struct {
	// rand provides cryptographic randomness.
	rand io.Reader
	// now returns the UTC timestamp for key generation and signatures.
	now func() time.Time
	// legacyMode forces legacy v1 non-AEAD writes when true.
	legacyMode bool
}

const (
	// CurrentModelID identifies Proton Drive's AEAD-content OpenPGP model
	// (matching ProtonDriveApps/sdk "v1.5").
	CurrentModelID = "openpgp-v1.5"
	// LegacyModelID identifies Proton Drive's pre-AEAD OpenPGP model.
	LegacyModelID = "openpgp-v1"
	// CurrentWriterFormatVersion is bumped whenever Model's output bytes
	// change, even for harmless changes.
	// Version 2 locks node keys with S2K count 96, matching Proton's
	// clients, where version 1 used 224.
	CurrentWriterFormatVersion = 2
	// driveKeyUserID matches OpenPGP.js / ProtonDriveApps/sdk node keys.
	driveKeyUserID = "Drive key"
	// passphraseRandomBytes is the entropy length (32 bytes) before base64
	// encoding for node passphrases and folder hash keys.
	passphraseRandomBytes = 32
	// maxBlockEncryptAttempts allows one retry when trial decryption fails
	// (matching MAX_BLOCK_ENCRYPTION_RETRIES = 1 in ProtonDriveApps/sdk).
	maxBlockEncryptAttempts = 2
)

// errMissingInput reports a nil required parameter passed to a [Model]
// method.
var errMissingInput = errors.New("missing input")

// Compile-time check that *Model implements Interface.
var _ Interface = (*Model)(nil)

// New constructs a [Model] configured by cfg. A nil cfg uses production
// defaults ([crypto/rand.Reader], [time.Now], AEAD enabled for files).
func New(cfg *ModelConfig) *Model {

	var c ModelConfig
	if cfg != nil {
		c = *cfg
	}

	rnd := c.Rand
	if rnd == nil {
		rnd = rand.Reader
	}

	nowFn := c.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	return &Model{
		rand:       rnd,
		now:        nowFn,
		legacyMode: c.LegacyMode,
	}
}

// ModelID returns [CurrentModelID], or [LegacyModelID] when LegacyMode is
// enabled.
func (m *Model) ModelID() string {

	if m.legacyMode {
		return LegacyModelID
	}

	return CurrentModelID
}

// WriterFormatVersion returns [CurrentWriterFormatVersion].
func (*Model) WriterFormatVersion() int { return CurrentWriterFormatVersion }

// GenerateNodeKey generates a v4 Ed25519/Curve25519 node key locked with a
// random 32-byte base64 passphrase (iterated-and-salted S2K), encrypts the
// passphrase to params.ParentKey without AEAD, and signs it with
// params.SigningKey. File keys advertise AEAD unless LegacyMode is set;
// folder keys never advertise AEAD.
func (m *Model) GenerateNodeKey(params *NodeKeyParams) (*GeneratedNodeKey, error) {

	if params == nil || params.ParentKey == nil || params.SigningKey == nil {
		return nil, fmt.Errorf("%w: parent and signing keys are required", errMissingInput)
	}

	passphrase, err := m.randomBase64(passphraseRandomBytes)
	if err != nil {
		return nil, fmt.Errorf("generate node passphrase: %w", err)
	}

	now := m.timestamp()
	key, err := pgp.GenerateNodeKey(m.rand, &pgp.NodeKeyParams{
		UserID:     driveKeyUserID,
		Passphrase: []byte(passphrase),
		AEAD:       params.File && !m.legacyMode,
		Time:       now,
	})
	if err != nil {
		return nil, fmt.Errorf("generate node key: %w", err)
	}

	rawKey, err := key.Append(nil)
	if err != nil {
		return nil, fmt.Errorf("serialize node key: %w", err)
	}

	armoredKey, err := armorBlock(armor.TypePrivateKey, rawKey)
	if err != nil {
		return nil, fmt.Errorf("armor node key: %w", err)
	}

	encPass, err := m.EncryptNodePassphrase(&EncryptPassphraseInput{
		Passphrase: passphrase,
		ParentKey:  params.ParentKey,
		SigningKey: params.SigningKey,
	})
	if err != nil {
		return nil, err
	}

	return &GeneratedNodeKey{
		ArmoredKey:                 armoredKey,
		ArmoredPassphrase:          encPass.ArmoredPassphrase,
		ArmoredPassphraseSignature: encPass.ArmoredPassphraseSignature,
		Passphrase:                 passphrase,
		Key:                        key,
		PassphraseSessionKey:       encPass.SessionKey,
	}, nil
}

// EncryptNodePassphrase encrypts in.Passphrase to in.ParentKey without AEAD
// and creates a detached binary signature with in.SigningKey.
func (m *Model) EncryptNodePassphrase(in *EncryptPassphraseInput) (*EncryptedPassphrase, error) {

	if in == nil || in.ParentKey == nil || in.SigningKey == nil || in.Passphrase == "" {
		return nil, fmt.Errorf("%w: passphrase, parent key, and signing key are required", errMissingInput)
	}

	sk, err := m.nonAEADSessionKey(in.SessionKey)
	if err != nil {
		return nil, fmt.Errorf("prepare passphrase session key: %w", err)
	}

	now := m.timestamp()
	plain := []byte(in.Passphrase)
	defer clear(plain)

	rawMsg, err := pgp.Encrypt(m.rand, plain, &pgp.Encryption{
		Recipients: []*pgp.Key{in.ParentKey.Public()},
		SessionKey: sk,
		Time:       now,
	})
	if err != nil {
		return nil, fmt.Errorf("encrypt node passphrase: %w", err)
	}

	armoredPass, err := armorBlock(armor.TypeMessage, rawMsg)
	if err != nil {
		return nil, fmt.Errorf("armor node passphrase: %w", err)
	}

	rawSig, err := pgp.SignDetached(in.SigningKey, plain, packet.SignatureBinary, now)
	if err != nil {
		return nil, fmt.Errorf("sign node passphrase: %w", err)
	}

	armoredSig, err := armorBlock(armor.TypeSignature, rawSig)
	if err != nil {
		return nil, fmt.Errorf("armor node passphrase signature: %w", err)
	}

	return &EncryptedPassphrase{
		ArmoredPassphrase:          armoredPass,
		ArmoredPassphraseSignature: armoredSig,
		SessionKey:                 sk,
	}, nil
}

// DecryptNodeKey decrypts the node passphrase with in.ParentKeys, verifies
// the optional detached passphrase signature best-effort against
// in.VerifyKeys, and unlocks in.ArmoredKey.
func (*Model) DecryptNodeKey(in *DecryptNodeKeyInput) (*DecryptedNodeKey, error) {

	if in == nil || in.ParentKeys == nil {
		return nil, fmt.Errorf("%w: parent keyring is required", errMissingInput)
	}

	msg, err := pgp.Decrypt([]byte(in.ArmoredPassphrase), &pgp.Decryption{Keys: in.ParentKeys})
	if err != nil {
		return nil, fmt.Errorf("decrypt node passphrase: %w", err)
	}

	defer clear(msg.Literal.Data)

	if !utf8.Valid(msg.Literal.Data) {
		return nil, fmt.Errorf("%w: node passphrase is not valid UTF-8", pgp.ErrMalformed)
	}

	var verifyErr error
	if in.ArmoredPassphraseSignature == "" {
		verifyErr = pgp.ErrUnsigned
	} else if in.VerifyKeys != nil {
		verifyErr = pgp.VerifyDetached(in.VerifyKeys, msg.Literal.Data, []byte(in.ArmoredPassphraseSignature))
	}

	locked, err := pgp.ReadKey([]byte(in.ArmoredKey))
	if err != nil {
		return nil, fmt.Errorf("read node key: %w", err)
	}

	unlocked, err := locked.Unlock(msg.Literal.Data)
	if err != nil {
		return nil, fmt.Errorf("unlock node key: %w", err)
	}

	return &DecryptedNodeKey{
		Key:                  unlocked,
		Passphrase:           string(msg.Literal.Data),
		PassphraseSessionKey: msg.SessionKey,
		VerifyErr:            verifyErr,
	}, nil
}

// EncryptName validates in.Name with [ValidateName], encrypts it without
// AEAD to in.ParentKey (or using in.SessionKey), inline-signs it with
// in.SigningKey, and returns the armored PGP MESSAGE.
func (m *Model) EncryptName(in *EncryptNameInput) (string, error) {

	if in == nil || in.SigningKey == nil || (in.ParentKey == nil && in.SessionKey == nil) {
		return "", fmt.Errorf("%w: signing key and parent or session key are required", errMissingInput)
	}

	if err := ValidateName(in.Name); err != nil {
		return "", err
	}

	var recipients []*pgp.Key
	if in.ParentKey != nil {
		recipients = []*pgp.Key{in.ParentKey.Public()}
	}

	var sk *pgp.SessionKey
	if in.SessionKey != nil {
		sk = stripAEAD(in.SessionKey)
	}

	raw, err := pgp.Encrypt(m.rand, []byte(in.Name), &pgp.Encryption{
		Recipients: recipients,
		SessionKey: sk,
		Signer:     in.SigningKey,
		Time:       m.timestamp(),
	})
	if err != nil {
		return "", fmt.Errorf("encrypt node name: %w", err)
	}

	return armorBlock(armor.TypeMessage, raw)
}

// DecryptName decrypts in.ArmoredName with in.ParentKeys, validates UTF-8,
// and reports best-effort inline signature verification in VerifyErr.
func (*Model) DecryptName(in *DecryptNameInput) (DecryptedName, error) {

	if in == nil || in.ParentKeys == nil {
		return DecryptedName{}, fmt.Errorf("%w: parent keyring is required", errMissingInput)
	}

	msg, err := pgp.Decrypt([]byte(in.ArmoredName), &pgp.Decryption{
		Keys:      in.ParentKeys,
		Verifiers: in.VerifyKeys,
	})
	if err != nil {
		return DecryptedName{}, fmt.Errorf("decrypt node name: %w", err)
	}

	if !utf8.Valid(msg.Literal.Data) {
		return DecryptedName{}, fmt.Errorf("%w: node name is not valid UTF-8", pgp.ErrMalformed)
	}

	return DecryptedName{
		Name:       string(msg.Literal.Data),
		SessionKey: msg.SessionKey,
		VerifyErr:  msg.Verification,
	}, nil
}

// HashName computes lowercase hex HMAC-SHA256(parentHashKey, utf8(name))
// without lowercasing or normalizing name.
func (*Model) HashName(name string, parentHashKey []byte) (string, error) {

	if name == "" {
		return "", fmt.Errorf("%w: empty name", ErrInvalidName)
	}

	if len(parentHashKey) == 0 {
		return "", fmt.Errorf("%w: empty parent hash key", ErrInvalidHashKey)
	}

	mac := hmac.New(sha256.New, parentHashKey)
	mac.Write([]byte(name))

	return hex.EncodeToString(mac.Sum(nil)), nil
}

// GenerateHashKey creates a random 32-byte base64 HMAC key encrypted and
// inline-signed to folderKey without AEAD.
func (m *Model) GenerateHashKey(folderKey *pgp.Key) (*GeneratedHashKey, error) {

	if folderKey == nil {
		return nil, fmt.Errorf("%w: folder key is required", errMissingInput)
	}

	pass, err := m.randomBase64(passphraseRandomBytes)
	if err != nil {
		return nil, fmt.Errorf("generate hash key: %w", err)
	}

	hashKey := []byte(pass)
	raw, err := pgp.Encrypt(m.rand, hashKey, &pgp.Encryption{
		Recipients: []*pgp.Key{folderKey.Public()},
		Signer:     folderKey,
		Time:       m.timestamp(),
	})
	if err != nil {
		return nil, fmt.Errorf("encrypt hash key: %w", err)
	}

	armored, err := armorBlock(armor.TypeMessage, raw)
	if err != nil {
		return nil, fmt.Errorf("armor hash key: %w", err)
	}

	return &GeneratedHashKey{
		ArmoredHashKey: armored,
		HashKey:        hashKey,
	}, nil
}

// DecryptHashKey decrypts armoredHashKey with folderKey and checks its
// inline signature against folderKey and extraVerifyKeys (handling root
// folders and older mobile clients signed by an address key).
func (*Model) DecryptHashKey(
	armoredHashKey string,
	folderKey *pgp.Key,
	extraVerifyKeys *pgp.Keyring,
) (DecryptedHashKey, error) {

	if folderKey == nil {
		return DecryptedHashKey{}, fmt.Errorf("%w: folder key is required", errMissingInput)
	}

	verifyKR := combineKeyrings(folderKey, extraVerifyKeys)
	msg, err := pgp.Decrypt([]byte(armoredHashKey), &pgp.Decryption{
		Keys:      &pgp.Keyring{Keys: []*pgp.Key{folderKey}},
		Verifiers: verifyKR,
	})
	if err != nil {
		return DecryptedHashKey{}, fmt.Errorf("decrypt hash key: %w", err)
	}

	return DecryptedHashKey{
		HashKey:   msg.Literal.Data,
		VerifyErr: msg.Verification,
	}, nil
}

// GenerateContentKey generates a fresh file content session key (AEAD GCM
// if fileKey advertises SEIPDv2 and LegacyMode is false, else legacy CFB),
// encrypts it to fileKey as a PKESK packet (v6 for AEAD, v3 for legacy),
// and signs the raw session key bytes with fileKey.
func (m *Model) GenerateContentKey(fileKey *pgp.Key) (*GeneratedContentKey, error) {

	if fileKey == nil {
		return nil, fmt.Errorf("%w: file key is required", errMissingInput)
	}

	var mode packet.AEADAlgorithm
	if KeySupportsAEAD(fileKey) && !m.legacyMode {
		mode = packet.AEADGCM
	}

	sk, err := pgp.GenerateSessionKey(m.rand, packet.CipherAES256, mode)
	if err != nil {
		return nil, fmt.Errorf("generate content session key: %w", err)
	}

	now := m.timestamp()
	pkt, err := pgp.EncryptSessionKey(m.rand, sk, fileKey.Public(), now)
	if err != nil {
		return nil, fmt.Errorf("encrypt content session key: %w", err)
	}

	rawSig, err := pgp.SignDetached(fileKey, sk.Key, packet.SignatureBinary, now)
	if err != nil {
		return nil, fmt.Errorf("sign content session key: %w", err)
	}

	armoredSig, err := armorBlock(armor.TypeSignature, rawSig)
	if err != nil {
		return nil, fmt.Errorf("armor content session key signature: %w", err)
	}

	return &GeneratedContentKey{
		SessionKey:       sk,
		Packet:           pkt,
		Base64Packet:     base64.StdEncoding.EncodeToString(pkt),
		ArmoredSignature: armoredSig,
	}, nil
}

// DecryptContentKey decodes in.Base64Packet, unwraps the session key with
// in.NodeKey (preserving v6 AEAD vs v3 legacy format), and optionally
// verifies in.ArmoredSignature over SessionKey.Key.
func (*Model) DecryptContentKey(in *DecryptContentKeyInput) (*DecryptedContentKey, error) {

	if in == nil || in.NodeKey == nil {
		return nil, fmt.Errorf("%w: node key is required", errMissingInput)
	}

	rawPkt, err := base64.StdEncoding.DecodeString(in.Base64Packet)
	if err != nil {
		return nil, fmt.Errorf("decode content key packet: %w", err)
	}

	sk, err := pgp.DecryptSessionKey(&pgp.Keyring{Keys: []*pgp.Key{in.NodeKey}}, rawPkt)
	if err != nil {
		return nil, fmt.Errorf("decrypt content key packet: %w", err)
	}

	var verifyErr error
	if in.ArmoredSignature != "" {
		verifyKR := combineKeyrings(in.NodeKey, in.VerifyKeys)
		verifyErr = pgp.VerifyDetached(verifyKR, sk.Key, []byte(in.ArmoredSignature))
	}

	return &DecryptedContentKey{
		SessionKey: sk,
		VerifyErr:  verifyErr,
	}, nil
}

// timestamp returns the current UTC time truncated to whole seconds.
func (m *Model) timestamp() time.Time { return m.now().UTC().Truncate(time.Second) }

// randomBase64 draws n random bytes from m.rand and returns their standard
// base64 encoding.
func (m *Model) randomBase64(n int) (string, error) {

	buf := make([]byte, n)
	defer clear(buf)

	if _, err := io.ReadFull(m.rand, buf); err != nil {
		return "", fmt.Errorf("read random bytes: %w", err)
	}

	return base64.StdEncoding.EncodeToString(buf), nil
}

// nonAEADSessionKey returns a non-AEAD copy of sk when non-nil, or
// generates a fresh non-AEAD AES-256 session key from m.rand.
func (m *Model) nonAEADSessionKey(sk *pgp.SessionKey) (*pgp.SessionKey, error) {

	if sk != nil {
		return stripAEAD(sk), nil
	}

	fresh, err := pgp.GenerateSessionKey(m.rand, packet.CipherAES256, 0)
	if err != nil {
		return nil, fmt.Errorf("generate non-AEAD session key: %w", err)
	}

	return fresh, nil
}

// stripAEAD returns a copy of sk with AEAD cleared so metadata and block
// signatures always serialize as v3 PKESK + v1 SEIPD.
func stripAEAD(sk *pgp.SessionKey) *pgp.SessionKey {

	keyCopy := make([]byte, len(sk.Key))
	copy(keyCopy, sk.Key)

	return &pgp.SessionKey{
		Cipher: sk.Cipher,
		AEAD:   0,
		Key:    keyCopy,
	}
}

// armorBlock encodes raw OpenPGP packets into an ASCII-armored string with
// a CRC24 checksum.
func armorBlock(blockType string, data []byte) (string, error) {

	out, err := armor.Encode(&armor.Block{
		Type:     blockType,
		Data:     data,
		Checksum: true,
	})
	if err != nil {
		return "", fmt.Errorf("encode %s armor: %w", blockType, err)
	}

	return string(out), nil
}

// combineKeyrings returns a new Keyring containing primary followed by any
// keys in extra.
func combineKeyrings(primary *pgp.Key, extra *pgp.Keyring) *pgp.Keyring {

	extraLen := 0
	if extra != nil {
		extraLen = len(extra.Keys)
	}

	keys := make([]*pgp.Key, 0, 1+extraLen)
	if primary != nil {
		keys = append(keys, primary)
	}

	if extra != nil {
		keys = append(keys, extra.Keys...)
	}

	return &pgp.Keyring{Keys: keys}
}
