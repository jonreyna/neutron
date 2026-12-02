package cryptomodeltest

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jonreyna/neutron/internal/drive/cryptomodel"
	"github.com/jonreyna/neutron/internal/pgp"
	"github.com/jonreyna/neutron/internal/pgp/armor"
	"github.com/jonreyna/neutron/internal/pgp/packet"
)

const (
	// driveKeyUserID matches Proton Drive's OpenPGP node key User ID.
	driveKeyUserID = "Drive key"
	// pkeskVersion3 is the legacy non-AEAD PKESK version.
	pkeskVersion3 = 3
	// pkeskVersion6 is the RFC 9580 AEAD PKESK version.
	pkeskVersion6 = 6
	// seipdVersion1 is the legacy CFB+MDC SEIPD version.
	seipdVersion1 = 1
	// seipdVersion2 is the RFC 9580 AEAD SEIPD version.
	seipdVersion2 = 2
	// keyVersion4 is the OpenPGP v4 key version Proton Drive requires.
	keyVersion4 = 4
	// fourMiB is Proton Drive's standard 4 MiB block size.
	fourMiB = 4 << 20
	// largeBlockCount is the 18,000-block (~75 GB) XAttr test size.
	largeBlockCount = 18000
	// sampleMaxFormat is the upper bound used in Quirk.Matches tests.
	sampleMaxFormat = 2
	// sampleOutsideFormat is a format version outside sampleMaxFormat.
	sampleOutsideFormat = 3
	// maxValidNameLen is the maximum valid UTF-8 byte length for a name.
	maxValidNameLen = 255
	// tooLongNameLen exceeds maxValidNameLen by one byte.
	tooLongNameLen = 256
)

// testIdentityAndQuirks checks ModelID, WriterFormatVersion, and Quirk
// matching.
func testIdentityAndQuirks(t *testing.T, impl cryptomodel.Interface) {

	t.Helper()

	if impl.ModelID() == "" {
		t.Fatal("ModelID() is empty")
	}

	if impl.WriterFormatVersion() < 1 {
		t.Fatalf("WriterFormatVersion() = %d, want >= 1", impl.WriterFormatVersion())
	}

	w := cryptomodel.WriterIdentity{
		Tool:   "neutron@0.1.0+test",
		Model:  impl.ModelID(),
		Format: impl.WriterFormatVersion(),
	}
	if quirks := cryptomodel.QuirksForWriter(w); len(quirks) != 0 {
		t.Fatalf("QuirksForWriter(%+v) = %v, want empty", w, quirks)
	}

	sample := cryptomodel.Quirk{
		BugID:     "crypto-9999",
		Model:     impl.ModelID(),
		MinFormat: 1,
		MaxFormat: sampleMaxFormat,
	}
	if !sample.Matches(w) {
		t.Fatalf("sample.Matches(%+v) = false, want true", w)
	}

	other := w
	other.Format = sampleOutsideFormat
	if sample.Matches(other) {
		t.Fatalf("sample.Matches(%+v) = true, want false", other)
	}
}

// testNodeKeysAndFlags checks failure-mode rows 1 and 7: v4 keys,
// iterated-and-salted S2K (never Argon2), AEAD only on file keys, non-AEAD
// passphrases, and round-trip DecryptNodeKey.
func testNodeKeysAndFlags(t *testing.T, impl cryptomodel.Interface) {

	t.Helper()

	fx := newThrowawayFixture(t)
	checkNodeKeyKind(t, impl, &fx, false)
	checkNodeKeyKind(t, impl, &fx, true)
}

// checkNodeKeyKind verifies generation, packet flags, S2K, and decryption
// for either a folder key or a file key.
func checkNodeKeyKind(t *testing.T, impl cryptomodel.Interface, fx *throwawayFixture, isFile bool) {

	t.Helper()

	gen, err := impl.GenerateNodeKey(&cryptomodel.NodeKeyParams{
		ParentKey:  fx.rootKey,
		SigningKey: fx.addressKey,
		File:       isFile,
	})
	if err != nil {
		t.Fatalf("GenerateNodeKey(file=%v): %v", isFile, err)
	}

	parsed := parseAndCheckNodeKey(t, gen.ArmoredKey)
	wantAEAD := isFile && impl.ModelID() == cryptomodel.CurrentModelID
	if got := cryptomodel.KeySupportsAEAD(parsed); got != wantAEAD {
		t.Fatalf("KeySupportsAEAD(file=%v) = %v, want %v", isFile, got, wantAEAD)
	}

	assertArmoredNonAEAD(t, gen.ArmoredPassphrase)
	assertNodeKeyRoundTrip(t, impl, fx, gen)
}

// parseAndCheckNodeKey parses armoredKey and verifies v4 key version and
// iterated-and-salted S2K (never Argon2).
func parseAndCheckNodeKey(t *testing.T, armoredKey string) *pgp.Key {

	t.Helper()

	parsed, err := pgp.ReadKey([]byte(armoredKey))
	if err != nil {
		t.Fatalf("pgp.ReadKey: %v", err)
	}

	if parsed.Primary.Public.Version != keyVersion4 {
		t.Fatalf("primary version = %d, want 4", parsed.Primary.Public.Version)
	}

	if parsed.Primary.Secret == nil || parsed.Primary.Secret.S2K.Type != packet.S2KIteratedSalted {
		t.Fatalf("primary S2K = %+v, want IteratedSalted", parsed.Primary.Secret)
	}

	return parsed
}

// assertNodeKeyRoundTrip checks DecryptNodeKey recovers gen's key and
// passphrase with a valid detached signature.
func assertNodeKeyRoundTrip(
	t *testing.T,
	impl cryptomodel.Interface,
	fx *throwawayFixture,
	gen *cryptomodel.GeneratedNodeKey,
) {

	t.Helper()

	dec, err := impl.DecryptNodeKey(&cryptomodel.DecryptNodeKeyInput{
		ArmoredKey:                 gen.ArmoredKey,
		ArmoredPassphrase:          gen.ArmoredPassphrase,
		ArmoredPassphraseSignature: gen.ArmoredPassphraseSignature,
		ParentKeys:                 fx.rootKR,
		VerifyKeys:                 fx.addressKR,
	})
	if err != nil {
		t.Fatalf("DecryptNodeKey: %v", err)
	}

	if dec.VerifyErr != nil {
		t.Fatalf("DecryptNodeKey VerifyErr = %v, want nil", dec.VerifyErr)
	}

	if dec.Passphrase != gen.Passphrase {
		t.Fatal("decrypted passphrase mismatch")
	}

	if !bytes.Equal(dec.Key.Fingerprint(), gen.Key.Fingerprint()) {
		t.Fatal("decrypted key fingerprint mismatch")
	}
}

// testContentKeysAndRevisions checks failure-mode rows 1 and 2: AEAD file
// keys emit v6 PKESK + v2 SEIPD, legacy file keys emit v3 PKESK + v1 SEIPD,
// and new revisions automatically match the file's existing session key.
func testContentKeysAndRevisions(t *testing.T, impl cryptomodel.Interface) {

	t.Helper()

	fx := newThrowawayFixture(t)
	aeadFileKey := generateTestFileKey(t, "aead-file-pass", true)
	legacyFileKey := generateTestFileKey(t, "legacy-file-pass", false)

	checkContentKeyFormat(t, impl, &fx, legacyFileKey, pkeskVersion3, seipdVersion1)
	checkContentKeyFormat(t, impl, &fx, aeadFileKey, pkeskVersionForModel(impl), seipdVersionForModel(impl))
}

// generateTestFileKey creates one throwaway file node key with AEAD set as
// requested.
func generateTestFileKey(t *testing.T, pass string, aead bool) *pgp.Key {

	t.Helper()

	now := time.Date(2026, time.December, 1, 12, 0, 0, 0, time.UTC)
	k, err := pgp.GenerateNodeKey(rand.Reader, &pgp.NodeKeyParams{
		UserID:     driveKeyUserID,
		Passphrase: []byte(pass),
		AEAD:       aead,
		Time:       now,
	})
	if err != nil {
		t.Fatalf("GenerateNodeKey(aead=%v): %v", aead, err)
	}

	return k
}

// checkContentKeyFormat verifies content key PKESK version, DecryptContentKey,
// and revision block SEIPD version for one file key.
func checkContentKeyFormat(
	t *testing.T,
	impl cryptomodel.Interface,
	fx *throwawayFixture,
	fileKey *pgp.Key,
	wantPKESK uint8,
	wantSEIPD uint8,
) {

	t.Helper()

	ck, err := impl.GenerateContentKey(fileKey)
	if err != nil {
		t.Fatalf("GenerateContentKey: %v", err)
	}

	assertSinglePKESKVersion(t, ck.Packet, wantPKESK)

	decCK, err := impl.DecryptContentKey(&cryptomodel.DecryptContentKeyInput{
		Base64Packet:     ck.Base64Packet,
		ArmoredSignature: ck.ArmoredSignature,
		NodeKey:          fileKey,
	})
	if err != nil || decCK.VerifyErr != nil {
		t.Fatalf("DecryptContentKey: err=%v verify=%v", err, decCK)
	}

	blk, err := impl.EncryptBlock(&cryptomodel.EncryptBlockInput{
		Plaintext:  []byte("revision content"),
		NodeKey:    fileKey,
		ContentKey: decCK.SessionKey,
		SigningKey: fx.addressKey,
	})
	if err != nil {
		t.Fatalf("EncryptBlock: %v", err)
	}

	assertBinarySEIPDVersion(t, blk.Ciphertext, wantSEIPD)
	assertArmoredNonAEAD(t, blk.EncSignature)
}

// assertSinglePKESKVersion parses raw and confirms it holds one PKESK of
// version wantVer.
func assertSinglePKESKVersion(t *testing.T, raw []byte, wantVer uint8) {

	t.Helper()

	pkts, err := packet.Parse(raw)
	if err != nil || len(pkts) != 1 {
		t.Fatalf("parse PKESK: len=%d err=%v", len(pkts), err)
	}

	pkesk, ok := pkts[0].(*packet.PKESK)
	if !ok || pkesk.Version != wantVer {
		t.Fatalf("PKESK = %v, want version %d", pkts[0], wantVer)
	}
}

// testNamesAndHashes checks failure-mode row 8: ValidateName rules,
// case-sensitive/unnormalized HMAC-SHA256 HashName, and non-AEAD
// EncryptName / DecryptName.
func testNamesAndHashes(t *testing.T, impl cryptomodel.Interface) {

	t.Helper()

	fx := newThrowawayFixture(t)
	hashKey := checkFolderHashKey(t, impl, &fx)

	checkValidNames(t, impl, &fx)
	checkInvalidNames(t)
	checkNameHashSensitivity(t, impl, hashKey)
}

// checkFolderHashKey verifies non-AEAD hash-key generation and decryption.
func checkFolderHashKey(t *testing.T, impl cryptomodel.Interface, fx *throwawayFixture) []byte {

	t.Helper()

	hk, err := impl.GenerateHashKey(fx.rootKey)
	if err != nil {
		t.Fatalf("GenerateHashKey: %v", err)
	}

	assertArmoredNonAEAD(t, hk.ArmoredHashKey)

	decHK, err := impl.DecryptHashKey(hk.ArmoredHashKey, fx.rootKey, fx.addressKR)
	if err != nil || decHK.VerifyErr != nil || !bytes.Equal(decHK.HashKey, hk.HashKey) {
		t.Fatalf("DecryptHashKey failed: err=%v verify=%v", err, decHK.VerifyErr)
	}

	return hk.HashKey
}

// checkValidNames checks valid filenames pass ValidateName and round-trip
// through EncryptName/DecryptName without AEAD.
func checkValidNames(t *testing.T, impl cryptomodel.Interface, fx *throwawayFixture) {

	t.Helper()

	validNames := []string{
		"hello.txt",
		`weird: * ? " < > | \ name.txt`,
		"café.txt",
		strings.Repeat("a", maxValidNameLen),
	}

	for _, name := range validNames {
		if err := cryptomodel.ValidateName(name); err != nil {
			t.Fatalf("ValidateName(%q) = %v, want nil", name, err)
		}

		enc, err := impl.EncryptName(&cryptomodel.EncryptNameInput{
			Name:       name,
			ParentKey:  fx.rootKey,
			SigningKey: fx.addressKey,
		})
		if err != nil {
			t.Fatalf("EncryptName(%q): %v", name, err)
		}

		assertArmoredNonAEAD(t, enc)

		dec, err := impl.DecryptName(&cryptomodel.DecryptNameInput{
			ArmoredName: enc,
			ParentKeys:  fx.rootKR,
			VerifyKeys:  fx.addressKR,
		})
		if err != nil || dec.Name != name || dec.VerifyErr != nil {
			t.Fatalf("DecryptName(%q) = (%+v, %v)", name, dec, err)
		}
	}
}

// checkInvalidNames verifies structural and Unicode hazard names fail with
// ErrInvalidName.
func checkInvalidNames(t *testing.T) {

	t.Helper()

	invalidNames := []string{
		"",
		".",
		"..",
		"a/b",
		"a\x00b",
		string([]byte{0xff, 0xfe}),
		strings.Repeat("a", tooLongNameLen),
		" leading",
		"trailing ",
		"trailing.",
		"ctrl\x07bell",
		"rlo\u202etxt",
		"zwsp\u200bname",
		"\ufeffbom",
		"nbsp\u00a0space",
	}

	for _, bad := range invalidNames {
		if err := cryptomodel.ValidateName(bad); !errors.Is(err, cryptomodel.ErrInvalidName) {
			t.Fatalf("ValidateName(%q) = %v, want ErrInvalidName", bad, err)
		}
	}
}

// checkNameHashSensitivity verifies HashName matches HMAC-SHA256 without
// lowercasing.
func checkNameHashSensitivity(t *testing.T, impl cryptomodel.Interface, hashKey []byte) {

	t.Helper()

	hUpper, err := impl.HashName("Report.PDF", hashKey)
	if err != nil {
		t.Fatalf("HashName(upper): %v", err)
	}

	hLower, err := impl.HashName("report.pdf", hashKey)
	if err != nil {
		t.Fatalf("HashName(lower): %v", err)
	}

	if hUpper == hLower {
		t.Fatal("HashName matched across case difference; must not lowercase")
	}

	mac := hmac.New(sha256.New, hashKey)
	mac.Write([]byte("Report.PDF"))
	if want := hex.EncodeToString(mac.Sum(nil)); hUpper != want {
		t.Fatalf("HashName = %s, want %s", hUpper, want)
	}
}

// pkeskVersionForModel returns the expected PKESK version for AEAD file
// keys under impl.
func pkeskVersionForModel(impl cryptomodel.Interface) uint8 {

	if impl.ModelID() == cryptomodel.LegacyModelID {
		return pkeskVersion3
	}

	return pkeskVersion6
}

// seipdVersionForModel returns the expected SEIPD version for AEAD file
// content under impl.
func seipdVersionForModel(impl cryptomodel.Interface) uint8 {

	if impl.ModelID() == cryptomodel.LegacyModelID {
		return seipdVersion1
	}

	return seipdVersion2
}

// assertArmoredNonAEAD parses an armored OpenPGP message and checks that
// its PKESK is v3 and its SEIPD is v1.
func assertArmoredNonAEAD(t *testing.T, armored string) {

	t.Helper()

	blk, err := armor.Decode([]byte(armored))
	if err != nil {
		t.Fatalf("armor.Decode: %v", err)
	}

	pkts, err := packet.Parse(blk.Data)
	if err != nil {
		t.Fatalf("packet.Parse: %v", err)
	}

	var gotPKESK, gotSEIPD uint8
	for _, p := range pkts {
		switch p := p.(type) {
		case *packet.PKESK:
			gotPKESK = p.Version
		case *packet.SEIPD:
			gotSEIPD = p.Version
		case *packet.PublicKey, *packet.SecretKey, *packet.Signature, *packet.OnePassSignature,
			*packet.Compressed, *packet.Literal, *packet.UserID, *packet.Marker, *packet.Padding, *packet.Opaque:
		default:
		}
	}

	if gotPKESK != pkeskVersion3 || gotSEIPD != seipdVersion1 {
		t.Fatalf("message versions = (PKESK v%d, SEIPD v%d), want (v3, v1)", gotPKESK, gotSEIPD)
	}
}

// assertBinarySEIPDVersion parses a binary block ciphertext and checks that
// it consists of a single SEIPD packet of version wantSEIPD.
func assertBinarySEIPDVersion(t *testing.T, ciphertext []byte, wantSEIPD uint8) {

	t.Helper()

	pkts, err := packet.Parse(ciphertext)
	if err != nil || len(pkts) != 1 {
		t.Fatalf("parse block packets: len=%d err=%v", len(pkts), err)
	}

	seipd, ok := pkts[0].(*packet.SEIPD)
	if !ok || seipd.Version != wantSEIPD {
		t.Fatalf("block SEIPD = %v, want version %d", pkts[0], wantSEIPD)
	}
}

// decodeBase64 decodes standard base64 in tests, failing on error.
func decodeBase64(t *testing.T, s string) []byte {

	t.Helper()

	raw, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		t.Fatalf("base64 decode: %v", err)
	}

	return raw
}
