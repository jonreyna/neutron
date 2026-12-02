package cryptomodeltest

import (
	"bytes"
	"crypto/sha1" //nolint:gosec // G505: Proton Drive XAttr.Common.Digests.SHA1 requires SHA-1
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"testing"

	"github.com/jonreyna/neutron/internal/drive/cryptomodel"
	"github.com/jonreyna/neutron/internal/pgp"
	"github.com/jonreyna/neutron/internal/vectortest"
)

// testGoldenVectors runs every captured proton-golden vector in
// testdata/vectors/ whose optional Expected.Model tag matches impl.
func testGoldenVectors(t *testing.T, impl cryptomodel.Interface) {

	t.Helper()

	for _, vec := range vectortest.LoadOptional(t, "proton-golden") {
		t.Run(vec.ID, func(t *testing.T) {

			t.Parallel()
			VerifyGoldenVector(t, impl, &vec)
		})
	}
}

// VerifyGoldenVector decrypts and verifies one captured Proton Drive file
// vector byte for byte using impl, checking packet versions, name hash,
// XAttr, block hashes, manifest signature, and plaintext SHA-1.
func VerifyGoldenVector(t *testing.T, impl cryptomodel.Interface, vec *vectortest.Vector) {

	t.Helper()

	var in cryptomodel.GoldenFileInputs
	var want cryptomodel.GoldenFileExpected
	vec.Decode(t, &in, &want)

	if want.Model != "" && want.Model != impl.ModelID() {
		return
	}

	parentKey := unlockGoldenKey(t, in.ParentKeyArmored, in.ParentPassphrase)
	parentKR := &pgp.Keyring{Keys: []*pgp.Key{parentKey}}
	signerKR, err := pgp.ReadKeyring([]byte(in.SignerPublicKeyArmored))
	if err != nil {
		t.Fatalf("ReadKeyring(signer): %v", err)
	}

	decNode, err := impl.DecryptNodeKey(&cryptomodel.DecryptNodeKeyInput{
		ArmoredKey:                 in.NodeKeyArmored,
		ArmoredPassphrase:          in.NodePassphraseArmored,
		ArmoredPassphraseSignature: in.NodePassphraseSignatureArmored,
		ParentKeys:                 parentKR,
		VerifyKeys:                 signerKR,
	})
	if err != nil {
		t.Fatalf("DecryptNodeKey: %v", err)
	}

	if gotAEAD := cryptomodel.KeySupportsAEAD(decNode.Key); gotAEAD != want.NodeKeySupportsAEAD {
		t.Fatalf("KeySupportsAEAD = %v, want %v", gotAEAD, want.NodeKeySupportsAEAD)
	}

	verifyGoldenNameAndHash(t, impl, &in, &want, parentKR, signerKR)
	verifyGoldenContent(t, impl, &in, &want, decNode.Key, signerKR)
}

// unlockGoldenKey parses and unlocks a throwaway armored private key.
func unlockGoldenKey(t *testing.T, armored, passphrase string) *pgp.Key {

	t.Helper()

	locked, err := pgp.ReadKey([]byte(armored))
	if err != nil {
		t.Fatalf("ReadKey(parent): %v", err)
	}

	unlocked, err := locked.Unlock([]byte(passphrase))
	if err != nil {
		t.Fatalf("Unlock(parent): %v", err)
	}

	return unlocked
}

// verifyGoldenNameAndHash checks decrypted name and HMAC-SHA256 hash.
func verifyGoldenNameAndHash(
	t *testing.T,
	impl cryptomodel.Interface,
	in *cryptomodel.GoldenFileInputs,
	want *cryptomodel.GoldenFileExpected,
	parentKR, signerKR *pgp.Keyring,
) {

	t.Helper()

	decName, err := impl.DecryptName(&cryptomodel.DecryptNameInput{
		ArmoredName: in.NameArmored,
		ParentKeys:  parentKR,
		VerifyKeys:  signerKR,
	})
	if err != nil {
		t.Fatalf("DecryptName: %v", err)
	}

	if decName.Name != want.Name {
		t.Fatalf("name = %q, want %q", decName.Name, want.Name)
	}

	parentHashKey := decodeBase64(t, in.ParentHashKeyBase64)
	gotHash, err := impl.HashName(decName.Name, parentHashKey)
	if err != nil {
		t.Fatalf("HashName: %v", err)
	}

	if gotHash != in.NameHash {
		t.Fatalf("HashName = %s, want %s", gotHash, in.NameHash)
	}
}

// verifyGoldenContent checks content key packet version, XAttr, blocks,
// manifest signature, and plaintext SHA-1.
func verifyGoldenContent(
	t *testing.T,
	impl cryptomodel.Interface,
	in *cryptomodel.GoldenFileInputs,
	want *cryptomodel.GoldenFileExpected,
	fileKey *pgp.Key,
	signerKR *pgp.Keyring,
) {

	t.Helper()

	assertSinglePKESKVersion(t, decodeBase64(t, in.ContentKeyPacketBase64), want.ContentKeyPKESKVersion)

	decCK, err := impl.DecryptContentKey(&cryptomodel.DecryptContentKeyInput{
		Base64Packet:     in.ContentKeyPacketBase64,
		ArmoredSignature: in.ContentKeyPacketSignatureArmored,
		NodeKey:          fileKey,
		VerifyKeys:       signerKR,
	})
	if err != nil {
		t.Fatalf("DecryptContentKey: %v", err)
	}

	verifyGoldenXAttr(t, impl, in.XAttrArmored, want.Size, fileKey, signerKR)
	plain, digests := decryptGoldenBlocks(t, impl, in.Blocks, want.BlockSEIPDVersion, decCK.SessionKey)

	if err := impl.VerifyManifest(digests, in.ManifestSignatureArmored, signerKR); err != nil {
		t.Fatalf("VerifyManifest: %v", err)
	}

	if int64(len(plain)) != want.Size {
		t.Fatalf("plaintext size = %d, want %d", len(plain), want.Size)
	}

	//nolint:gosec // G401: Proton Drive XAttr.Common.Digests.SHA1 requires SHA-1
	gotSHA1 := sha1.Sum(plain)
	if gotHex := hex.EncodeToString(gotSHA1[:]); gotHex != want.SHA1 {
		t.Fatalf("plaintext SHA-1 = %s, want %s", gotHex, want.SHA1)
	}
}

// verifyGoldenXAttr decrypts and checks the optional XAttr size claim.
func verifyGoldenXAttr(
	t *testing.T,
	impl cryptomodel.Interface,
	armoredXAttr string,
	wantSize int64,
	fileKey *pgp.Key,
	signerKR *pgp.Keyring,
) {

	t.Helper()

	if armoredXAttr == "" {
		return
	}

	decXAttr, err := impl.DecryptXAttr(&cryptomodel.DecryptXAttrInput{
		ArmoredXAttr: armoredXAttr,
		NodeKey:      fileKey,
		VerifyKeys:   signerKR,
	})
	if err != nil {
		t.Fatalf("DecryptXAttr: %v", err)
	}

	if decXAttr.XAttr.HasSize && decXAttr.XAttr.Size != wantSize {
		t.Fatalf("XAttr.Size = %d, want %d", decXAttr.XAttr.Size, wantSize)
	}
}

// decryptGoldenBlocks verifies SEIPD versions and SHA-256 block hashes,
// returning the concatenated plaintext and ordered raw digests.
func decryptGoldenBlocks(
	t *testing.T,
	impl cryptomodel.Interface,
	blocks []cryptomodel.GoldenBlock,
	wantSEIPD uint8,
	contentKey *pgp.SessionKey,
) ([]byte, [][]byte) {

	t.Helper()

	digests := make([][]byte, 0, len(blocks))
	var plainBuf bytes.Buffer

	for _, blk := range blocks {
		ct := decodeBase64(t, blk.CiphertextBase64)
		if wantSEIPD != 0 {
			assertBinarySEIPDVersion(t, ct, wantSEIPD)
		}

		sum := sha256.Sum256(ct)
		if gotB64 := base64.StdEncoding.EncodeToString(sum[:]); gotB64 != blk.HashBase64 {
			t.Fatalf("block %d hash = %s, want %s", blk.Index, gotB64, blk.HashBase64)
		}

		plain, err := impl.DecryptBlock(ct, contentKey)
		if err != nil {
			t.Fatalf("DecryptBlock(%d): %v", blk.Index, err)
		}

		plainBuf.Write(plain)
		digests = append(digests, sum[:])
	}

	return plainBuf.Bytes(), digests
}
