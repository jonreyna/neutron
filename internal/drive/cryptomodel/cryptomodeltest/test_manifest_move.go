package cryptomodeltest

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"testing"

	"github.com/jonreyna/neutron/internal/drive/cryptomodel"
	"github.com/jonreyna/neutron/internal/pgp"
)

// renamedFileName is the destination filename used in move/rename tests.
const renamedFileName = "renamed.txt"

// testManifest checks failure-mode rows 6 and 10: empty-file manifest
// signatures, ordered multi-block manifest signatures, and rejection of
// reversed digests or bad digest lengths.
func testManifest(t *testing.T, impl cryptomodel.Interface) {

	t.Helper()

	fx := newThrowawayFixture(t)

	emptySig, err := impl.SignManifest(nil, fx.addressKey)
	if err != nil {
		t.Fatalf("SignManifest(empty): %v", err)
	}

	if verr := impl.VerifyManifest(nil, emptySig, fx.addressKR); verr != nil {
		t.Fatalf("VerifyManifest(empty): %v", verr)
	}

	d1 := sha256.Sum256([]byte("block-1"))
	d2 := sha256.Sum256([]byte("block-2"))
	ordered := [][]byte{d1[:], d2[:]}
	reversed := [][]byte{d2[:], d1[:]}

	sig, err := impl.SignManifest(ordered, fx.addressKey)
	if err != nil {
		t.Fatalf("SignManifest(ordered): %v", err)
	}

	if verr := impl.VerifyManifest(ordered, sig, fx.addressKR); verr != nil {
		t.Fatalf("VerifyManifest(ordered): %v", verr)
	}

	if verr := impl.VerifyManifest(reversed, sig, fx.addressKR); !errors.Is(verr, pgp.ErrBadSignature) {
		t.Fatalf("VerifyManifest(reversed) = %v, want pgp.ErrBadSignature", verr)
	}

	_, shortErr := impl.SignManifest([][]byte{[]byte("too-short")}, fx.addressKey)
	if !errors.Is(shortErr, cryptomodel.ErrInvalidDigest) {
		t.Fatalf("SignManifest(short digest) = %v, want ErrInvalidDigest", shortErr)
	}
}

// testFreshness checks failure-mode rows 3 and 4: repeated key, hash-key,
// content-key, and block encryptions produce distinct random keys and
// salts/ciphertexts.
func testFreshness(t *testing.T, impl cryptomodel.Interface) {

	t.Helper()

	fx := newThrowawayFixture(t)
	fileNode, ck1 := newFileKeyAndContentKey(t, impl, fx)

	ck2, err := impl.GenerateContentKey(fileNode.Key)
	if err != nil {
		t.Fatalf("second GenerateContentKey: %v", err)
	}

	if bytes.Equal(ck1.SessionKey.Key, ck2.SessionKey.Key) {
		t.Fatal("two GenerateContentKey calls reused the same session key")
	}

	hk1, err := impl.GenerateHashKey(fx.rootKey)
	if err != nil {
		t.Fatalf("first GenerateHashKey: %v", err)
	}

	hk2, err := impl.GenerateHashKey(fx.rootKey)
	if err != nil {
		t.Fatalf("second GenerateHashKey: %v", err)
	}

	if bytes.Equal(hk1.HashKey, hk2.HashKey) {
		t.Fatal("two GenerateHashKey calls reused the same hash key")
	}

	checkBlockFreshness(t, impl, &fx, fileNode.Key, ck1.SessionKey)
}

// checkBlockFreshness encrypts identical plaintext twice and confirms the
// ciphertexts differ (distinct random salts/IVs).
func checkBlockFreshness(
	t *testing.T,
	impl cryptomodel.Interface,
	fx *throwawayFixture,
	fileKey *pgp.Key,
	contentKey *pgp.SessionKey,
) {

	t.Helper()

	plain := []byte("identical plaintext block")
	b1, err := impl.EncryptBlock(&cryptomodel.EncryptBlockInput{
		Plaintext:  plain,
		NodeKey:    fileKey,
		ContentKey: contentKey,
		SigningKey: fx.addressKey,
	})
	if err != nil {
		t.Fatalf("first EncryptBlock: %v", err)
	}

	b2, err := impl.EncryptBlock(&cryptomodel.EncryptBlockInput{
		Plaintext:  plain,
		NodeKey:    fileKey,
		ContentKey: contentKey,
		SigningKey: fx.addressKey,
	})
	if err != nil {
		t.Fatalf("second EncryptBlock: %v", err)
	}

	if bytes.Equal(b1.Ciphertext, b2.Ciphertext) {
		t.Fatal("two EncryptBlock calls produced identical ciphertext (reused salt/IV)")
	}
}

// testMoveAndRename checks failure-mode row 18: moving a node to a new
// parent folder re-encrypts its name and node passphrase to the new parent
// and computes the name hash with the new parent's hash key.
func testMoveAndRename(t *testing.T, impl cryptomodel.Interface) {

	t.Helper()

	fx := newThrowawayFixture(t)
	folderA, hashKeyA := newTestFolder(t, impl, &fx)
	folderB, hashKeyB := newTestFolder(t, impl, &fx)

	fileNode, err := impl.GenerateNodeKey(&cryptomodel.NodeKeyParams{
		ParentKey:  folderA.Key,
		SigningKey: fx.addressKey,
		File:       true,
	})
	if err != nil {
		t.Fatalf("GenerateNodeKey(file): %v", err)
	}

	movedName, err := impl.EncryptName(&cryptomodel.EncryptNameInput{
		Name:       renamedFileName,
		ParentKey:  folderB.Key,
		SigningKey: fx.addressKey,
	})
	if err != nil {
		t.Fatalf("EncryptName(moved): %v", err)
	}

	checkMovedNameHashes(t, impl, hashKeyA, hashKeyB)

	reencPass, err := impl.EncryptNodePassphrase(&cryptomodel.EncryptPassphraseInput{
		Passphrase: fileNode.Passphrase,
		SessionKey: fileNode.PassphraseSessionKey,
		ParentKey:  folderB.Key,
		SigningKey: fx.addressKey,
	})
	if err != nil {
		t.Fatalf("EncryptNodePassphrase(moved): %v", err)
	}

	verifyMovedNodeKeys(t, impl, &fx, folderA.Key, folderB.Key, fileNode, movedName, reencPass)
}

// newTestFolder generates a folder node key and hash key under fx.rootKey.
func newTestFolder(
	t *testing.T,
	impl cryptomodel.Interface,
	fx *throwawayFixture,
) (*cryptomodel.GeneratedNodeKey, []byte) {

	t.Helper()

	folder, err := impl.GenerateNodeKey(&cryptomodel.NodeKeyParams{
		ParentKey:  fx.rootKey,
		SigningKey: fx.addressKey,
		File:       false,
	})
	if err != nil {
		t.Fatalf("GenerateNodeKey(folder): %v", err)
	}

	hk, err := impl.GenerateHashKey(folder.Key)
	if err != nil {
		t.Fatalf("GenerateHashKey(folder): %v", err)
	}

	return folder, hk.HashKey
}

// checkMovedNameHashes verifies the moved filename produces distinct hashes
// under the old and new parent hash keys.
func checkMovedNameHashes(t *testing.T, impl cryptomodel.Interface, hashKeyA, hashKeyB []byte) {

	t.Helper()

	hashA, err := impl.HashName(renamedFileName, hashKeyA)
	if err != nil {
		t.Fatalf("HashName(A): %v", err)
	}

	hashB, err := impl.HashName(renamedFileName, hashKeyB)
	if err != nil {
		t.Fatalf("HashName(B): %v", err)
	}

	if hashA == hashB {
		t.Fatal("moved file hash matched old parent hash")
	}
}

// verifyMovedNodeKeys confirms folderB decrypts the moved node while
// folderA can no longer decrypt it.
func verifyMovedNodeKeys(
	t *testing.T,
	impl cryptomodel.Interface,
	fx *throwawayFixture,
	folderAKey *pgp.Key,
	folderBKey *pgp.Key,
	fileNode *cryptomodel.GeneratedNodeKey,
	movedName string,
	reencPass *cryptomodel.EncryptedPassphrase,
) {

	t.Helper()

	folderAKR := &pgp.Keyring{Keys: []*pgp.Key{folderAKey}}
	folderBKR := &pgp.Keyring{Keys: []*pgp.Key{folderBKey}}

	decName, err := impl.DecryptName(&cryptomodel.DecryptNameInput{
		ArmoredName: movedName,
		ParentKeys:  folderBKR,
		VerifyKeys:  fx.addressKR,
	})
	if err != nil || decName.Name != renamedFileName || decName.VerifyErr != nil {
		t.Fatalf("DecryptName(folderB) = (%+v, %v)", decName, err)
	}

	decNode, err := impl.DecryptNodeKey(&cryptomodel.DecryptNodeKeyInput{
		ArmoredKey:                 fileNode.ArmoredKey,
		ArmoredPassphrase:          reencPass.ArmoredPassphrase,
		ArmoredPassphraseSignature: reencPass.ArmoredPassphraseSignature,
		ParentKeys:                 folderBKR,
		VerifyKeys:                 fx.addressKR,
	})
	if err != nil || decNode.VerifyErr != nil || !bytes.Equal(decNode.Key.Fingerprint(), fileNode.Key.Fingerprint()) {
		t.Fatalf("DecryptNodeKey(folderB) failed: err=%v verify=%v", err, decNode)
	}

	oldParentIn := &cryptomodel.DecryptNodeKeyInput{
		ArmoredKey:                 fileNode.ArmoredKey,
		ArmoredPassphrase:          reencPass.ArmoredPassphrase,
		ArmoredPassphraseSignature: reencPass.ArmoredPassphraseSignature,
		ParentKeys:                 folderAKR,
		VerifyKeys:                 fx.addressKR,
	}
	if _, derr := impl.DecryptNodeKey(oldParentIn); !errors.Is(derr, pgp.ErrKeyNotFound) {
		t.Fatalf("old parent folderA decrypted moved node: err=%v, want ErrKeyNotFound", derr)
	}
}
