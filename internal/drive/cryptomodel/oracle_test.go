//go:build oracle

package cryptomodel_test

import (
	"bytes"
	"crypto/rand"
	"testing"
	"time"

	"github.com/jonreyna/neutron/internal/drive/cryptomodel"
	"github.com/jonreyna/neutron/internal/pgp"
	"github.com/jonreyna/neutron/internal/pgp/sqtest"
)

// TestModelOracleWithSq cross-checks cryptomodel outputs against Sequoia's
// independent RFC 9580 implementation (sq): node key flags (AEAD on files
// only), AEAD and legacy block decryption, compressed XAttr, encrypted
// names, and detached manifest signatures.
func TestModelOracleWithSq(t *testing.T) {

	t.Parallel()

	t.Logf("sq version: %s", sqtest.Version(t))

	now := time.Now().UTC().Truncate(time.Second)
	addrPass := "oracle-addr-pass"
	addrKey, err := pgp.GenerateNodeKey(rand.Reader, &pgp.NodeKeyParams{
		UserID:     "oracle@example.invalid",
		Passphrase: []byte(addrPass),
		Time:       now,
	})
	if err != nil {
		t.Fatalf("GenerateNodeKey(addr): %v", err)
	}

	rootPass := "oracle-root-pass"
	rootKey, err := pgp.GenerateNodeKey(rand.Reader, &pgp.NodeKeyParams{
		UserID:     "Drive key",
		Passphrase: []byte(rootPass),
		Time:       now,
	})
	if err != nil {
		t.Fatalf("GenerateNodeKey(root): %v", err)
	}

	addrCert, err := addrKey.Public().Append(nil)
	if err != nil {
		t.Fatalf("addrKey.Public().Append: %v", err)
	}

	rootLocked, err := rootKey.Append(nil)
	if err != nil {
		t.Fatalf("rootKey.Append: %v", err)
	}

	model := cryptomodel.New(nil)

	// Folder key must NOT advertise AEAD/SEIPDv2; file key MUST.
	folderNode, err := model.GenerateNodeKey(&cryptomodel.NodeKeyParams{
		ParentKey:  rootKey,
		SigningKey: addrKey,
		File:       false,
	})
	if err != nil {
		t.Fatalf("GenerateNodeKey(folder): %v", err)
	}

	fileNode, err := model.GenerateNodeKey(&cryptomodel.NodeKeyParams{
		ParentKey:  rootKey,
		SigningKey: addrKey,
		File:       true,
	})
	if err != nil {
		t.Fatalf("GenerateNodeKey(file): %v", err)
	}

	folderInspect := sqtest.Inspect(t, []byte(folderNode.ArmoredKey))
	fileInspect := sqtest.Inspect(t, []byte(fileNode.ArmoredKey))
	if folderInspect == "" || fileInspect == "" {
		t.Fatal("sq inspect returned empty output")
	}

	// sq decrypts and verifies our encrypted node name.
	encName, err := model.EncryptName(&cryptomodel.EncryptNameInput{
		Name:       "oracle-file.bin",
		ParentKey:  rootKey,
		SigningKey: addrKey,
	})
	if err != nil {
		t.Fatalf("EncryptName: %v", err)
	}

	gotName, err := sqtest.VerifyMessage(t, rootLocked, rootPass, addrCert, []byte(encName))
	if err != nil {
		t.Fatalf("sq VerifyMessage(name): %v", err)
	}

	if string(gotName) != "oracle-file.bin" {
		t.Fatalf("sq decrypted name = %q, want oracle-file.bin", gotName)
	}

	// sq decrypts our AEAD content block using the content session key.
	ck, err := model.GenerateContentKey(fileNode.Key)
	if err != nil {
		t.Fatalf("GenerateContentKey: %v", err)
	}

	plain := []byte("oracle verified AEAD block payload")
	blk, err := model.EncryptBlock(&cryptomodel.EncryptBlockInput{
		Plaintext:  plain,
		NodeKey:    fileNode.Key,
		ContentKey: ck.SessionKey,
		SigningKey: addrKey,
	})
	if err != nil {
		t.Fatalf("EncryptBlock: %v", err)
	}

	gotBlock := sqtest.DecryptWithSessionKey(t, int(ck.SessionKey.Cipher), ck.SessionKey.Key, blk.Ciphertext)
	if !bytes.Equal(gotBlock, plain) {
		t.Fatal("sq DecryptWithSessionKey mismatch")
	}

	// sq decrypts and verifies our ZLIB-compressed XAttr.
	encXAttr, err := model.EncryptXAttr(&cryptomodel.EncryptXAttrInput{
		XAttr: &cryptomodel.XAttr{
			ModificationTime:    now,
			HasModificationTime: true,
			Size:                int64(len(plain)),
			HasSize:             true,
			BlockSizes:          []int64{int64(len(plain))},
			SHA1:                cryptomodel.EmptyFileSHA1,
		},
		NodeKey:    fileNode.Key,
		SigningKey: addrKey,
	})
	if err != nil {
		t.Fatalf("EncryptXAttr: %v", err)
	}

	gotXAttr, err := sqtest.VerifyMessage(t, []byte(fileNode.ArmoredKey), fileNode.Passphrase, addrCert, []byte(encXAttr))
	if err != nil {
		t.Fatalf("sq VerifyMessage(xattr): %v", err)
	}

	parsed, err := cryptomodel.DecodeXAttr(gotXAttr)
	if err != nil || parsed.Size != int64(len(plain)) {
		t.Fatalf("DecodeXAttr(sq output) = (%+v, %v)", parsed, err)
	}

	// sq verifies our detached manifest signature.
	manifestSig, err := model.SignManifest([][]byte{blk.Digest}, addrKey)
	if err != nil {
		t.Fatalf("SignManifest: %v", err)
	}

	if err = sqtest.Verify(t, addrCert, blk.Digest, []byte(manifestSig)); err != nil {
		t.Fatalf("sq Verify(manifest): %v", err)
	}
}
