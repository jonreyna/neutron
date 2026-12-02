package cryptomodel_test

import (
	"crypto/rand"
	"crypto/sha1" //nolint:gosec // G505: Proton Drive XAttr.Common.Digests.SHA1 requires SHA-1
	"encoding/base64"
	"encoding/hex"
	"testing"
	"time"

	"github.com/jonreyna/neutron/internal/drive/api"
	"github.com/jonreyna/neutron/internal/drive/cryptomodel"
	"github.com/jonreyna/neutron/internal/drive/cryptomodel/cryptomodeltest"
	"github.com/jonreyna/neutron/internal/drive/drivetest"
	"github.com/jonreyna/neutron/internal/pgp"
)

// TestModelHarness runs the shared cryptomodeltest verification suite
// against both the current AEAD writer (openpgp-v1.5) and legacy v1 mode.
func TestModelHarness(t *testing.T) {

	t.Parallel()

	t.Run("openpgp-v1.5", func(t *testing.T) {

		t.Parallel()
		cryptomodeltest.Run(t, cryptomodel.New(nil))
	})

	t.Run("openpgp-v1 legacy", func(t *testing.T) {

		t.Parallel()
		cryptomodeltest.Run(t, cryptomodel.New(&cryptomodel.ModelConfig{LegacyMode: true}))
	})
}

// TestModelWithDrivetestStrict executes a full create-file -> verification
// challenge -> encrypt block -> upload block -> commit revision workflow
// against drivetest in strict mode with signature verification enabled.
func TestModelWithDrivetestStrict(t *testing.T) {

	t.Parallel()

	now := time.Now().UTC().Truncate(time.Second)
	addrKey, err := pgp.GenerateNodeKey(rand.Reader, &pgp.NodeKeyParams{
		UserID:     "throwaway@proton.me",
		Passphrase: []byte("addr-pass"),
		Time:       now,
	})
	if err != nil {
		t.Fatalf("GenerateNodeKey(addr): %v", err)
	}

	rootKey, err := pgp.GenerateNodeKey(rand.Reader, &pgp.NodeKeyParams{
		UserID:     "Drive key",
		Passphrase: []byte("root-pass"),
		Time:       now,
	})
	if err != nil {
		t.Fatalf("GenerateNodeKey(root): %v", err)
	}

	srv := drivetest.New(&drivetest.Config{
		VerifierKeyring: &pgp.Keyring{Keys: []*pgp.Key{addrKey.Public()}},
	})
	t.Cleanup(srv.Close)

	client := srv.Client(nil)
	model := cryptomodel.New(nil)
	ctx := t.Context()

	hk, err := model.GenerateHashKey(rootKey)
	if err != nil {
		t.Fatalf("GenerateHashKey: %v", err)
	}

	fileNode, err := model.GenerateNodeKey(&cryptomodel.NodeKeyParams{
		ParentKey:  rootKey,
		SigningKey: addrKey,
		File:       true,
	})
	if err != nil {
		t.Fatalf("GenerateNodeKey(file): %v", err)
	}

	ck, err := model.GenerateContentKey(fileNode.Key)
	if err != nil {
		t.Fatalf("GenerateContentKey: %v", err)
	}

	encName, err := model.EncryptName(&cryptomodel.EncryptNameInput{
		Name:       "hello.bin",
		ParentKey:  rootKey,
		SigningKey: addrKey,
	})
	if err != nil {
		t.Fatalf("EncryptName: %v", err)
	}

	nameHash, err := model.HashName("hello.bin", hk.HashKey)
	if err != nil {
		t.Fatalf("HashName: %v", err)
	}

	intendedSize := int64(4096)
	createResp, err := client.CreateFile(ctx, srv.VolumeID(), &api.CreateFileRequest{
		ParentLinkID:              srv.RootLinkID(),
		Name:                      encName,
		Hash:                      nameHash,
		MIMEType:                  "application/octet-stream",
		NodeKey:                   fileNode.ArmoredKey,
		NodePassphrase:            fileNode.ArmoredPassphrase,
		NodePassphraseSignature:   fileNode.ArmoredPassphraseSignature,
		SignatureAddress:          "throwaway@proton.me",
		ContentKeyPacket:          ck.Base64Packet,
		ContentKeyPacketSignature: ck.ArmoredSignature,
		ClientUID:                 "client-1",
		IntendedUploadSize:        &intendedSize,
	})
	if err != nil {
		t.Fatalf("CreateFile: %v", err)
	}

	verResp, err := client.VerificationData(ctx, srv.VolumeID(), createResp.File.ID, createResp.File.RevisionID)
	if err != nil {
		t.Fatalf("VerificationData: %v", err)
	}

	verCode, err := base64.StdEncoding.DecodeString(verResp.VerificationCode)
	if err != nil {
		t.Fatalf("decode VerificationCode: %v", err)
	}

	plain := []byte("strict drivetest end-to-end payload")
	blk, err := model.EncryptBlock(&cryptomodel.EncryptBlockInput{
		Plaintext:        plain,
		NodeKey:          fileNode.Key,
		ContentKey:       ck.SessionKey,
		SigningKey:       addrKey,
		VerificationCode: verCode,
	})
	if err != nil {
		t.Fatalf("EncryptBlock: %v", err)
	}

	reqUploadResp, err := client.RequestBlockUpload(ctx, &api.RequestUploadRequest{
		AddressID:  "addr-1",
		VolumeID:   srv.VolumeID(),
		LinkID:     createResp.File.ID,
		RevisionID: createResp.File.RevisionID,
		BlockList: []api.UploadBlockInput{
			{
				Index:        1,
				Size:         int64(len(blk.Ciphertext)),
				EncSignature: blk.EncSignature,
				Hash:         blk.Hash,
				Verifier:     &api.VerifierToken{Token: blk.VerifierToken},
			},
		},
	})
	if err != nil {
		t.Fatalf("RequestBlockUpload: %v", err)
	}

	link := reqUploadResp.UploadLinks[0]
	if err = client.UploadBlock(ctx, link.BareURL, link.Token, blk.Ciphertext); err != nil {
		t.Fatalf("UploadBlock: %v", err)
	}

	//nolint:gosec // G401: Proton Drive XAttr.Common.Digests.SHA1 requires SHA-1
	plainSHA1 := sha1.Sum(plain)
	xattrArmored, err := model.EncryptXAttr(&cryptomodel.EncryptXAttrInput{
		XAttr: &cryptomodel.XAttr{
			ModificationTime:    now,
			HasModificationTime: true,
			Size:                int64(len(plain)),
			HasSize:             true,
			BlockSizes:          []int64{int64(len(plain))},
			SHA1:                hex.EncodeToString(plainSHA1[:]),
		},
		NodeKey:    fileNode.Key,
		SigningKey: addrKey,
	})
	if err != nil {
		t.Fatalf("EncryptXAttr: %v", err)
	}

	manifestSig, err := model.SignManifest([][]byte{blk.Digest}, addrKey)
	if err != nil {
		t.Fatalf("SignManifest: %v", err)
	}

	err = client.CommitRevision(ctx, srv.VolumeID(), createResp.File.ID, createResp.File.RevisionID, api.CommitRevisionRequest{
		ManifestSignature: manifestSig,
		SignatureAddress:  "throwaway@proton.me",
		XAttr:             xattrArmored,
	})
	if err != nil {
		t.Fatalf("CommitRevision: %v", err)
	}
}
