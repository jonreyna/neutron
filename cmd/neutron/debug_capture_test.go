package main

import (
	"bytes"
	"context"
	"crypto/sha1" //nolint:gosec // G505: Proton Drive XAttr.Common.Digests.SHA1 requires SHA-1
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jonreyna/neutron/internal/drive/account"
	"github.com/jonreyna/neutron/internal/drive/api"
	"github.com/jonreyna/neutron/internal/drive/cryptomodel"
	"github.com/jonreyna/neutron/internal/drive/cryptomodel/cryptomodeltest"
	"github.com/jonreyna/neutron/internal/drive/drivetest"
	"github.com/jonreyna/neutron/internal/vectortest"
)

// TestDebugCaptureOffline exercises "neutron debug capture" end to end
// against drivetest and verifies that the written text vector.json passes
// cryptomodeltest.VerifyGoldenVector.
func TestDebugCaptureOffline(t *testing.T) {

	t.Parallel()

	srv := drivetest.New(nil)
	t.Cleanup(srv.Close)

	acctCfg := &drivetest.AccountConfig{
		Username:    "throwaway@proton.me",
		Password:    "capture-pass",
		RequireAuth: true,
	}
	if err := srv.ConfigureAccount(acctCfg); err != nil {
		t.Fatalf("ConfigureAccount: %v", err)
	}

	ctx := t.Context()
	sess, err := account.Login(ctx, account.LoginInput{
		Username: "throwaway@proton.me",
		Password: func(context.Context) ([]byte, error) {
			return []byte("capture-pass"), nil
		},
		ClientConfig: &api.ClientConfig{BaseURL: srv.URL()},
	})
	if err != nil {
		t.Fatalf("Login: %v", err)
	}

	acct, err := account.NewClient(sess, &account.ClientConfig{
		API: &api.ClientConfig{BaseURL: srv.URL()},
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}

	keyrings, err := acct.Unlock(ctx)
	if err != nil {
		t.Fatalf("Unlock: %v", err)
	}

	primaryAddr, err := keyrings.PrimaryAddress()
	if err != nil {
		t.Fatalf("PrimaryAddress: %v", err)
	}

	client := acct.APIClient()
	model := cryptomodel.New(nil)
	myFiles, err := client.MyFiles(ctx)
	if err != nil {
		t.Fatalf("MyFiles: %v", err)
	}

	rootFolder, err := unlockRootFolder(model, &myFiles, primaryAddr.Keyring)
	if err != nil {
		t.Fatalf("unlockRootFolder: %v", err)
	}

	// Create /my-files/golden and upload one AEAD file inside it.
	goldenNode, err := model.GenerateNodeKey(&cryptomodel.NodeKeyParams{
		ParentKey:  rootFolder.key,
		SigningKey: primaryAddr.Keyring.Keys[0],
		File:       false,
	})
	if err != nil {
		t.Fatalf("GenerateNodeKey(golden): %v", err)
	}

	goldenHK, err := model.GenerateHashKey(goldenNode.Key)
	if err != nil {
		t.Fatalf("GenerateHashKey(golden): %v", err)
	}

	goldenEncName, err := model.EncryptName(&cryptomodel.EncryptNameInput{
		Name:       "golden",
		ParentKey:  rootFolder.key,
		SigningKey: primaryAddr.Keyring.Keys[0],
	})
	if err != nil {
		t.Fatalf("EncryptName(golden): %v", err)
	}

	goldenHash, err := model.HashName("golden", rootFolder.hashKey)
	if err != nil {
		t.Fatalf("HashName(golden): %v", err)
	}

	folderResp, err := client.CreateFolder(ctx, srv.VolumeID(), &api.CreateFolderRequest{
		ParentLinkID:            rootFolder.linkID,
		Name:                    goldenEncName,
		Hash:                    goldenHash,
		NodeKey:                 goldenNode.ArmoredKey,
		NodePassphrase:          goldenNode.ArmoredPassphrase,
		NodePassphraseSignature: goldenNode.ArmoredPassphraseSignature,
		NodeHashKey:             goldenHK.ArmoredHashKey,
		SignatureEmail:          primaryAddr.Email,
	})
	if err != nil {
		t.Fatalf("CreateFolder(golden): %v", err)
	}

	fileNode, err := model.GenerateNodeKey(&cryptomodel.NodeKeyParams{
		ParentKey:  goldenNode.Key,
		SigningKey: primaryAddr.Keyring.Keys[0],
		File:       true,
	})
	if err != nil {
		t.Fatalf("GenerateNodeKey(file): %v", err)
	}

	ck, err := model.GenerateContentKey(fileNode.Key)
	if err != nil {
		t.Fatalf("GenerateContentKey: %v", err)
	}

	fileEncName, err := model.EncryptName(&cryptomodel.EncryptNameInput{
		Name:       "sample.txt",
		ParentKey:  goldenNode.Key,
		SigningKey: primaryAddr.Keyring.Keys[0],
	})
	if err != nil {
		t.Fatalf("EncryptName(sample.txt): %v", err)
	}

	fileHash, err := model.HashName("sample.txt", goldenHK.HashKey)
	if err != nil {
		t.Fatalf("HashName(sample.txt): %v", err)
	}

	intendedSize := int64(4096)
	createResp, err := client.CreateFile(ctx, srv.VolumeID(), &api.CreateFileRequest{
		ParentLinkID:              folderResp.Folder.ID,
		Name:                      fileEncName,
		Hash:                      fileHash,
		MIMEType:                  "text/plain",
		NodeKey:                   fileNode.ArmoredKey,
		NodePassphrase:            fileNode.ArmoredPassphrase,
		NodePassphraseSignature:   fileNode.ArmoredPassphraseSignature,
		SignatureAddress:          primaryAddr.Email,
		ContentKeyPacket:          ck.Base64Packet,
		ContentKeyPacketSignature: ck.ArmoredSignature,
		ClientUID:                 "capture-test",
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

	payload := []byte("golden captured file bytes")
	blk, err := model.EncryptBlock(&cryptomodel.EncryptBlockInput{
		Plaintext:        payload,
		NodeKey:          fileNode.Key,
		ContentKey:       ck.SessionKey,
		SigningKey:       primaryAddr.Keyring.Keys[0],
		VerificationCode: verCode,
	})
	if err != nil {
		t.Fatalf("EncryptBlock: %v", err)
	}

	reqUpload, err := client.RequestBlockUpload(ctx, &api.RequestUploadRequest{
		AddressID:  primaryAddr.ID,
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

	link := reqUpload.UploadLinks[0]
	if err = client.UploadBlock(ctx, link.BareURL, link.Token, blk.Ciphertext); err != nil {
		t.Fatalf("UploadBlock: %v", err)
	}

	//nolint:gosec // G401: Proton Drive XAttr.Common.Digests.SHA1 requires SHA-1
	plainSHA1 := sha1.Sum(payload)
	encXAttr, err := model.EncryptXAttr(&cryptomodel.EncryptXAttrInput{
		XAttr: &cryptomodel.XAttr{
			ModificationTime:    time.Date(2026, time.December, 2, 10, 0, 0, 0, time.UTC),
			HasModificationTime: true,
			Size:                int64(len(payload)),
			HasSize:             true,
			BlockSizes:          []int64{int64(len(payload))},
			SHA1:                hex.EncodeToString(plainSHA1[:]),
		},
		NodeKey:    fileNode.Key,
		SigningKey: primaryAddr.Keyring.Keys[0],
	})
	if err != nil {
		t.Fatalf("EncryptXAttr: %v", err)
	}

	manifestSig, err := model.SignManifest([][]byte{blk.Digest}, primaryAddr.Keyring.Keys[0])
	if err != nil {
		t.Fatalf("SignManifest: %v", err)
	}

	err = client.CommitRevision(ctx, srv.VolumeID(), createResp.File.ID, createResp.File.RevisionID, api.CommitRevisionRequest{
		ManifestSignature: manifestSig,
		SignatureAddress:  primaryAddr.Email,
		XAttr:             encXAttr,
	})
	if err != nil {
		t.Fatalf("CommitRevision: %v", err)
	}

	// Write throwaway session file.
	tmpDir := t.TempDir()
	sessionPath := filepath.Join(tmpDir, "session.json")
	//nolint:gosec // G117: test session file written to t.TempDir()
	sessJSON, err := json.Marshal(sess)
	if err != nil {
		t.Fatalf("marshal session: %v", err)
	}

	if err = os.WriteFile(sessionPath, sessJSON, 0o600); err != nil {
		t.Fatalf("write session: %v", err)
	}

	outDir := filepath.Join(tmpDir, "vectors")

	// Missing --throwaway-account must fail with usage error.
	var stdout, stderr bytes.Buffer
	err = run(ctx, []string{
		"debug", "capture",
		"--dest", "/my-files/golden",
		"--client", "drivetest-v1",
		"--out", outDir,
		"--session", sessionPath,
		"--api-url", srv.URL(),
	}, &process{stdout: &stdout, stderr: &stderr})
	if !errors.Is(err, errThrowawayRequired) {
		t.Fatalf("run without --throwaway-account = %v, want errThrowawayRequired", err)
	}

	// With --throwaway-account, capture succeeds and verifies via cryptomodeltest.
	stdout.Reset()
	stderr.Reset()
	err = run(ctx, []string{
		"debug", "capture",
		"--dest", "/my-files/golden",
		"--client", "drivetest-v1",
		"--out", outDir,
		"--session", sessionPath,
		"--api-url", srv.URL(),
		"--throwaway-account",
	}, &process{stdout: &stdout, stderr: &stderr})
	if err != nil {
		t.Fatalf("run debug capture: %v (stderr: %s)", err, stderr.String())
	}

	if !strings.Contains(stdout.String(), "PKESK v6") {
		t.Fatalf("stdout missing PKESK v6 dump:\n%s", stdout.String())
	}

	vecRaw, err := os.ReadFile(filepath.Join(outDir, "drivetest-v1-sample.txt", "vector.json"))
	if err != nil {
		t.Fatalf("read captured vector.json: %v", err)
	}

	var vec vectortest.Vector
	if err = json.Unmarshal(vecRaw, &vec); err != nil {
		t.Fatalf("unmarshal vector.json: %v", err)
	}

	cryptomodeltest.VerifyGoldenVector(t, model, &vec)
}
