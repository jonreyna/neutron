package drivetest_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jonreyna/neutron/internal/drive"
	"github.com/jonreyna/neutron/internal/drive/api"
	"github.com/jonreyna/neutron/internal/drive/drivetest"
	"github.com/jonreyna/neutron/internal/pgp"
	"github.com/jonreyna/neutron/internal/pgp/armor"
	"github.com/jonreyna/neutron/internal/pgp/packet"
	"github.com/jonreyna/neutron/internal/testutil"
)

// testCryptoFixtures holds a throwaway OpenPGP node key and keyring for
// testing drivetest strict mode.
type testCryptoFixtures struct {
	// key is the unlocked throwaway signing and encryption key.
	key *pgp.Key
	// keyring contains key for detached signature verification.
	keyring *pgp.Keyring
	// now is the deterministic timestamp used for OpenPGP operations.
	now time.Time
}

// newTestCrypto generates a throwaway OpenPGP key for strict-mode tests.
func newTestCrypto(tb testing.TB) *testCryptoFixtures {

	tb.Helper()

	now := time.Date(2026, time.December, 1, 12, 0, 0, 0, time.UTC)
	pass := []byte("test-passphrase")

	locked, err := pgp.GenerateNodeKey(rand.Reader, &pgp.NodeKeyParams{
		UserID:     "test@proton.me",
		Passphrase: pass,
		Time:       now,
	})
	if err != nil {
		tb.Fatalf("GenerateNodeKey() error = %v", err)
	}

	unlocked, err := locked.Unlock(pass)
	if err != nil {
		tb.Fatalf("Unlock() error = %v", err)
	}

	return &testCryptoFixtures{
		key:     unlocked,
		keyring: &pgp.Keyring{Keys: []*pgp.Key{unlocked}},
		now:     now,
	}
}

// encryptBlock encrypts plaintext into a SEIPD v1 or v2 block using a
// freshly generated session key and returns the ciphertext and base64
// ContentKeyPacket.
func (f *testCryptoFixtures) encryptBlock(
	tb testing.TB,
	plaintext []byte,
	aead packet.AEADAlgorithm,
) ([]byte, string) {

	tb.Helper()

	sk, err := pgp.GenerateSessionKey(rand.Reader, packet.CipherAES256, aead)
	if err != nil {
		tb.Fatalf("GenerateSessionKey() error = %v", err)
	}

	pkesk, err := pgp.EncryptSessionKey(rand.Reader, sk, f.key, f.now)
	if err != nil {
		tb.Fatalf("EncryptSessionKey() error = %v", err)
	}

	msg, err := pgp.Encrypt(rand.Reader, plaintext, &pgp.Encryption{
		SessionKey: sk,
		Time:       f.now,
	})
	if err != nil {
		tb.Fatalf("Encrypt() error = %v", err)
	}

	return msg, base64.StdEncoding.EncodeToString(pkesk)
}

// signManifest produces an armored detached binary signature over the
// concatenated raw 32-byte SHA-256 digests of blocks.
func (f *testCryptoFixtures) signManifest(tb testing.TB, blocks [][]byte) string {

	tb.Helper()

	data := make([]byte, 0, len(blocks)*sha256.Size)
	for _, blk := range blocks {
		sum := sha256.Sum256(blk)
		data = append(data, sum[:]...)
	}

	rawSig, err := pgp.SignDetached(f.key, data, packet.SignatureBinary, f.now)
	if err != nil {
		tb.Fatalf("SignDetached() error = %v", err)
	}

	armored, err := armor.Encode(&armor.Block{
		Type: armor.TypeSignature,
		Data: rawSig,
	})
	if err != nil {
		tb.Fatalf("armor.Encode() error = %v", err)
	}

	return string(armored)
}

// computeVerifier computes Proton's base64 XOR verifier token.
func computeVerifier(tb testing.TB, verificationCodeB64 string, ciphertext []byte) string {

	tb.Helper()

	code, err := base64.StdEncoding.DecodeString(verificationCodeB64)
	if err != nil {
		tb.Fatalf("decode VerificationCode: %v", err)
	}

	var padded [32]byte
	copy(padded[:], ciphertext)

	var out [32]byte
	for i := range 32 {
		out[i] = code[i] ^ padded[i]
	}

	return base64.StdEncoding.EncodeToString(out[:])
}

// fastGate returns a GateDefault tuned for fast, deterministic tests.
func fastGate() *api.GateDefault {

	return api.NewGateDefault(api.GateConfig{
		BaseBackoff:       5 * time.Millisecond,
		MaxBackoff:        20 * time.Millisecond,
		DefaultRetryAfter: 15 * time.Millisecond,
		MaxJitter:         -1,
	})
}

// TestRoutesEndToEnd exercises all v2 Drive wire routes against drivetest
// with strict-mode verification enabled.
func TestRoutesEndToEnd(t *testing.T) {

	t.Parallel()
	testutil.CheckGoroutines(t)

	crypto := newTestCrypto(t)
	srv := drivetest.New(&drivetest.Config{
		VerifierKeyring:   crypto.keyring,
		DriveRequirements: "v2-test",
		PageSize:          2,
	})
	t.Cleanup(srv.Close)

	client := srv.Client(&api.ClientConfig{
		Gate:       fastGate(),
		AppVersion: api.AppVersion("0.1.0", "alpha", "abcdef123456"),
		Credentials: api.Credentials{
			UID:         "uid-1",
			AccessToken: "tok-1",
		},
	})

	ctx := t.Context()

	myFiles, err := client.MyFiles(ctx)
	if err != nil {
		t.Fatalf("MyFiles() error = %v", err)
	}

	if myFiles.Volume.VolumeID != srv.VolumeID() || myFiles.Link.Link.LinkID != srv.RootLinkID() {
		t.Fatalf("MyFiles() = %+v, unexpected IDs", myFiles)
	}

	if got := client.LastDriveRequirements(); got != "v2-test" {
		t.Fatalf("LastDriveRequirements() = %q, want %q", got, "v2-test")
	}

	volResp, err := client.Volume(ctx, srv.VolumeID())
	if err != nil {
		t.Fatalf("Volume() error = %v", err)
	}

	if volResp.Volume.Share.LinkID != srv.RootLinkID() {
		t.Fatalf("Volume() root link = %q, want %q", volResp.Volume.Share.LinkID, srv.RootLinkID())
	}

	ev0, err := client.LatestEventID(ctx, srv.VolumeID())
	if err != nil {
		t.Fatalf("LatestEventID() error = %v", err)
	}

	// Create 3 folders to verify pagination (PageSize=2) and conflict 2500.
	folderIDs := make([]string, 0, 3)
	for i, nameHash := range []string{"hash-a", "hash-b", "hash-c"} {
		resp, createErr := client.CreateFolder(ctx, srv.VolumeID(), &api.CreateFolderRequest{
			ParentLinkID:   srv.RootLinkID(),
			Name:           "enc-name",
			Hash:           nameHash,
			SignatureEmail: "test@proton.me",
		})
		if createErr != nil {
			t.Fatalf("CreateFolder(%d) error = %v", i, createErr)
		}

		folderIDs = append(folderIDs, resp.Folder.ID)
	}

	// Duplicate folder hash returns *drive.ConflictError with ExistingID.
	_, err = client.CreateFolder(ctx, srv.VolumeID(), &api.CreateFolderRequest{
		ParentLinkID: srv.RootLinkID(),
		Name:         "enc-name",
		Hash:         "hash-a",
	})

	var ce *drive.ConflictError
	if !errors.As(err, &ce) || ce.ExistingID != folderIDs[0] {
		t.Fatalf("duplicate CreateFolder() error = %v, want ConflictError(ExistingID=%s)", err, folderIDs[0])
	}

	// Paginate ListChildren.
	var listed []string
	var anchor string
	for {
		page, listErr := client.ListChildren(ctx, srv.VolumeID(), srv.RootLinkID(), api.ListChildrenParams{
			AnchorID:    anchor,
			FoldersOnly: true,
		})
		if listErr != nil {
			t.Fatalf("ListChildren() error = %v", listErr)
		}

		listed = append(listed, page.LinkIDs...)
		if !page.More {
			break
		}

		anchor = page.AnchorID
	}

	if len(listed) != 3 {
		t.Fatalf("ListChildren total = %d, want 3", len(listed))
	}

	// CheckAvailableHashes reports "hash-new" available and "hash-a" taken.
	avail, err := client.CheckAvailableHashes(ctx, srv.VolumeID(), srv.RootLinkID(), api.CheckHashesRequest{
		Hashes: []string{"hash-a", "hash-new"},
	})
	if err != nil {
		t.Fatalf("CheckAvailableHashes() error = %v", err)
	}

	if len(avail.AvailableHashes) != 1 || avail.AvailableHashes[0] != "hash-new" {
		t.Fatalf("AvailableHashes = %v, want [hash-new]", avail.AvailableHashes)
	}

	// Upload a 2-block SEIPD v2 file through the full draft -> verify -> blocks -> commit -> download flow.
	blk1, ckp := crypto.encryptBlock(t, []byte("first block payload"), packet.AEADGCM)
	blk2, _ := crypto.encryptBlock(t, []byte("second block payload"), packet.AEADGCM)

	fileResp, err := client.CreateFile(ctx, srv.VolumeID(), &api.CreateFileRequest{
		ParentLinkID:     folderIDs[0],
		Name:             "enc-file",
		Hash:             "file-hash-1",
		MIMEType:         "application/octet-stream",
		ClientUID:        "neutron-test",
		ContentKeyPacket: ckp,
		SignatureAddress: "test@proton.me",
	})
	if err != nil {
		t.Fatalf("CreateFile() error = %v", err)
	}

	ver, err := client.VerificationData(ctx, srv.VolumeID(), fileResp.File.ID, fileResp.File.RevisionID)
	if err != nil {
		t.Fatalf("VerificationData() error = %v", err)
	}

	sum1 := sha256.Sum256(blk1)
	sum2 := sha256.Sum256(blk2)

	upLinks, err := client.RequestBlockUpload(ctx, &api.RequestUploadRequest{
		AddressID:  "addr-1",
		VolumeID:   srv.VolumeID(),
		LinkID:     fileResp.File.ID,
		RevisionID: fileResp.File.RevisionID,
		BlockList: []api.UploadBlockInput{
			{
				Index:    1,
				Size:     int64(len(blk1)),
				Hash:     base64.StdEncoding.EncodeToString(sum1[:]),
				Verifier: &api.VerifierToken{Token: computeVerifier(t, ver.VerificationCode, blk1)},
			},
			{
				Index:    2,
				Size:     int64(len(blk2)),
				Hash:     base64.StdEncoding.EncodeToString(sum2[:]),
				Verifier: &api.VerifierToken{Token: computeVerifier(t, ver.VerificationCode, blk2)},
			},
		},
	})
	if err != nil {
		t.Fatalf("RequestBlockUpload() error = %v", err)
	}

	if upErr := client.UploadBlock(ctx, upLinks.UploadLinks[0].BareURL, upLinks.UploadLinks[0].Token, blk1); upErr != nil {
		t.Fatalf("UploadBlock(1) error = %v", upErr)
	}

	if upErr := client.UploadBlock(ctx, upLinks.UploadLinks[1].BareURL, upLinks.UploadLinks[1].Token, blk2); upErr != nil {
		t.Fatalf("UploadBlock(2) error = %v", upErr)
	}

	commitReq := api.CommitRevisionRequest{
		ManifestSignature: crypto.signManifest(t, [][]byte{blk1, blk2}),
		SignatureAddress:  "test@proton.me",
		XAttr:             "compressed-xattr",
		ChecksumVerified:  true,
	}
	if commitErr := client.CommitRevision(ctx, srv.VolumeID(), fileResp.File.ID, fileResp.File.RevisionID, commitReq); commitErr != nil {
		t.Fatalf("CommitRevision() error = %v", commitErr)
	}

	// Read revision & download block 2 back.
	revResp, err := client.GetRevision(ctx, srv.VolumeID(), fileResp.File.ID, fileResp.File.RevisionID, api.GetRevisionParams{
		FromBlockIndex: 2,
		PageSize:       1,
	})
	if err != nil {
		t.Fatalf("GetRevision() error = %v", err)
	}

	if len(revResp.Revision.Blocks) != 1 || revResp.Revision.Blocks[0].Index != 2 {
		t.Fatalf("GetRevision() blocks = %+v, want [index 2]", revResp.Revision.Blocks)
	}

	gotBlk2, err := client.DownloadBlock(ctx, revResp.Revision.Blocks[0].BareURL, revResp.Revision.Blocks[0].Token)
	if err != nil {
		t.Fatalf("DownloadBlock() error = %v", err)
	}

	if !bytes.Equal(gotBlk2, blk2) {
		t.Fatalf("DownloadBlock() mismatch: got %d bytes, want %d bytes", len(gotBlk2), len(blk2))
	}

	// Rename, Move, Trash, Delete, and Events.
	renameReq := api.RenameLinkRequest{
		Name:               "enc-renamed",
		Hash:               "file-hash-renamed",
		NameSignatureEmail: "test@proton.me",
		OriginalHash:       "file-hash-1",
	}
	if renameErr := client.RenameLink(ctx, srv.VolumeID(), fileResp.File.ID, renameReq); renameErr != nil {
		t.Fatalf("RenameLink() error = %v", renameErr)
	}

	//nolint:gosec // G101: test fixture placeholder, not a real credential
	moveReq := &api.MoveLinkRequest{
		ParentLinkID:       folderIDs[1],
		Name:               "enc-moved",
		Hash:               "file-hash-moved",
		OriginalHash:       "file-hash-renamed",
		NodePassphrase:     "armored-node-key-message",
		NameSignatureEmail: "test@proton.me",
	}
	if moveErr := client.MoveLink(ctx, srv.VolumeID(), fileResp.File.ID, moveReq); moveErr != nil {
		t.Fatalf("MoveLink() error = %v", moveErr)
	}

	loaded, err := client.LoadLinks(ctx, srv.VolumeID(), []string{fileResp.File.ID})
	if err != nil || len(loaded.Links) != 1 || loaded.Links[0].Link.ParentLinkID != folderIDs[1] {
		t.Fatalf("LoadLinks() = (%+v, %v), want parent %s", loaded, err, folderIDs[1])
	}

	trashResp, err := client.TrashLinks(ctx, srv.VolumeID(), []string{fileResp.File.ID})
	if err != nil || len(trashResp.Responses) != 1 || !trashResp.Responses[0].Response.Code.IsOK() {
		t.Fatalf("TrashLinks() = (%+v, %v)", trashResp, err)
	}

	delResp, err := client.DeleteLinks(ctx, srv.VolumeID(), []string{folderIDs[2]})
	if err != nil || len(delResp.Responses) != 1 || !delResp.Responses[0].Response.Code.IsOK() {
		t.Fatalf("DeleteLinks() = (%+v, %v)", delResp, err)
	}

	eventsResp, err := client.Events(ctx, srv.VolumeID(), ev0.EventID)
	if err != nil || len(eventsResp.Events) == 0 || eventsResp.Refresh {
		t.Fatalf("Events() = (%+v, %v), want non-empty events without refresh", eventsResp, err)
	}

	srv.ExpireCursor(eventsResp.EventID)

	expiredResp, err := client.Events(ctx, srv.VolumeID(), eventsResp.EventID)
	if err != nil || !expiredResp.Refresh {
		t.Fatalf("Events(expired) = (%+v, %v), want Refresh=true", expiredResp, err)
	}

	// Verify headers were sent on the wire.
	reqs := srv.Requests()
	if len(reqs) == 0 || reqs[0].AppVersion != "external-drive-jonreyna_neutron@0.1.0-alpha+abcdef12" ||
		reqs[0].UID != "uid-1" || reqs[0].AuthHeader != "Bearer tok-1" {
		t.Fatalf("first request headers = %+v, unexpected", reqs[0])
	}
}

// TestFaultInjectionAndBackoff verifies client retry, backoff, and no-retry
// behavior against injected drivetest faults.
func TestFaultInjectionAndBackoff(t *testing.T) {

	t.Parallel()
	testutil.CheckGoroutines(t)

	tests := []struct {
		name         string
		fault        drivetest.Fault
		wantErr      bool
		wantSentinel error
		wantMinReqs  int
		wantMaxReqs  int
	}{
		{
			name:        "429 with delta-seconds Retry-After retries and succeeds",
			fault:       drivetest.FaultRateLimit("/drive/v2/shares/my-files", "0", 2),
			wantMinReqs: 3,
			wantMaxReqs: 3,
		},
		{
			name: "429 with HTTP-date Retry-After retries and succeeds",
			fault: drivetest.FaultRateLimit(
				"/drive/v2/shares/my-files",
				time.Now().Add(-time.Second).UTC().Format(http.TimeFormat),
				1,
			),
			wantMinReqs: 2,
			wantMaxReqs: 2,
		},
		{
			name:        "429 missing Retry-After uses default cooldown and succeeds",
			fault:       drivetest.FaultRateLimit("/drive/v2/shares/my-files", "", 1),
			wantMinReqs: 2,
			wantMaxReqs: 2,
		},
		{
			name:        "502 bad gateway retries with backoff and succeeds",
			fault:       drivetest.FaultBadGateway("/drive/v2/shares/my-files", 2),
			wantMinReqs: 3,
			wantMaxReqs: 3,
		},
		{
			name:        "dropped connection retries and succeeds",
			fault:       drivetest.FaultDrop("/drive/v2/shares/my-files", 2),
			wantMinReqs: 3,
			wantMaxReqs: 3,
		},
		{
			name:         "human verification 9001 does not retry",
			fault:        drivetest.FaultHumanVerification("/drive/v2/shares/my-files", 5),
			wantErr:      true,
			wantSentinel: drive.ErrHumanVerification,
			wantMinReqs:  1,
			wantMaxReqs:  1,
		},
		{
			name:         "quota 200001 does not retry",
			fault:        drivetest.FaultQuota("/drive/v2/shares/my-files", api.CodeInsufficientQuota, 5),
			wantErr:      true,
			wantSentinel: drive.ErrQuotaExceeded,
			wantMinReqs:  1,
			wantMaxReqs:  1,
		},
		{
			name:         "quota 200100 does not retry",
			fault:        drivetest.FaultQuota("/drive/v2/shares/my-files", api.CodeInsufficientVolumeQuota, 5),
			wantErr:      true,
			wantSentinel: drive.ErrQuotaExceeded,
			wantMinReqs:  1,
			wantMaxReqs:  1,
		},
		{
			name:         "not exists 2501 maps to ErrNotFound without retrying",
			fault:        drivetest.FaultCode("/drive/v2/shares/my-files", http.StatusUnprocessableEntity, api.CodeNotExists, "missing", 5),
			wantErr:      true,
			wantSentinel: drive.ErrNotFound,
			wantMinReqs:  1,
			wantMaxReqs:  1,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {

			t.Parallel()

			srv := drivetest.New(nil)
			t.Cleanup(srv.Close)

			fault := tc.fault
			srv.AddFault(&fault)

			client := srv.Client(&api.ClientConfig{Gate: fastGate()})

			_, err := client.MyFiles(t.Context())
			if tc.wantErr {
				if err == nil {
					t.Fatal("MyFiles() = nil, want error")
				}

				if tc.wantSentinel != nil && !errors.Is(err, tc.wantSentinel) {
					t.Fatalf("MyFiles() error = %v, want %v", err, tc.wantSentinel)
				}
			} else if err != nil {
				t.Fatalf("MyFiles() error = %v, want nil", err)
			}

			gotReqs := len(srv.Requests())
			if gotReqs < tc.wantMinReqs || gotReqs > tc.wantMaxReqs {
				t.Fatalf("request count = %d, want in [%d, %d]", gotReqs, tc.wantMinReqs, tc.wantMaxReqs)
			}
		})
	}
}

// TestBlockUploadReplayAfterDropAnd502 verifies that buffered multipart
// block POSTs replay cleanly across dropped connections and 502 responses.
func TestBlockUploadReplayAfterDropAnd502(t *testing.T) {

	t.Parallel()
	testutil.CheckGoroutines(t)

	crypto := newTestCrypto(t)
	srv := drivetest.New(&drivetest.Config{VerifierKeyring: crypto.keyring})
	t.Cleanup(srv.Close)

	client := srv.Client(&api.ClientConfig{Gate: fastGate()})
	ctx := t.Context()

	blk, ckp := crypto.encryptBlock(t, []byte("replayable block"), packet.AEADGCM)
	fileResp, err := client.CreateFile(ctx, srv.VolumeID(), &api.CreateFileRequest{
		ParentLinkID:     srv.RootLinkID(),
		Name:             "enc",
		Hash:             "replay-hash",
		MIMEType:         "application/octet-stream",
		ContentKeyPacket: ckp,
		SignatureAddress: "test@proton.me",
	})
	if err != nil {
		t.Fatalf("CreateFile() error = %v", err)
	}

	ver, err := client.VerificationData(ctx, srv.VolumeID(), fileResp.File.ID, fileResp.File.RevisionID)
	if err != nil {
		t.Fatalf("VerificationData() error = %v", err)
	}

	sum := sha256.Sum256(blk)
	upLinks, err := client.RequestBlockUpload(ctx, &api.RequestUploadRequest{
		VolumeID:   srv.VolumeID(),
		LinkID:     fileResp.File.ID,
		RevisionID: fileResp.File.RevisionID,
		BlockList: []api.UploadBlockInput{{
			Index:    1,
			Size:     int64(len(blk)),
			Hash:     base64.StdEncoding.EncodeToString(sum[:]),
			Verifier: &api.VerifierToken{Token: computeVerifier(t, ver.VerificationCode, blk)},
		}},
	})
	if err != nil {
		t.Fatalf("RequestBlockUpload() error = %v", err)
	}

	dropFault := drivetest.FaultDrop("/storage/blocks/", 1)
	badGW := drivetest.FaultBadGateway("/storage/blocks/", 1)
	srv.AddFault(&dropFault)
	srv.AddFault(&badGW)

	if upErr := client.UploadBlock(ctx, upLinks.UploadLinks[0].BareURL, upLinks.UploadLinks[0].Token, blk); upErr != nil {
		t.Fatalf("UploadBlock() error = %v", upErr)
	}

	commitReq := api.CommitRevisionRequest{
		ManifestSignature: crypto.signManifest(t, [][]byte{blk}),
		SignatureAddress:  "test@proton.me",
		XAttr:             "ok",
	}
	if commitErr := client.CommitRevision(ctx, srv.VolumeID(), fileResp.File.ID, fileResp.File.RevisionID, commitReq); commitErr != nil {
		t.Fatalf("CommitRevision() error = %v", commitErr)
	}
}

// TestUnauthorizedRefreshHook verifies that HTTP 401 invokes OnUnauthorized
// once, rotates credentials, and retries the request.
func TestUnauthorizedRefreshHook(t *testing.T) {

	t.Parallel()
	testutil.CheckGoroutines(t)

	srv := drivetest.New(nil)
	t.Cleanup(srv.Close)

	srv.AddFault(&drivetest.Fault{
		PathPrefix: "/drive/v2/shares/my-files",
		Remaining:  1,
		Kind:       drivetest.FaultStatus,
		Status:     http.StatusUnauthorized,
		Message:    "expired token",
	})

	var calls atomic.Int32
	client := srv.Client(&api.ClientConfig{
		Gate: fastGate(),
		Credentials: api.Credentials{
			UID:         "uid-1",
			AccessToken: "old-token",
		},
		OnUnauthorized: func(_ context.Context, failedToken string) (api.Credentials, error) {

			calls.Add(1)
			if failedToken != "old-token" {
				t.Errorf("failedToken = %q, want old-token", failedToken)
			}

			return api.Credentials{UID: "uid-1", AccessToken: "new-token"}, nil
		},
	})

	if _, err := client.MyFiles(t.Context()); err != nil {
		t.Fatalf("MyFiles() after refresh error = %v", err)
	}

	if calls.Load() != 1 {
		t.Fatalf("refresh calls = %d, want 1", calls.Load())
	}

	reqs := srv.Requests()
	if len(reqs) != 2 || reqs[1].AuthHeader != "Bearer new-token" {
		t.Fatalf("second request auth = %+v, want Bearer new-token", reqs)
	}
}

// TestStrictModeRejections verifies every strict-mode protocol rejection
// required by step D1.
func TestStrictModeRejections(t *testing.T) {

	t.Parallel()
	testutil.CheckGoroutines(t)

	crypto := newTestCrypto(t)

	tests := []struct {
		name string
		run  func(t *testing.T, srv *drivetest.Server, client *api.Client) error
	}{
		{
			name: "wrong verifier token rejected",
			run: func(t *testing.T, srv *drivetest.Server, client *api.Client) error {

				t.Helper()

				ctx := t.Context()
				blk, ckp := crypto.encryptBlock(t, []byte("hello"), packet.AEADGCM)
				fr, err := client.CreateFile(ctx, srv.VolumeID(), &api.CreateFileRequest{
					ParentLinkID:     srv.RootLinkID(),
					Name:             "enc",
					Hash:             "h-wrong-verifier",
					MIMEType:         "text/plain",
					ContentKeyPacket: ckp,
					SignatureAddress: "test@proton.me",
				})
				if err != nil {
					t.Fatalf("CreateFile: %v", err)
				}

				badToken := base64.StdEncoding.EncodeToString(make([]byte, 32))
				links, err := client.RequestBlockUpload(ctx, &api.RequestUploadRequest{
					VolumeID:   srv.VolumeID(),
					LinkID:     fr.File.ID,
					RevisionID: fr.File.RevisionID,
					BlockList: []api.UploadBlockInput{{
						Index:    1,
						Verifier: &api.VerifierToken{Token: badToken},
					}},
				})
				if err != nil {
					t.Fatalf("RequestBlockUpload: %v", err)
				}

				return client.UploadBlock(ctx, links.UploadLinks[0].BareURL, links.UploadLinks[0].Token, blk)
			},
		},
		{
			name: "block hash mismatch rejected",
			run: func(t *testing.T, srv *drivetest.Server, client *api.Client) error {

				t.Helper()

				ctx := t.Context()
				blk, ckp := crypto.encryptBlock(t, []byte("hello"), packet.AEADGCM)
				fr, err := client.CreateFile(ctx, srv.VolumeID(), &api.CreateFileRequest{
					ParentLinkID:     srv.RootLinkID(),
					Name:             "enc",
					Hash:             "h-bad-hash",
					MIMEType:         "text/plain",
					ContentKeyPacket: ckp,
					SignatureAddress: "test@proton.me",
				})
				if err != nil {
					t.Fatalf("CreateFile: %v", err)
				}

				ver, err := client.VerificationData(ctx, srv.VolumeID(), fr.File.ID, fr.File.RevisionID)
				if err != nil {
					t.Fatalf("VerificationData: %v", err)
				}

				wrongSum := sha256.Sum256([]byte("other bytes"))
				links, err := client.RequestBlockUpload(ctx, &api.RequestUploadRequest{
					VolumeID:   srv.VolumeID(),
					LinkID:     fr.File.ID,
					RevisionID: fr.File.RevisionID,
					BlockList: []api.UploadBlockInput{{
						Index:    1,
						Hash:     base64.StdEncoding.EncodeToString(wrongSum[:]),
						Verifier: &api.VerifierToken{Token: computeVerifier(t, ver.VerificationCode, blk)},
					}},
				})
				if err != nil {
					t.Fatalf("RequestBlockUpload: %v", err)
				}

				return client.UploadBlock(ctx, links.UploadLinks[0].BareURL, links.UploadLinks[0].Token, blk)
			},
		},
		{
			name: "manifest signature with reversed digest order rejected",
			run: func(t *testing.T, srv *drivetest.Server, client *api.Client) error {

				t.Helper()

				ctx := t.Context()
				blk1, ckp := crypto.encryptBlock(t, []byte("block-1"), packet.AEADGCM)
				blk2, _ := crypto.encryptBlock(t, []byte("block-2"), packet.AEADGCM)
				fr, err := client.CreateFile(ctx, srv.VolumeID(), &api.CreateFileRequest{
					ParentLinkID:     srv.RootLinkID(),
					Name:             "enc",
					Hash:             "h-bad-manifest",
					MIMEType:         "text/plain",
					ContentKeyPacket: ckp,
					SignatureAddress: "test@proton.me",
				})
				if err != nil {
					t.Fatalf("CreateFile: %v", err)
				}

				ver, err := client.VerificationData(ctx, srv.VolumeID(), fr.File.ID, fr.File.RevisionID)
				if err != nil {
					t.Fatalf("VerificationData: %v", err)
				}

				links, err := client.RequestBlockUpload(ctx, &api.RequestUploadRequest{
					VolumeID:   srv.VolumeID(),
					LinkID:     fr.File.ID,
					RevisionID: fr.File.RevisionID,
					BlockList: []api.UploadBlockInput{
						{Index: 1, Verifier: &api.VerifierToken{Token: computeVerifier(t, ver.VerificationCode, blk1)}},
						{Index: 2, Verifier: &api.VerifierToken{Token: computeVerifier(t, ver.VerificationCode, blk2)}},
					},
				})
				if err != nil {
					t.Fatalf("RequestBlockUpload: %v", err)
				}

				if upErr := client.UploadBlock(ctx, links.UploadLinks[0].BareURL, links.UploadLinks[0].Token, blk1); upErr != nil {
					t.Fatalf("UploadBlock 1: %v", upErr)
				}

				if upErr := client.UploadBlock(ctx, links.UploadLinks[1].BareURL, links.UploadLinks[1].Token, blk2); upErr != nil {
					t.Fatalf("UploadBlock 2: %v", upErr)
				}

				// Sign digests in reversed order (blk2, blk1) instead of (blk1, blk2).
				return client.CommitRevision(ctx, srv.VolumeID(), fr.File.ID, fr.File.RevisionID, api.CommitRevisionRequest{
					ManifestSignature: crypto.signManifest(t, [][]byte{blk2, blk1}),
					SignatureAddress:  "test@proton.me",
					XAttr:             "ok",
				})
			},
		},
		{
			name: "XAttr over 65535 characters rejected on commit",
			run: func(t *testing.T, srv *drivetest.Server, client *api.Client) error {

				t.Helper()

				ctx := t.Context()
				_, ckp := crypto.encryptBlock(t, nil, packet.AEADGCM)
				fr, err := client.CreateFile(ctx, srv.VolumeID(), &api.CreateFileRequest{
					ParentLinkID:     srv.RootLinkID(),
					Name:             "enc",
					Hash:             "h-big-xattr",
					MIMEType:         "text/plain",
					ContentKeyPacket: ckp,
					SignatureAddress: "test@proton.me",
				})
				if err != nil {
					t.Fatalf("CreateFile: %v", err)
				}

				return client.CommitRevision(ctx, srv.VolumeID(), fr.File.ID, fr.File.RevisionID, api.CommitRevisionRequest{
					ManifestSignature: crypto.signManifest(t, nil),
					SignatureAddress:  "test@proton.me",
					XAttr:             strings.Repeat("a", 65536),
				})
			},
		},
		{
			name: "revision SEIPD v1 on a SEIPD v2 file rejected",
			run: func(t *testing.T, srv *drivetest.Server, client *api.Client) error {

				t.Helper()

				ctx := t.Context()
				blkV2, ckp := crypto.encryptBlock(t, []byte("v2 content"), packet.AEADGCM)
				fr, err := client.CreateFile(ctx, srv.VolumeID(), &api.CreateFileRequest{
					ParentLinkID:     srv.RootLinkID(),
					Name:             "enc",
					Hash:             "h-seipd-mismatch",
					MIMEType:         "text/plain",
					ContentKeyPacket: ckp,
					SignatureAddress: "test@proton.me",
				})
				if err != nil {
					t.Fatalf("CreateFile: %v", err)
				}

				ver1, err := client.VerificationData(ctx, srv.VolumeID(), fr.File.ID, fr.File.RevisionID)
				if err != nil {
					t.Fatalf("VerificationData 1: %v", err)
				}

				links1, err := client.RequestBlockUpload(ctx, &api.RequestUploadRequest{
					VolumeID:   srv.VolumeID(),
					LinkID:     fr.File.ID,
					RevisionID: fr.File.RevisionID,
					BlockList: []api.UploadBlockInput{{
						Index:    1,
						Verifier: &api.VerifierToken{Token: computeVerifier(t, ver1.VerificationCode, blkV2)},
					}},
				})
				if err != nil {
					t.Fatalf("RequestBlockUpload 1: %v", err)
				}

				if upErr := client.UploadBlock(ctx, links1.UploadLinks[0].BareURL, links1.UploadLinks[0].Token, blkV2); upErr != nil {
					t.Fatalf("UploadBlock 1: %v", upErr)
				}

				commitReq := api.CommitRevisionRequest{
					ManifestSignature: crypto.signManifest(t, [][]byte{blkV2}),
					SignatureAddress:  "test@proton.me",
					XAttr:             "ok",
				}
				if commitErr := client.CommitRevision(ctx, srv.VolumeID(), fr.File.ID, fr.File.RevisionID, commitReq); commitErr != nil {
					t.Fatalf("CommitRevision 1: %v", commitErr)
				}

				// Now create a second revision and try uploading a legacy SEIPD v1 block.
				rev2, err := client.CreateRevision(ctx, srv.VolumeID(), fr.File.ID, api.CreateRevisionRequest{
					CurrentRevisionID: fr.File.RevisionID,
				})
				if err != nil {
					t.Fatalf("CreateRevision: %v", err)
				}

				ver2, err := client.VerificationData(ctx, srv.VolumeID(), fr.File.ID, rev2.Revision.ID)
				if err != nil {
					t.Fatalf("VerificationData 2: %v", err)
				}

				blkV1, _ := crypto.encryptBlock(t, []byte("v1 content"), 0)
				links2, err := client.RequestBlockUpload(ctx, &api.RequestUploadRequest{
					VolumeID:   srv.VolumeID(),
					LinkID:     fr.File.ID,
					RevisionID: rev2.Revision.ID,
					BlockList: []api.UploadBlockInput{{
						Index:    1,
						Verifier: &api.VerifierToken{Token: computeVerifier(t, ver2.VerificationCode, blkV1)},
					}},
				})
				if err != nil {
					t.Fatalf("RequestBlockUpload 2: %v", err)
				}

				return client.UploadBlock(ctx, links2.UploadLinks[0].BareURL, links2.UploadLinks[0].Token, blkV1)
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {

			t.Parallel()

			srv := drivetest.New(&drivetest.Config{VerifierKeyring: crypto.keyring})
			t.Cleanup(srv.Close)

			client := srv.Client(&api.ClientConfig{Gate: fastGate()})

			err := tc.run(t, srv, client)
			if err == nil {
				t.Fatalf("%s: got nil error, want strict-mode rejection", tc.name)
			}

			var apiErr *drive.APIError
			if !errors.As(err, &apiErr) || apiErr.Status != http.StatusUnprocessableEntity {
				t.Fatalf("%s: error = %v, want 422 APIError", tc.name, err)
			}
		})
	}
}

// TestEmptyFileCommitAndExactXAttrLimit verifies that an empty file with no
// blocks and an XAttr of exactly 65,535 characters commits in strict mode.
func TestEmptyFileCommitAndExactXAttrLimit(t *testing.T) {

	t.Parallel()
	testutil.CheckGoroutines(t)

	crypto := newTestCrypto(t)
	srv := drivetest.New(&drivetest.Config{VerifierKeyring: crypto.keyring})
	t.Cleanup(srv.Close)

	client := srv.Client(&api.ClientConfig{Gate: fastGate()})
	ctx := t.Context()

	_, ckp := crypto.encryptBlock(t, nil, packet.AEADGCM)
	fr, err := client.CreateFile(ctx, srv.VolumeID(), &api.CreateFileRequest{
		ParentLinkID:     srv.RootLinkID(),
		Name:             "enc-empty",
		Hash:             "empty-hash",
		MIMEType:         "application/octet-stream",
		ContentKeyPacket: ckp,
		SignatureAddress: "test@proton.me",
	})
	if err != nil {
		t.Fatalf("CreateFile: %v", err)
	}

	commitReq := api.CommitRevisionRequest{
		ManifestSignature: crypto.signManifest(t, nil),
		SignatureAddress:  "test@proton.me",
		XAttr:             strings.Repeat("x", 65535),
	}
	if commitErr := client.CommitRevision(ctx, srv.VolumeID(), fr.File.ID, fr.File.RevisionID, commitReq); commitErr != nil {
		t.Fatalf("CommitRevision(empty, 65535 XAttr) error = %v", commitErr)
	}
}

// TestConcurrentClientRequests verifies concurrent race-free folder creates
// through Client and drivetest.Server.
func TestConcurrentClientRequests(t *testing.T) {

	t.Parallel()
	testutil.CheckGoroutines(t)

	srv := drivetest.New(nil)
	t.Cleanup(srv.Close)

	client := srv.Client(&api.ClientConfig{Gate: fastGate()})
	ctx := t.Context()

	const workers = 16
	var wg sync.WaitGroup
	errs := make(chan error, workers)

	for i := range workers {
		wg.Go(func() {

			_, err := client.CreateFolder(ctx, srv.VolumeID(), &api.CreateFolderRequest{
				ParentLinkID: srv.RootLinkID(),
				Name:         "enc",
				Hash:         "concurrent-" + strconv.Itoa(i),
			})
			if err != nil {
				errs <- err
			}
		})
	}

	wg.Wait()
	close(errs)

	for err := range errs {
		t.Fatalf("concurrent CreateFolder error = %v", err)
	}
}
