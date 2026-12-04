package upload_test

import (
	"bytes"
	"context"
	"crypto/sha1" //nolint:gosec // G505: Proton Drive XAttr.Common.Digests.SHA1 requires SHA-1
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/jonreyna/neutron/internal/drive/api"
	"github.com/jonreyna/neutron/internal/drive/cryptomodel"
	"github.com/jonreyna/neutron/internal/drive/drivetest"
	"github.com/jonreyna/neutron/internal/drive/nodes"
	"github.com/jonreyna/neutron/internal/drive/upload"
	"github.com/jonreyna/neutron/internal/pgp/packet"
	"github.com/jonreyna/neutron/internal/testutil"
)

const (
	// storagePrefix is the fake server's block upload path.
	storagePrefix = "/storage/blocks/"
	// blocksPath is the storage URL request route.
	blocksPath = "/drive/blocks"
	// deleteMultipleSuffix ends the permanent-delete route.
	deleteMultipleSuffix = "/delete_multiple"
	// prepareRetainedSlack is the fixed memory a prepared file may hold
	// beyond its ciphertext's plaintext size: keys, armored strings, and
	// AEAD framing.
	prepareRetainedSlack = 256 * kib
	// prepareAllocFactor bounds transient allocations per plaintext byte:
	// the read buffer, the ciphertext, and the trial decrypt's plaintext,
	// with room for the extra copies the race detector makes.
	prepareAllocFactor = 5
	// prepareAllocSlack bounds fixed transient allocations per file, mostly
	// key generation and the zlib writer that compresses the XAttr, which
	// is new each time here because collectTwice empties the pool.
	prepareAllocSlack = 2 * mib
)

// TestUploadCommitsAtBlockBoundaries uploads files around the 4 MiB block
// size and checks the committed revision decrypts to the original bytes with
// a matching XAttr.
func TestUploadCommitsAtBlockBoundaries(t *testing.T) {

	t.Parallel()

	mtime := time.Date(2026, time.November, 30, 8, 15, 42, 123000000, time.UTC)
	tests := []struct {
		name   string
		size   int
		blocks int
	}{
		{name: "empty file", size: 0, blocks: 0},
		{name: "one byte", size: 1, blocks: 1},
		{name: "1 KiB", size: kib, blocks: 1},
		{name: "exactly one block", size: upload.BlockSize, blocks: 1},
		{name: "one block plus one byte", size: upload.BlockSize + 1, blocks: 2},
		{name: "6 MiB", size: 6 * mib, blocks: 2},
		{name: "exactly two blocks", size: 2 * upload.BlockSize, blocks: 2},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {

			t.Parallel()

			fx := newTestFixture(t)
			up := fx.newUploader(t, &upload.Config{Tool: "test@v0"})
			f, data := writeTestFile(t, tc.size, mtime)

			res, err := up.Upload(t.Context(), fx.rootID, "file.bin", f, nil)
			if err != nil {
				t.Fatalf("Upload: %v", err)
			}

			sum := sha1.Sum(data) //nolint:gosec // G401: Proton Drive requires SHA-1
			if res.Size != int64(tc.size) || res.Blocks != tc.blocks || res.SHA1 != hex.EncodeToString(sum[:]) {
				t.Fatalf("Result = size %d, %d blocks, sha1 %s; want %d, %d, %x",
					res.Size, res.Blocks, res.SHA1, tc.size, tc.blocks, sum)
			}

			if res.Node.ActiveRevisionID != res.RevisionID || res.Node.Name != "file.bin" {
				t.Fatalf("Node = %+v, want active revision %s named file.bin", res.Node, res.RevisionID)
			}

			wantWriter := cryptomodel.WriterIdentity{
				Tool:   "test@v0",
				Model:  cryptomodel.CurrentModelID,
				Format: cryptomodel.CurrentWriterFormatVersion,
			}
			if res.Writer != wantWriter {
				t.Fatalf("Writer = %+v, want %+v", res.Writer, wantWriter)
			}

			fx.assertReadBack(t, &res, data, mtime)
		})
	}
}

// TestUploadBatchesStorageRequests checks that storage URLs are requested
// BatchSize blocks at a time.
func TestUploadBatchesStorageRequests(t *testing.T) {

	t.Parallel()

	tests := []struct {
		name      string
		size      int
		batchSize int
		requests  int
	}{
		{name: "two blocks in batches of one", size: upload.BlockSize + 1, batchSize: 1, requests: 2},
		{name: "two blocks in one default batch", size: upload.BlockSize + 1, batchSize: 0, requests: 1},
		{name: "three blocks in batches of two", size: 2*upload.BlockSize + 1, batchSize: 2, requests: 2},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {

			t.Parallel()

			fx := newTestFixture(t)
			up := fx.newUploader(t, &upload.Config{BatchSize: tc.batchSize, InFlight: 1, EncryptAhead: 1})
			f, data := writeTestFile(t, tc.size, time.Time{})

			fx.srv.ResetRequests()

			res, err := up.Upload(t.Context(), fx.rootID, "batched.bin", f, nil)
			if err != nil {
				t.Fatalf("Upload: %v", err)
			}

			if got := fx.requestCount(http.MethodPost, blocksPath); got != tc.requests {
				t.Fatalf("%s requests = %d, want %d", blocksPath, got, tc.requests)
			}

			fx.assertReadBack(t, &res, data, time.Time{})
		})
	}
}

// TestUploadReplaysBlockAfterTransientFailure injects a dropped connection
// or a 502 on the first block POST and checks the replayed block commits.
func TestUploadReplaysBlockAfterTransientFailure(t *testing.T) {

	t.Parallel()

	tests := []struct {
		name  string
		size  int
		fault drivetest.Fault
	}{
		{name: "dropped connection, small file", size: kib, fault: drivetest.FaultDrop(storagePrefix, 1)},
		{name: "502, small file", size: kib, fault: drivetest.FaultBadGateway(storagePrefix, 1)},
		{name: "dropped connection, streamed file", size: 6 * mib, fault: drivetest.FaultDrop(storagePrefix, 1)},
		{name: "502, streamed file", size: 6 * mib, fault: drivetest.FaultBadGateway(storagePrefix, 1)},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {

			t.Parallel()

			fx := newTestFixture(t)
			up := fx.newUploader(t, &upload.Config{})
			f, data := writeTestFile(t, tc.size, time.Time{})

			fx.srv.ResetRequests()
			fx.srv.AddFault(&tc.fault)

			res, err := up.Upload(t.Context(), fx.rootID, "replayed.bin", f, nil)
			if err != nil {
				t.Fatalf("Upload: %v", err)
			}

			if got, want := fx.requestCount(http.MethodPost, storagePrefix), res.Blocks+1; got != want {
				t.Fatalf("block POSTs = %d, want %d (one replay)", got, want)
			}

			fx.assertReadBack(t, &res, data, time.Time{})
		})
	}
}

// TestUploadCancelLeavesNoDraft cancels uploads at their first block POST
// and checks the draft is gone and no goroutine leaked. It does not run in
// parallel because the leak check counts every goroutine in the process.
//
//nolint:paralleltest // CheckGoroutines inspects the process-wide goroutine count
func TestUploadCancelLeavesNoDraft(t *testing.T) {

	tests := []struct {
		name     string
		size     int
		revision bool
	}{
		{name: "small new file", size: kib},
		{name: "streamed new file", size: 6 * mib},
		{name: "small revision", size: kib, revision: true},
		{name: "streamed revision", size: 6 * mib, revision: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {

			testutil.CheckGoroutines(t)

			fx := newTestFixture(t)
			f, _ := writeTestFile(t, tc.size, time.Time{})

			var fileID string
			if tc.revision {
				first, _ := writeTestFile(t, kib, time.Time{})
				res, err := fx.newUploader(t, &upload.Config{}).Upload(t.Context(), fx.rootID, "cancel.bin", first, nil)
				if err != nil {
					t.Fatalf("seed Upload: %v", err)
				}

				fileID = res.Node.ID
			}

			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()

			transport := &cancelTransport{
				base:   &http.Transport{},
				prefix: storagePrefix,
				cancel: cancel,
			}
			t.Cleanup(transport.base.CloseIdleConnections)

			up := fx.newUploader(t, &upload.Config{API: fx.newAPIClient(&http.Client{Transport: transport})})

			_, err := uploadOrRevise(ctx, up, fx.rootID, fileID, f)
			if !errors.Is(err, context.Canceled) {
				t.Fatalf("upload err = %v, want context.Canceled", err)
			}

			// A different client would see this client's draft as a
			// conflict, so its success proves the draft is gone.
			other := fx.newUploader(t, &upload.Config{ClientUID: "other-client"})
			if _, err := uploadOrRevise(t.Context(), other, fx.rootID, fileID, f); err != nil {
				t.Fatalf("upload after cancel: %v", err)
			}
		})
	}
}

// uploadOrRevise uploads f as cancel.bin under parentID, or as a new
// revision of fileID when fileID is set.
//
//nolint:wrapcheck // returns upload's errors unchanged so tests match them with errors.Is and errors.As
func uploadOrRevise(ctx context.Context, up *upload.Client, parentID, fileID string, f *os.File) (upload.Result, error) {

	if fileID != "" {
		return up.UploadRevision(ctx, fileID, f, nil)
	}

	return up.Upload(ctx, parentID, "cancel.bin", f, nil)
}

// TestUploadRevisionKeepsContentFormat uploads revisions to AEAD and legacy
// files and checks each keeps its file's SEIPD version; the strict server
// rejects a revision whose blocks change it.
func TestUploadRevisionKeepsContentFormat(t *testing.T) {

	t.Parallel()

	tests := []struct {
		name     string
		legacy   bool
		size     int
		wantAEAD packet.AEADAlgorithm
	}{
		{name: "AEAD file, small revision", size: kib, wantAEAD: packet.AEADGCM},
		{name: "AEAD file, streamed revision", size: 6 * mib, wantAEAD: packet.AEADGCM},
		{name: "legacy file, small revision", legacy: true, size: kib, wantAEAD: 0},
		{name: "legacy file, empty revision", legacy: true, size: 0, wantAEAD: 0},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {

			t.Parallel()

			fx := newTestFixture(t)
			writer := fx.newUploader(t, &upload.Config{Crypto: cryptomodel.New(&cryptomodel.ModelConfig{LegacyMode: tc.legacy})})
			first, _ := writeTestFile(t, kib, time.Time{})

			created, err := writer.Upload(t.Context(), fx.rootID, "doc.txt", first, &upload.Options{MIMEType: "text/plain"})
			if err != nil {
				t.Fatalf("Upload: %v", err)
			}

			second, data := writeTestFile(t, tc.size, time.Time{})
			res, err := fx.newUploader(t, &upload.Config{}).UploadRevision(t.Context(), created.Node.ID, second, nil)
			if err != nil {
				t.Fatalf("UploadRevision: %v", err)
			}

			if res.RevisionID == created.RevisionID || res.Node.ActiveRevisionID != res.RevisionID {
				t.Fatalf("revision %s, node active %s, first %s", res.RevisionID, res.Node.ActiveRevisionID, created.RevisionID)
			}

			if got := contentKeyMode(t, fx, res.Node.ID); got != tc.wantAEAD {
				t.Fatalf("content key AEAD = %d, want %d", got, tc.wantAEAD)
			}

			fx.assertReadBack(t, &res, data, time.Time{})
		})
	}
}

// contentKeyMode returns the AEAD mode of fileID's content session key.
func contentKeyMode(t *testing.T, fx *testFixture, fileID string) packet.AEADAlgorithm {

	t.Helper()

	entry, err := fx.newStore(t, fx.client).GetEntry(t.Context(), fileID)
	if err != nil {
		t.Fatalf("GetEntry: %v", err)
	}

	key, err := cryptomodel.New(nil).DecryptContentKey(&cryptomodel.DecryptContentKeyInput{
		Base64Packet: entry.Node.ContentKeyPacket,
		NodeKey:      entry.Keys.Key,
	})
	if err != nil {
		t.Fatalf("DecryptContentKey: %v", err)
	}

	return key.SessionKey.AEAD
}

// TestUploadLogsNoKeyMaterial checks failure-mode row 14: with debug
// logging on, no upload or revision writes the file's content session key,
// node passphrase or the passphrase's session key to the log, in any of
// the encodings a careless log line would use.
func TestUploadLogsNoKeyMaterial(t *testing.T) {

	t.Parallel()

	tests := []struct {
		name     string
		size     int
		revision bool
	}{
		{name: "small new file", size: kib},
		{name: "streamed new file", size: 6 * mib},
		{name: "small revision", size: kib, revision: true},
		{name: "streamed revision", size: 6 * mib, revision: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {

			t.Parallel()

			fx := newTestFixture(t)

			var logs bytes.Buffer
			logger := slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
			writer := fx.newUploader(t, &upload.Config{Logger: logger})

			first, _ := writeTestFile(t, tc.size, time.Time{})
			res, err := writer.Upload(t.Context(), fx.rootID, "keys.bin", first, &upload.Options{MIMEType: "text/plain"})
			if err != nil {
				t.Fatalf("Upload: %v", err)
			}

			if tc.revision {
				second, _ := writeTestFile(t, tc.size, time.Time{})
				if res, err = writer.UploadRevision(t.Context(), res.Node.ID, second, nil); err != nil {
					t.Fatalf("UploadRevision: %v", err)
				}
			}

			if logs.Len() == 0 {
				t.Fatal("logged nothing at debug level, so the scan would prove nothing")
			}

			got := logs.String()
			for _, secret := range uploadKeyMaterial(t, fx, res.Node.ID) {
				if strings.Contains(got, secret) {
					t.Fatalf("key material %q leaked into the log:\n%s", secret, got)
				}
			}
		})
	}
}

// uploadKeyMaterial returns fileID's content session key, node passphrase
// and passphrase session key in every encoding a log line might use.
func uploadKeyMaterial(t *testing.T, fx *testFixture, fileID string) []string {

	t.Helper()

	entry, err := fx.newStore(t, fx.client).GetEntry(t.Context(), fileID)
	if err != nil {
		t.Fatalf("GetEntry: %v", err)
	}

	key, err := cryptomodel.New(nil).DecryptContentKey(&cryptomodel.DecryptContentKeyInput{
		Base64Packet: entry.Node.ContentKeyPacket,
		NodeKey:      entry.Keys.Key,
	})
	if err != nil {
		t.Fatalf("DecryptContentKey: %v", err)
	}

	keys := [][]byte{key.SessionKey.Key, []byte(entry.Keys.Passphrase)}
	if entry.Keys.PassphraseSessionKey != nil {
		keys = append(keys, entry.Keys.PassphraseSessionKey.Key)
	}

	out := make([]string, 0, 1+5*len(keys))
	out = append(out, entry.Keys.Passphrase)

	for _, k := range keys {
		out = append(out,
			hex.EncodeToString(k),
			strings.ToUpper(hex.EncodeToString(k)),
			base64.StdEncoding.EncodeToString(k),
			base64.RawStdEncoding.EncodeToString(k),
			fmt.Sprintf("%d", k),
		)
	}

	return out
}

// TestUploadConflictNeverOverwrites checks that an upload over an existing
// active file returns its conflict details and leaves it unchanged.
func TestUploadConflictNeverOverwrites(t *testing.T) {

	t.Parallel()

	tests := []struct {
		name string
		size int
	}{
		{name: "small file", size: kib},
		{name: "streamed file", size: 6 * mib},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {

			t.Parallel()

			fx := newTestFixture(t)
			up := fx.newUploader(t, &upload.Config{})
			first, data := writeTestFile(t, kib, time.Time{})

			existing, err := up.Upload(t.Context(), fx.rootID, "same.txt", first, nil)
			if err != nil {
				t.Fatalf("first Upload: %v", err)
			}

			second, _ := writeTestFile(t, tc.size, time.Time{})
			_, err = up.Upload(t.Context(), fx.rootID, "same.txt", second, nil)

			var conflict *api.ConflictError
			if !errors.As(err, &conflict) {
				t.Fatalf("second Upload err = %v, want *api.ConflictError", err)
			}

			if conflict.ExistingID != existing.Node.ID || conflict.ActiveRevisionID != existing.RevisionID {
				t.Fatalf("conflict = %+v, want existing %s revision %s", conflict, existing.Node.ID, existing.RevisionID)
			}

			fx.assertReadBack(t, &existing, data, time.Time{})
		})
	}
}

// TestUploadRecordsMIMEType checks the media type Proton stores for a new
// file: the one in [upload.Options], or else the one its name shows, so the
// web app can preview it.
func TestUploadRecordsMIMEType(t *testing.T) {

	t.Parallel()

	tests := []struct {
		name     string
		fileName string
		size     int
		options  *upload.Options
		want     string
	}{
		{name: "small file by extension", fileName: "report.pdf", size: kib, want: "application/pdf"},
		{name: "streamed file by extension", fileName: "photo.png", size: 6 * mib, want: "image/png"},
		{name: "options win", fileName: "notes.pdf", size: kib, options: &upload.Options{MIMEType: "text/markdown"}, want: "text/markdown"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {

			t.Parallel()

			fx := newTestFixture(t)
			up := fx.newUploader(t, &upload.Config{})
			f, _ := writeTestFile(t, tc.size, time.Time{})

			res, err := up.Upload(t.Context(), fx.rootID, tc.fileName, f, tc.options)
			if err != nil {
				t.Fatalf("Upload: %v", err)
			}

			entry, err := fx.newStore(t, fx.client).GetEntry(t.Context(), res.Node.ID)
			if err != nil {
				t.Fatalf("GetEntry: %v", err)
			}

			if entry.Node.MIMEType != tc.want {
				t.Errorf("MIMEType = %q, want %q", entry.Node.MIMEType, tc.want)
			}
		})
	}
}

// TestUploadLeftoverDraft leaves a draft behind (a block POST fails and so
// does its rollback) and checks that the same ClientUID deletes it and
// retries, while another ClientUID gets the conflict.
func TestUploadLeftoverDraft(t *testing.T) {

	t.Parallel()

	tests := []struct {
		name      string
		revision  bool
		clientUID string
		wantOK    bool
	}{
		{name: "same client deletes leftover file draft", clientUID: "crashed-run", wantOK: true},
		{name: "other client sees file draft conflict", clientUID: "someone-else"},
		{name: "same client deletes leftover revision draft", revision: true, clientUID: "crashed-run", wantOK: true},
		{name: "other client sees revision draft conflict", revision: true, clientUID: "someone-else"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {

			t.Parallel()

			fx := newTestFixture(t)
			f, data := writeTestFile(t, kib, time.Time{})

			fileID := ""
			if tc.revision {
				res, err := fx.newUploader(t, &upload.Config{}).Upload(t.Context(), fx.rootID, "cancel.bin", f, nil)
				if err != nil {
					t.Fatalf("seed Upload: %v", err)
				}

				fileID = res.Node.ID
			}

			leaveDraft(t, fx, fileID, f)

			up := fx.newUploader(t, &upload.Config{ClientUID: tc.clientUID})
			res, err := uploadOrRevise(t.Context(), up, fx.rootID, fileID, f)

			if !tc.wantOK {
				var conflict *api.ConflictError
				if !errors.As(err, &conflict) || conflict.DraftClientUID != "crashed-run" {
					t.Fatalf("err = %v, want conflict with crashed-run's draft", err)
				}

				return
			}

			if err != nil {
				t.Fatalf("upload over leftover draft: %v", err)
			}

			fx.assertReadBack(t, &res, data, time.Time{})
		})
	}
}

// leaveDraft makes an upload by ClientUID "crashed-run" fail at its block
// POST and fail to roll back, leaving its draft on the server.
func leaveDraft(t *testing.T, fx *testFixture, fileID string, f *os.File) {

	t.Helper()

	storageFault := drivetest.FaultCode(storagePrefix, http.StatusUnprocessableEntity, api.CodeInvalidValue, "rejected", 1)
	rollbackFault := drivetest.FaultCode(
		fmt.Sprintf("/drive/v2/volumes/%s%s", fx.srv.VolumeID(), deleteMultipleSuffix),
		http.StatusUnprocessableEntity, api.CodeInvalidValue, "rejected", 1,
	)
	if fileID != "" {
		rollbackFault = drivetest.FaultCode(
			fmt.Sprintf("/drive/v2/volumes/%s/files/%s/revisions/", fx.srv.VolumeID(), fileID),
			http.StatusUnprocessableEntity, api.CodeInvalidValue, "rejected", 1,
		)
		rollbackFault.Method = http.MethodDelete
	}

	fx.srv.AddFault(&storageFault)
	fx.srv.AddFault(&rollbackFault)

	crashed := fx.newUploader(t, &upload.Config{ClientUID: "crashed-run"})
	if _, err := uploadOrRevise(t.Context(), crashed, fx.rootID, fileID, f); err == nil {
		t.Fatal("crashed upload succeeded, want an error")
	}
}

// TestUploadValidation checks the errors returned before any draft exists.
//
//nolint:wrapcheck // the cases return upload's errors unchanged so errors.Is can match them
func TestUploadValidation(t *testing.T) {

	t.Parallel()

	fx := newTestFixture(t)
	up := fx.newUploader(t, &upload.Config{})
	ctx := t.Context()

	small, _ := writeTestFile(t, kib, time.Time{})
	large, _ := writeTestFile(t, upload.BlockSize+1, time.Time{})

	created, err := up.Upload(ctx, fx.rootID, "plain.txt", small, nil)
	if err != nil {
		t.Fatalf("seed Upload: %v", err)
	}

	dir, err := os.Open(t.TempDir())
	if err != nil {
		t.Fatalf("Open dir: %v", err)
	}

	t.Cleanup(func() { closeFile(t, dir) })

	tests := []struct {
		name string
		run  func() error
		want error
	}{
		{name: "directory source", run: func() error {
			_, err := up.Upload(ctx, fx.rootID, "dir", dir, nil)
			return err
		}, want: upload.ErrNotRegularFile},
		{name: "prepare over one block", run: func() error {
			_, err := up.Prepare(ctx, fx.rootID, "large.bin", large, nil)
			return err
		}, want: upload.ErrTooLarge},
		{name: "parent is a file", run: func() error {
			_, err := up.Upload(ctx, created.Node.ID, "child.txt", small, nil)
			return err
		}, want: nodes.ErrNotFolder},
		{name: "revision of a folder", run: func() error {
			_, err := up.UploadRevision(ctx, fx.rootID, small, nil)
			return err
		}, want: upload.ErrNotFile},
		{name: "invalid name", run: func() error {
			_, err := up.Upload(ctx, fx.rootID, "a/b", small, nil)
			return err
		}, want: cryptomodel.ErrInvalidName},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {

			t.Parallel()

			if err := tc.run(); !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
		})
	}
}

// TestNewValidation checks the required Config fields.
func TestNewValidation(t *testing.T) {

	t.Parallel()

	tests := []struct {
		name string
		cfg  *upload.Config
		want error
	}{
		{name: "nil config", cfg: nil, want: upload.ErrMissingAPI},
		{name: "missing api", cfg: &upload.Config{}, want: upload.ErrMissingAPI},
		{name: "missing nodes", cfg: &upload.Config{API: api.NewClient(nil)}, want: upload.ErrMissingNodes},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {

			t.Parallel()

			if _, err := upload.New(tc.cfg); !errors.Is(err, tc.want) {
				t.Fatalf("New err = %v, want %v", err, tc.want)
			}
		})
	}
}

// TestPrepareMemoryTracksFileSize checks that a prepared small file holds
// about its own size in memory (its ciphertext), not a fixed 4 MiB block
// buffer, and that total allocations stay within a fixed multiple of its
// size. It does not run in parallel because it reads process-wide memory
// stats.
//
//nolint:paralleltest // MemStats counts the whole process, so no other test may run alongside
func TestPrepareMemoryTracksFileSize(t *testing.T) {

	fx := newTestFixture(t)
	up := fx.newUploader(t, &upload.Config{})

	// One unmeasured Prepare first pays the process's one-time costs, so
	// the cases measure only what a file holds. The biggest is the mime
	// package loading the system's mime.types on its first lookup (about
	// 480 KiB); encoding/json's per-type caches and the fake server's
	// first connection add the rest. Without it, whichever case runs first
	// in the process fails, which shuffled test order made intermittent.
	warmUp, _ := writeTestFile(t, kib, time.Time{})
	if _, err := up.Prepare(t.Context(), fx.rootID, "warm-up.txt", warmUp, nil); err != nil {
		t.Fatalf("warm-up Prepare: %v", err)
	}

	tests := []struct {
		name string
		size int
	}{
		{name: "1 KiB", size: kib},
		{name: "256 KiB", size: 256 * kib},
		{name: "1 MiB", size: mib},
		{name: "one block", size: upload.BlockSize},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {

			f, _ := writeTestFile(t, tc.size, time.Time{})

			// Load the parent's keys first so the measurement covers only
			// the file itself.
			if _, err := fx.store.GetEntry(t.Context(), fx.rootID); err != nil {
				t.Fatalf("GetEntry: %v", err)
			}

			var before, after runtime.MemStats
			collectTwice()
			runtime.ReadMemStats(&before)

			p, err := up.Prepare(t.Context(), fx.rootID, "measured.bin", f, nil)
			if err != nil {
				t.Fatalf("Prepare: %v", err)
			}

			collectTwice()
			runtime.ReadMemStats(&after)
			runtime.KeepAlive(p)

			size := uint64(tc.size)                                      //nolint:gosec // G115: test sizes are small and positive
			retained := int64(after.HeapAlloc) - int64(before.HeapAlloc) //nolint:gosec // G115: heap sizes fit in int64
			allocated := after.TotalAlloc - before.TotalAlloc
			t.Logf("Prepare(%d bytes) retained %d bytes, allocated %d bytes", tc.size, retained, allocated)

			if maxRetained := int64(size) + prepareRetainedSlack; retained > maxRetained { //nolint:gosec // G115: see above
				t.Fatalf("Prepare(%d bytes) retained %d bytes, want at most %d", tc.size, retained, maxRetained)
			}

			if maxAllocated := prepareAllocFactor*size + prepareAllocSlack; allocated > maxAllocated {
				t.Fatalf("Prepare(%d bytes) allocated %d bytes, want at most %d", tc.size, allocated, maxAllocated)
			}

			if p.Size() != int64(tc.size) || p.EncryptedSize() < int64(tc.size) {
				t.Fatalf("Size, EncryptedSize = %d, %d; want %d and at least that", p.Size(), p.EncryptedSize(), tc.size)
			}
		})
	}
}

// collectTwice runs the garbage collector twice. A [sync.Pool] keeps idle
// items, such as the pooled zlib writer that compresses the XAttr, through
// one collection and frees them in the next; they belong to the process,
// not to a prepared file, so a measurement after one collection would
// count them.
//
//nolint:revive // call-to-gc: measuring retained memory needs full collections
func collectTwice() {

	runtime.GC()
	runtime.GC()
}
