package download_test

import (
	"bytes"
	"context"
	"crypto/sha1" //nolint:gosec // G505: Proton Drive XAttr uses SHA-1 content digests
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jonreyna/neutron/internal/drive/account"
	"github.com/jonreyna/neutron/internal/drive/api"
	"github.com/jonreyna/neutron/internal/drive/cryptomodel"
	"github.com/jonreyna/neutron/internal/drive/download"
	"github.com/jonreyna/neutron/internal/drive/drivetest"
	"github.com/jonreyna/neutron/internal/drive/nodes"
	"github.com/jonreyna/neutron/internal/drive/upload"
)

// downloadFixture holds a drivetest server and authenticated drive clients
// for download package tests.
type downloadFixture struct {
	// server is the in-memory fake Proton Drive server.
	server *drivetest.Server
	// nodeStore caches decrypted nodes and unlocked keys.
	nodeStore *nodes.Store
	// uploader uploads test files to server.
	uploader *upload.Client
	// downloader is the download.Client under test.
	downloader *download.Client
	// rootID is the My Files root folder link ID.
	rootID string
}

const (
	// fourMiB is Proton Drive's standard 4 MiB plaintext block size.
	fourMiB = 4 << 20
	// multiBlockFileSize spans three blocks (9 MiB + 123 B) for range tests.
	multiBlockFileSize = 9<<20 + 123
	// testBlockPageSize forces GetRevision pagination across multiple pages.
	testBlockPageSize = 2
	// rangeTailLength is the byte count read in the end-of-file range case.
	rangeTailLength = 500
	// testUsername is the fake Proton username for download tests.
	testUsername = "download-test@proton.me"
	// testPassword is the fake Proton password for download tests.
	testPassword = "download-test-password"
)

// newDownloadFixture creates a drivetest server and clients for download tests.
func newDownloadFixture(t *testing.T) *downloadFixture {

	t.Helper()

	srv := drivetest.New(nil)
	t.Cleanup(srv.Close)

	err := srv.ConfigureAccount(&drivetest.AccountConfig{
		Username: testUsername,
		Password: testPassword,
	})
	if err != nil {
		t.Fatalf("ConfigureAccount: %v", err)
	}

	ctx := t.Context()
	sess, err := account.Login(ctx, account.LoginInput{
		ClientConfig: &api.ClientConfig{BaseURL: srv.URL()},
		Username:     testUsername,
		Password:     func(context.Context) ([]byte, error) { return []byte(testPassword), nil },
	})
	if err != nil {
		t.Fatalf("account.Login: %v", err)
	}

	apiClient := srv.Client(nil)
	apiClient.SetCredentials(api.Credentials{
		UID:         sess.UID,
		AccessToken: sess.AccessToken,
	})

	keyrings, err := account.Unlock(ctx, apiClient, sess.KeyPassphrase)
	if err != nil {
		t.Fatalf("account.Unlock: %v", err)
	}

	nodeStore, err := nodes.New(&nodes.Config{
		API:      apiClient,
		Keyrings: keyrings,
	})
	if err != nil {
		t.Fatalf("nodes.New: %v", err)
	}

	root, err := nodeStore.Root(ctx)
	if err != nil {
		t.Fatalf("nodeStore.Root: %v", err)
	}

	uploader, err := upload.New(&upload.Config{
		API:   apiClient,
		Nodes: nodeStore,
	})
	if err != nil {
		t.Fatalf("upload.New: %v", err)
	}

	downloader, err := download.New(&download.Config{
		API:      apiClient,
		Nodes:    nodeStore,
		PageSize: testBlockPageSize,
	})
	if err != nil {
		t.Fatalf("download.New: %v", err)
	}

	return &downloadFixture{
		server:     srv,
		nodeStore:  nodeStore,
		uploader:   uploader,
		downloader: downloader,
		rootID:     root.ID,
	}
}

// TestNewValidation checks required Config fields on download.New.
func TestNewValidation(t *testing.T) {

	t.Parallel()

	if _, err := download.New(nil); !errors.Is(err, download.ErrMissingAPI) {
		t.Fatalf("New(nil) err = %v, want ErrMissingAPI", err)
	}

	srv := drivetest.New(nil)
	t.Cleanup(srv.Close)

	if _, err := download.New(&download.Config{API: srv.Client(nil)}); !errors.Is(err, download.ErrMissingNodes) {
		t.Fatalf("New(missing nodes) err = %v, want ErrMissingNodes", err)
	}
}

// TestOpenFullAndRangeReadsAcrossBlockBoundaries verifies full downloads,
// manifest verification, and minimal-block byte-range reads across boundaries.
func TestOpenFullAndRangeReadsAcrossBlockBoundaries(t *testing.T) {

	t.Parallel()

	fx := newDownloadFixture(t)
	ctx := t.Context()

	data := deterministicBytes(multiBlockFileSize)
	mtime := time.Date(2025, time.April, 15, 12, 30, 45, 0, time.UTC)
	uploaded := uploadBytes(ctx, t, fx.uploader, fx.rootID, "big.bin", data, mtime)

	r, err := fx.downloader.Open(ctx, uploaded.ID, 0, -1)
	if err != nil {
		t.Fatalf("Open full: %v", err)
	}

	got, err := io.ReadAll(r)
	if err != nil {
		t.Fatalf("ReadAll full: %v", err)
	}

	if err := r.Close(); err != nil {
		t.Fatalf("Close full: %v", err)
	}

	if !bytes.Equal(got, data) {
		t.Fatalf("full download length=%d mismatch", len(got))
	}

	if r.ManifestVerifyErr() != nil {
		t.Fatalf("ManifestVerifyErr = %v, want nil", r.ManifestVerifyErr())
	}

	attrs := r.Attributes()
	wantSHA1 := sha1Hex(data)
	if !attrs.HasSize || attrs.Size != int64(len(data)) || attrs.SHA1 != wantSHA1 {
		t.Fatalf("attrs = %+v, want size=%d sha1=%s", attrs, len(data), wantSHA1)
	}

	if !attrs.ModTimeFromXAttr || !attrs.ModTime.Equal(mtime) {
		t.Fatalf("ModTime = %v (fromXAttr=%v), want %v", attrs.ModTime, attrs.ModTimeFromXAttr, mtime)
	}

	assertRangeCases(ctx, t, fx, uploaded.ID, data)
}

// assertRangeCases verifies byte-range reads across single blocks, block
// boundaries, EOF clamping, empty ranges, and minimal block fetches.
func assertRangeCases(
	ctx context.Context,
	t *testing.T,
	fx *downloadFixture,
	fileID string,
	data []byte,
) {

	t.Helper()

	cases := []struct {
		name           string
		offset         int64
		length         int64
		want           []byte
		wantStorageGet int
	}{
		{
			name:           "cross first block boundary",
			offset:         fourMiB - 17,
			length:         64,
			want:           data[fourMiB-17 : fourMiB-17+64],
			wantStorageGet: 2,
		},
		{
			name:           "middle of second block only",
			offset:         fourMiB + 1024,
			length:         2048,
			want:           data[fourMiB+1024 : fourMiB+1024+2048],
			wantStorageGet: 1,
		},
		{
			name:           "cross second to third block to EOF",
			offset:         2*fourMiB - 50,
			length:         -1,
			want:           data[2*fourMiB-50:],
			wantStorageGet: 2,
		},
		{
			name:           "length clamped past EOF",
			offset:         int64(len(data)) - rangeTailLength,
			length:         rangeTailLength * 4,
			want:           data[len(data)-rangeTailLength:],
			wantStorageGet: 1,
		},
		{
			name:           "zero length reads no blocks",
			offset:         100,
			length:         0,
			want:           nil,
			wantStorageGet: 0,
		},
		{
			name:           "offset past EOF reads no blocks",
			offset:         int64(len(data)) + 10,
			length:         100,
			want:           nil,
			wantStorageGet: 0,
		},
	}

	for _, tc := range cases {
		fx.server.ResetRequests()

		r, err := fx.downloader.Open(ctx, fileID, tc.offset, tc.length)
		if err != nil {
			t.Fatalf("%s: Open(%d, %d): %v", tc.name, tc.offset, tc.length, err)
		}

		got, err := io.ReadAll(r)
		closeChecked(t, r)
		if err != nil {
			t.Fatalf("%s: ReadAll: %v", tc.name, err)
		}

		if !bytes.Equal(got, tc.want) {
			t.Fatalf("%s: got %d bytes, want %d bytes", tc.name, len(got), len(tc.want))
		}

		gets := countStorageGets(fx.server.Requests())
		if gets != tc.wantStorageGet {
			t.Fatalf("%s: storage GETs = %d, want %d", tc.name, gets, tc.wantStorageGet)
		}
	}
}

// TestAttributesMissingModTimeFallbackAndEmptyFile verifies empty-file
// downloads and the server-timestamp fallback for rclone#10467-style XAttr.
func TestAttributesMissingModTimeFallbackAndEmptyFile(t *testing.T) {

	t.Parallel()

	fx := newDownloadFixture(t)
	ctx := t.Context()

	emptyNode := uploadBytes(ctx, t, fx.uploader, fx.rootID, "empty.txt", nil, time.Now().UTC())
	r, err := fx.downloader.Open(ctx, emptyNode.ID, 0, -1)
	if err != nil {
		t.Fatalf("Open empty: %v", err)
	}

	got, err := io.ReadAll(r)
	closeChecked(t, r)
	if err != nil || len(got) != 0 {
		t.Fatalf("empty ReadAll = (%d bytes, %v), want (0, nil)", len(got), err)
	}

	data := []byte("hello without mtime")
	node := uploadBytes(ctx, t, fx.uploader, fx.rootID, "nomtime.txt", data, time.Now().UTC())

	entry, err := fx.nodeStore.GetEntry(ctx, node.ID)
	if err != nil {
		t.Fatalf("GetEntry: %v", err)
	}

	addr, err := fx.nodeStore.SigningAddress(ctx)
	if err != nil {
		t.Fatalf("SigningAddress: %v", err)
	}

	model := cryptomodel.New(nil)
	armored, err := model.EncryptXAttr(&cryptomodel.EncryptXAttrInput{
		XAttr: &cryptomodel.XAttr{
			Size:       int64(len(data)),
			HasSize:    true,
			BlockSizes: []int64{int64(len(data))},
			SHA1:       sha1Hex(data),
		},
		NodeKey:    entry.Keys.Key,
		SigningKey: addr.Keyring.Keys[0],
	})
	if err != nil {
		t.Fatalf("EncryptXAttr: %v", err)
	}

	if !fx.server.SetRevisionXAttr(node.ID, "", armored) {
		t.Fatal("SetRevisionXAttr returned false")
	}

	fx.nodeStore.Invalidate(node.ID)

	attrs, err := fx.downloader.Attributes(ctx, node.ID)
	if err != nil {
		t.Fatalf("Attributes: %v", err)
	}

	if attrs.ModTimeFromXAttr {
		t.Fatal("ModTimeFromXAttr = true, want false fallback")
	}

	if attrs.ModTime.IsZero() {
		t.Fatal("fallback ModTime is zero")
	}

	if !attrs.HasSize || attrs.Size != int64(len(data)) {
		t.Fatalf("attrs size = (%d, %v), want (%d, true)", attrs.Size, attrs.HasSize, len(data))
	}
}

// TestOpenCorruptedBlockAndErrors verifies range validation, non-file
// rejection, and per-block SHA-256 verification on corrupted blocks.
func TestOpenCorruptedBlockAndErrors(t *testing.T) {

	t.Parallel()

	fx := newDownloadFixture(t)
	ctx := t.Context()

	if _, err := fx.downloader.Open(ctx, fx.rootID, -1, 10); !errors.Is(err, download.ErrInvalidRange) {
		t.Fatalf("Open negative offset err = %v, want ErrInvalidRange", err)
	}

	if _, err := fx.downloader.Open(ctx, fx.rootID, 0, -1); !errors.Is(err, download.ErrNotAFile) {
		t.Fatalf("Open folder err = %v, want ErrNotAFile", err)
	}

	node := uploadBytes(ctx, t, fx.uploader, fx.rootID, "corrupt.bin", []byte("integrity check"), time.Now().UTC())
	if !fx.server.CorruptBlock(node.ID, "", 1) {
		t.Fatal("CorruptBlock returned false")
	}

	r, err := fx.downloader.Open(ctx, node.ID, 0, -1)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { closeChecked(t, r) })

	if _, err := io.ReadAll(r); !errors.Is(err, download.ErrBlockDigestMismatch) {
		t.Fatalf("ReadAll corrupted block err = %v, want ErrBlockDigestMismatch", err)
	}
}

// closeChecked closes c and reports any error to t.
func closeChecked(t *testing.T, c io.Closer) {

	t.Helper()

	if err := c.Close(); err != nil {
		t.Errorf("Close: %v", err)
	}
}

// deterministicBytes generates n non-trivial deterministic bytes.
func deterministicBytes(n int) []byte {

	buf := make([]byte, n)
	const mult = 31
	const add = 17
	for i := range buf {
		buf[i] = byte((i*mult + add) & 0xff)
	}

	return buf
}

// sha1Hex computes the lowercase hex SHA-1 digest of data.
func sha1Hex(data []byte) string {

	//nolint:gosec // G401: Proton Drive XAttr uses SHA-1 content digests
	sum := sha1.Sum(data)
	return hex.EncodeToString(sum[:])
}

// countStorageGets counts GET /storage/blocks/ requests in logs.
func countStorageGets(logs []drivetest.RequestLog) int {

	n := 0
	for _, entry := range logs {
		if entry.Method == http.MethodGet && strings.HasPrefix(entry.Path, "/storage/blocks/") {
			n++
		}
	}

	return n
}

// uploadBytes writes data to a temporary file and uploads it under parentID.
func uploadBytes(
	ctx context.Context,
	t *testing.T,
	uploader *upload.Client,
	parentID string,
	name string,
	data []byte,
	mtime time.Time,
) nodes.Node {

	t.Helper()

	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	if err := os.Chtimes(p, mtime, mtime); err != nil {
		t.Fatalf("Chtimes: %v", err)
	}

	f, err := os.Open(p)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer closeChecked(t, f)

	res, err := uploader.Upload(ctx, parentID, name, f, nil)
	if err != nil {
		t.Fatalf("Upload %s: %v", name, err)
	}

	return res.Node
}
