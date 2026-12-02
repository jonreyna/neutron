package upload_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/jonreyna/neutron/internal/drive/account"
	"github.com/jonreyna/neutron/internal/drive/api"
	"github.com/jonreyna/neutron/internal/drive/cryptomodel"
	"github.com/jonreyna/neutron/internal/drive/drivetest"
	"github.com/jonreyna/neutron/internal/drive/nodes"
	"github.com/jonreyna/neutron/internal/drive/upload"
)

// testFixture bundles a strict fake Drive server, an authenticated API
// client, unlocked keyrings, a node store, and the root folder ID.
type testFixture struct {
	// srv is the in-memory fake Proton Drive server.
	srv *drivetest.Server
	// session holds the login tokens for building more API clients.
	session account.Session
	// client is the authenticated API client talking to srv.
	client *api.Client
	// keyrings holds the unlocked account keys.
	keyrings *account.Keyrings
	// store is the node store shared by uploaders built from the fixture.
	store *nodes.Store
	// rootID is the My Files root folder.
	rootID string
}

const (
	// testUsername is the throwaway account configured on drivetest.
	testUsername = "upload-test@proton.me"
	// testPassword is the throwaway account password configured on drivetest.
	testPassword = "upload-test-password"
	// kib is one kibibyte.
	kib = 1 << 10
	// mib is one mebibyte.
	mib = 1 << 20
)

// newTestFixture boots a strict drivetest server and logs in.
func newTestFixture(t *testing.T) *testFixture {

	t.Helper()

	srv := drivetest.New(nil)
	t.Cleanup(srv.Close)

	err := srv.ConfigureAccount(&drivetest.AccountConfig{Username: testUsername, Password: testPassword})
	if err != nil {
		t.Fatalf("ConfigureAccount: %v", err)
	}

	ctx := t.Context()
	sess, err := account.Login(ctx, account.LoginInput{
		Username:     testUsername,
		Password:     func(context.Context) ([]byte, error) { return []byte(testPassword), nil },
		ClientConfig: &api.ClientConfig{BaseURL: srv.URL()},
	})
	if err != nil {
		t.Fatalf("account.Login: %v", err)
	}

	fx := &testFixture{srv: srv, session: sess}
	fx.client = fx.newAPIClient(nil)

	fx.keyrings, err = account.Unlock(ctx, fx.client, sess.KeyPassphrase)
	if err != nil {
		t.Fatalf("account.Unlock: %v", err)
	}

	fx.store = fx.newStore(t, fx.client)

	root, err := fx.store.Root(ctx)
	if err != nil {
		t.Fatalf("Root: %v", err)
	}

	fx.rootID = root.ID

	return fx
}

// newAPIClient returns an authenticated API client using httpClient, or the
// server's own client when nil.
func (fx *testFixture) newAPIClient(httpClient *http.Client) *api.Client {

	return fx.srv.Client(&api.ClientConfig{
		HTTPClient:  httpClient,
		Credentials: api.Credentials{UID: fx.session.UID, AccessToken: fx.session.AccessToken},
	})
}

// newStore returns a node store with an empty cache over client.
func (fx *testFixture) newStore(t *testing.T, client *api.Client) *nodes.Store {

	t.Helper()

	store, err := nodes.New(&nodes.Config{API: client, Keyrings: fx.keyrings})
	if err != nil {
		t.Fatalf("nodes.New: %v", err)
	}

	return store
}

// newUploader returns an upload client over fx.client and fx.store,
// overriding the API client, ClientUID, and crypto model from cfg.
func (fx *testFixture) newUploader(t *testing.T, cfg *upload.Config) *upload.Client {

	t.Helper()

	if cfg.API == nil {
		cfg.API = fx.client
		cfg.Nodes = fx.store
	}

	if cfg.Nodes == nil {
		cfg.Nodes = fx.newStore(t, cfg.API)
	}

	c, err := upload.New(cfg)
	if err != nil {
		t.Fatalf("upload.New: %v", err)
	}

	return c
}

// readBack downloads and decrypts the committed revision in res through a
// cold node store and returns its plaintext and decrypted XAttr.
func (fx *testFixture) readBack(t *testing.T, res *upload.Result) ([]byte, cryptomodel.XAttr) {

	t.Helper()

	ctx := t.Context()
	model := cryptomodel.New(nil)

	entry, err := fx.newStore(t, fx.client).GetEntry(ctx, res.Node.ID)
	if err != nil {
		t.Fatalf("GetEntry(%s): %v", res.Node.ID, err)
	}

	key, err := model.DecryptContentKey(&cryptomodel.DecryptContentKeyInput{
		Base64Packet:     entry.Node.ContentKeyPacket,
		ArmoredSignature: entry.Node.ContentKeyPacketSignature,
		NodeKey:          entry.Keys.Key,
	})
	if err != nil {
		t.Fatalf("DecryptContentKey: %v", err)
	}

	rev, err := fx.client.GetRevision(ctx, fx.srv.VolumeID(), res.Node.ID, res.RevisionID, api.GetRevisionParams{})
	if err != nil {
		t.Fatalf("GetRevision: %v", err)
	}

	blocks := slices.Clone(rev.Revision.Blocks)
	slices.SortFunc(blocks, func(a, b api.BlockInfo) int { return a.Index - b.Index })

	var plaintext []byte
	for _, blk := range blocks {
		ciphertext, dlErr := fx.client.DownloadBlock(ctx, blk.BareURL, blk.Token)
		if dlErr != nil {
			t.Fatalf("DownloadBlock(%d): %v", blk.Index, dlErr)
		}

		part, decErr := model.DecryptBlock(ciphertext, key.SessionKey)
		if decErr != nil {
			t.Fatalf("DecryptBlock(%d): %v", blk.Index, decErr)
		}

		plaintext = append(plaintext, part...)
	}

	xattr, err := model.DecryptXAttr(&cryptomodel.DecryptXAttrInput{
		ArmoredXAttr: rev.Revision.XAttr,
		NodeKey:      entry.Keys.Key,
	})
	if err != nil {
		t.Fatalf("DecryptXAttr: %v", err)
	}

	return plaintext, xattr.XAttr
}

// requestCount counts recorded requests whose method is method and whose
// path starts with prefix.
func (fx *testFixture) requestCount(method, prefix string) int {

	n := 0
	for _, r := range fx.srv.Requests() {
		if r.Method == method && len(r.Path) >= len(prefix) && r.Path[:len(prefix)] == prefix {
			n++
		}
	}

	return n
}

// writeTestFile writes size random bytes to a new file with modification
// time mtime and returns the open file and its contents.
func writeTestFile(t *testing.T, size int, mtime time.Time) (*os.File, []byte) {

	t.Helper()

	data := make([]byte, size)
	if _, err := rand.Read(data); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}

	path := filepath.Join(t.TempDir(), "data.bin")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	if !mtime.IsZero() {
		if err := os.Chtimes(path, mtime, mtime); err != nil {
			t.Fatalf("Chtimes: %v", err)
		}
	}

	f, err := os.Open(path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}

	t.Cleanup(func() { closeFile(t, f) })

	return f, data
}

// closeFile closes f and reports a failure on t.
func closeFile(t *testing.T, f *os.File) {

	t.Helper()

	if err := f.Close(); err != nil {
		t.Errorf("Close %s: %v", f.Name(), err)
	}
}

// assertReadBack checks that res downloads and decrypts to want with a
// matching XAttr.
func (fx *testFixture) assertReadBack(t *testing.T, res *upload.Result, want []byte, mtime time.Time) {

	t.Helper()

	got, xattr := fx.readBack(t, res)
	if !bytes.Equal(got, want) {
		t.Fatalf("read back %d bytes, want %d matching bytes", len(got), len(want))
	}

	if !xattr.HasSize || xattr.Size != int64(len(want)) || xattr.SHA1 != res.SHA1 {
		t.Fatalf("xattr size/sha1 = %d/%q, want %d/%q", xattr.Size, xattr.SHA1, len(want), res.SHA1)
	}

	if xattr.BlockSizes == nil || len(xattr.BlockSizes) != res.Blocks {
		t.Fatalf("xattr BlockSizes = %v, want %d entries", xattr.BlockSizes, res.Blocks)
	}

	if !mtime.IsZero() && !xattr.ModificationTime.Equal(mtime.UTC().Truncate(time.Millisecond)) {
		t.Fatalf("xattr mtime = %v, want %v", xattr.ModificationTime, mtime.UTC())
	}
}
