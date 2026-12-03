package events_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/jonreyna/neutron/internal/drive/account"
	"github.com/jonreyna/neutron/internal/drive/api"
	"github.com/jonreyna/neutron/internal/drive/drivetest"
	"github.com/jonreyna/neutron/internal/drive/events"
	"github.com/jonreyna/neutron/internal/drive/nodes"
	"github.com/jonreyna/neutron/internal/drive/upload"
)

// eventFixture holds an authenticated fake Drive server and clients for
// events package tests.
type eventFixture struct {
	// server is the in-memory fake Proton Drive server.
	server *drivetest.Server
	// apiClient talks to server.
	apiClient *api.Client
	// nodeStore caches decrypted nodes and handles folders and trash.
	nodeStore *nodes.Store
	// uploader uploads files and revisions to generate events.
	uploader *upload.Client
	// eventsClient is the client under test.
	eventsClient *events.Client
	// rootID is the My Files root folder link ID.
	rootID string
}

const (
	// testUsername is the fake Proton username for events tests.
	testUsername = "events-test@proton.me"
	// testPassword is the fake Proton password for events tests.
	testPassword = "events-test-password"
)

// newEventFixture creates a live drivetest server and initializes nodes,
// upload, and events clients.
func newEventFixture(t *testing.T) *eventFixture {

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

	evClient, err := events.New(&events.Config{
		API:   apiClient,
		Nodes: nodeStore,
	})
	if err != nil {
		t.Fatalf("events.New: %v", err)
	}

	return &eventFixture{
		server:       srv,
		apiClient:    apiClient,
		nodeStore:    nodeStore,
		uploader:     uploader,
		eventsClient: evClient,
		rootID:       root.ID,
	}
}

// TestNewValidation checks required Config fields on events.New.
func TestNewValidation(t *testing.T) {

	t.Parallel()

	if _, err := events.New(nil); !errors.Is(err, events.ErrMissingAPI) {
		t.Fatalf("New(nil) err = %v, want ErrMissingAPI", err)
	}

	srv := drivetest.New(nil)
	t.Cleanup(srv.Close)

	if _, err := events.New(&events.Config{API: srv.Client(nil)}); !errors.Is(err, events.ErrMissingNodes) {
		t.Fatalf("New(missing nodes) err = %v, want ErrMissingNodes", err)
	}
}

// TestEventFeedCreateUpdateTrashDeleteAndExpiredCursor verifies create,
// update, trash, delete, empty-poll, and expired-cursor behavior.
func TestEventFeedCreateUpdateTrashDeleteAndExpiredCursor(t *testing.T) {

	t.Parallel()

	fx := newEventFixture(t)
	ctx := t.Context()

	initial, err := fx.eventsClient.Poll(ctx, "")
	if err != nil {
		t.Fatalf("initial Poll: %v", err)
	}

	if len(initial.Events) != 0 || initial.Cursor == "" {
		t.Fatalf("initial Poll = %+v, want empty events and non-empty cursor", initial)
	}

	folder, err := fx.nodeStore.CreateFolder(ctx, fx.rootID, "docs", time.Now().UTC())
	if err != nil {
		t.Fatalf("CreateFolder: %v", err)
	}

	fileNode := uploadTempFile(ctx, t, fx.uploader, folder.ID, "note.txt", "version one")
	uploadTempRevision(ctx, t, fx.uploader, fileNode.ID, "version two")

	if trashErr := fx.nodeStore.Trash(ctx, fileNode.ID); trashErr != nil {
		t.Fatalf("Trash: %v", trashErr)
	}

	volID, err := fx.nodeStore.VolumeID(ctx)
	if err != nil {
		t.Fatalf("VolumeID: %v", err)
	}

	if _, delErr := fx.apiClient.DeleteLinks(ctx, volID, []string{folder.ID}); delErr != nil {
		t.Fatalf("DeleteLinks: %v", delErr)
	}

	res, err := fx.eventsClient.Poll(ctx, initial.Cursor)
	if err != nil {
		t.Fatalf("Poll: %v", err)
	}

	assertExpectedEvents(t, res.Events, folder.ID, fileNode.ID)

	empty, err := fx.eventsClient.Poll(ctx, res.Cursor)
	if err != nil {
		t.Fatalf("second Poll: %v", err)
	}

	if len(empty.Events) != 0 {
		t.Fatalf("second Poll got %d events, want 0", len(empty.Events))
	}

	fx.server.ExpireCursor(string(res.Cursor))
	expired, err := fx.eventsClient.Poll(ctx, res.Cursor)
	if !errors.Is(err, api.ErrCursorExpired) {
		t.Fatalf("expired Poll err = %v, want api.ErrCursorExpired", err)
	}

	if expired.Cursor == "" {
		t.Fatal("expired Poll returned empty fresh cursor")
	}
}

// assertExpectedEvents verifies create, update, trash, and delete events
// were all observed for folderID and fileID.
func assertExpectedEvents(t *testing.T, got []events.Event, folderID, fileID string) {

	t.Helper()

	var sawCreateFolder, sawCreateFile, sawUpdateFile, sawTrashFile, sawDeleteFolder bool
	for _, ev := range got {
		switch {
		case ev.LinkID == folderID && ev.Type == api.EventTypeCreate:
			sawCreateFolder = true
		case ev.LinkID == fileID && ev.Type == api.EventTypeCreate:
			sawCreateFile = true
		case ev.LinkID == fileID && ev.Type == api.EventTypeUpdate:
			sawUpdateFile = true
		case ev.LinkID == fileID && ev.Type == api.EventTypeUpdateMetadata && ev.IsTrashed:
			sawTrashFile = true
		case ev.LinkID == folderID && ev.Type == api.EventTypeDelete:
			sawDeleteFolder = true
		default:
			// Other intermediate events are allowed.
		}
	}

	if !sawCreateFolder || !sawCreateFile || !sawUpdateFile || !sawTrashFile || !sawDeleteFolder {
		t.Fatalf(
			"missing expected events (createFolder=%v createFile=%v updateFile=%v trashFile=%v deleteFolder=%v) in %+v",
			sawCreateFolder,
			sawCreateFile,
			sawUpdateFile,
			sawTrashFile,
			sawDeleteFolder,
			got,
		)
	}
}

// uploadTempFile writes content to a temp file and uploads it as a new file.
func uploadTempFile(
	ctx context.Context,
	t *testing.T,
	uploader *upload.Client,
	parentID string,
	name string,
	content string,
) nodes.Node {

	t.Helper()

	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	f, err := os.Open(p)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer func() {
		if closeErr := f.Close(); closeErr != nil {
			t.Errorf("close temp file: %v", closeErr)
		}
	}()

	res, err := uploader.Upload(ctx, parentID, name, f, nil)
	if err != nil {
		t.Fatalf("Upload %s: %v", name, err)
	}

	return res.Node
}

// uploadTempRevision writes content to a temp file and uploads a revision.
func uploadTempRevision(
	ctx context.Context,
	t *testing.T,
	uploader *upload.Client,
	fileID string,
	content string,
) {

	t.Helper()

	p := filepath.Join(t.TempDir(), "rev.bin")
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	f, err := os.Open(p)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer func() {
		if closeErr := f.Close(); closeErr != nil {
			t.Errorf("close revision file: %v", closeErr)
		}
	}()

	if _, err := uploader.UploadRevision(ctx, fileID, f, nil); err != nil {
		t.Fatalf("UploadRevision: %v", err)
	}
}
