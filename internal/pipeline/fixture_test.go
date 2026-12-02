package pipeline_test

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jonreyna/neutron/internal/drive/account"
	"github.com/jonreyna/neutron/internal/drive/api"
	"github.com/jonreyna/neutron/internal/drive/drivetest"
	"github.com/jonreyna/neutron/internal/drive/nodes"
	"github.com/jonreyna/neutron/internal/drive/upload"
	"github.com/jonreyna/neutron/internal/filter"
	"github.com/jonreyna/neutron/internal/pace"
	"github.com/jonreyna/neutron/internal/pipeline"
	"github.com/jonreyna/neutron/internal/store"
	"github.com/jonreyna/neutron/internal/walk"
)

// driveFixture bundles an authenticated drivetest server, nodes store, upload
// client, manifest store, and local source directory.
type driveFixture struct {
	// srv is the fake Proton Drive v2 server.
	srv *drivetest.Server
	// apiClient talks to srv through gate.
	apiClient *api.Client
	// gate is the adaptive pace.Gate wired to apiClient.
	gate *pace.Gate
	// nodesStore manages remote Drive nodes.
	nodesStore *nodes.Store
	// backend adapts nodesStore and uploader to pipeline.BackendInterface.
	backend *pipeline.DriveBackend
	// manifest is the on-disk manifest store.
	manifest *store.Store
	// sourceDir is the local directory synced by tests.
	sourceDir string
	// keyrings holds unlocked throwaway keys for creating secondary clients.
	keyrings *account.Keyrings
	// session holds the throwaway login session.
	session account.Session
}

// cancelTransport cancels the run context on the first request matching
// prefix to simulate mid-upload cancellation cleanly.
type cancelTransport struct {
	// base sends actual HTTP requests.
	base *http.Transport
	// prefix is the URL path prefix that triggers cancellation.
	prefix string
	// cancel cancels the run context once.
	cancel context.CancelFunc
	// tripped ensures cancel fires only once.
	tripped atomic.Bool
}

// trackingBackend wraps a BackendInterface to assert parent-before-child
// ordering and measure peak concurrent CreateFolder calls.
type trackingBackend struct {
	// pipeline.BackendInterface delegates every call.
	pipeline.BackendInterface
	// mu guards createdIDs and violations.
	mu sync.Mutex
	// createdIDs records every folder ID that finished ResolveDest or
	// CreateFolder.
	createdIDs map[string]struct{}
	// violations collects any parent-before-child ordering errors.
	violations []string
	// activeDirs tracks currently executing CreateFolder calls.
	activeDirs atomic.Int32
	// peakDirs tracks the maximum concurrent CreateFolder calls observed.
	peakDirs atomic.Int32
	// dirDelay slows CreateFolder slightly so sibling concurrency overlaps.
	dirDelay time.Duration
}

const (
	// testUser is the throwaway username configured on drivetest.
	testUser = "pipeline-test@proton.me"
	// testPass is the throwaway password configured on drivetest.
	testPass = "pipeline-test-password"
)

// RoundTrip forwards req to base, canceling the run context on the first
// matching path prefix.
func (ct *cancelTransport) RoundTrip(req *http.Request) (*http.Response, error) {

	if strings.HasPrefix(req.URL.Path, ct.prefix) && ct.tripped.CompareAndSwap(false, true) {
		ct.cancel()
		return nil, context.Canceled
	}

	resp, err := ct.base.RoundTrip(req)
	if err != nil {
		return nil, fmt.Errorf("round trip: %w", err)
	}

	return resp, nil
}

// ResolveDest records the returned root folder ID as created.
func (tb *trackingBackend) ResolveDest(
	ctx context.Context,
	dest string,
	mode nodes.ResolveMode,
) (nodes.Node, error) {

	node, err := tb.BackendInterface.ResolveDest(ctx, dest, mode)
	if err != nil {
		return nodes.Node{}, fmt.Errorf("track resolve dest: %w", err)
	}

	tb.markCreated(node.ID)

	return node, nil
}

// CreateFolder asserts parentID already exists, tracks peak concurrency, and
// marks the new folder ID created before returning.
func (tb *trackingBackend) CreateFolder(
	ctx context.Context,
	parentID string,
	name string,
	mtime time.Time,
) (nodes.Node, error) {

	tb.assertParentExists(parentID, "dir:"+name)

	cur := tb.activeDirs.Add(1)
	for {
		prev := tb.peakDirs.Load()
		if cur <= prev || tb.peakDirs.CompareAndSwap(prev, cur) {
			break
		}
	}

	if tb.dirDelay > 0 {
		time.Sleep(tb.dirDelay)
	}

	node, err := tb.BackendInterface.CreateFolder(ctx, parentID, name, mtime)
	tb.activeDirs.Add(-1)
	if err != nil {
		return nodes.Node{}, fmt.Errorf("track create folder: %w", err)
	}

	tb.markCreated(node.ID)

	return node, nil
}

// Prepare asserts parentID already exists before preparing a child file.
func (tb *trackingBackend) Prepare(
	ctx context.Context,
	parentID string,
	name string,
	absPath string,
	mtime time.Time,
) (*pipeline.PreparedFile, error) {

	tb.assertParentExists(parentID, "file:"+name)

	prep, err := tb.BackendInterface.Prepare(ctx, parentID, name, absPath, mtime)
	if err != nil {
		return nil, fmt.Errorf("track prepare: %w", err)
	}

	return prep, nil
}

// Upload asserts parentID already exists before streaming a child file.
func (tb *trackingBackend) Upload(
	ctx context.Context,
	parentID string,
	name string,
	absPath string,
	mtime time.Time,
) (upload.Result, error) {

	tb.assertParentExists(parentID, "stream:"+name)

	res, err := tb.BackendInterface.Upload(ctx, parentID, name, absPath, mtime)
	if err != nil {
		return upload.Result{}, fmt.Errorf("track upload: %w", err)
	}

	return res, nil
}

// markCreated records id as created on the remote server.
func (tb *trackingBackend) markCreated(id string) {

	tb.mu.Lock()
	tb.createdIDs[id] = struct{}{}
	tb.mu.Unlock()
}

// assertParentExists records a violation if parentID was not yet created.
func (tb *trackingBackend) assertParentExists(parentID, child string) {

	tb.mu.Lock()
	if _, ok := tb.createdIDs[parentID]; !ok {
		tb.violations = append(tb.violations, child+" started before parent "+parentID)
	}

	tb.mu.Unlock()
}

// newDriveFixture boots a full offline drivetest stack and manifest store.
func newDriveFixture(t *testing.T, httpClient *http.Client) *driveFixture {

	t.Helper()

	srv := drivetest.New(nil)
	t.Cleanup(srv.Close)

	err := srv.ConfigureAccount(&drivetest.AccountConfig{
		Username: testUser,
		Password: testPass,
	})
	if err != nil {
		t.Fatalf("ConfigureAccount: %v", err)
	}

	ctx := t.Context()
	sess, err := account.Login(ctx, account.LoginInput{
		Username:     testUser,
		Password:     func(context.Context) ([]byte, error) { return []byte(testPass), nil },
		ClientConfig: &api.ClientConfig{BaseURL: srv.URL()},
	})
	if err != nil {
		t.Fatalf("account.Login: %v", err)
	}

	gate := pace.NewGate(&pace.Config{
		BaseBackoff:       5 * time.Millisecond,
		MaxBackoff:        25 * time.Millisecond,
		DefaultRetryAfter: 10 * time.Millisecond,
		MaxJitter:         -1,
	})

	apiClient := srv.Client(&api.ClientConfig{
		HTTPClient: httpClient,
		Gate:       gate,
		Credentials: api.Credentials{
			UID:         sess.UID,
			AccessToken: sess.AccessToken,
		},
	})

	kr, err := account.Unlock(ctx, apiClient, sess.KeyPassphrase)
	if err != nil {
		t.Fatalf("account.Unlock: %v", err)
	}

	nodesStore, err := nodes.New(&nodes.Config{API: apiClient, Keyrings: kr})
	if err != nil {
		t.Fatalf("nodes.New: %v", err)
	}

	uploader, err := upload.New(&upload.Config{
		API:       apiClient,
		Nodes:     nodesStore,
		ClientUID: "neutron-pipeline-test",
		Tool:      "neutron-test",
	})
	if err != nil {
		t.Fatalf("upload.New: %v", err)
	}

	manifest, err := store.Open(filepath.Join(t.TempDir(), "state"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}

	t.Cleanup(func() {
		if closeErr := manifest.Close(); closeErr != nil {
			t.Errorf("manifest.Close: %v", closeErr)
		}
	})

	return &driveFixture{
		srv:        srv,
		apiClient:  apiClient,
		gate:       gate,
		nodesStore: nodesStore,
		backend:    pipeline.NewDriveBackend(nodesStore, uploader, nil),
		manifest:   manifest,
		sourceDir:  t.TempDir(),
		keyrings:   kr,
		session:    sess,
	}
}

// newScanner returns a walk.Scanner rooted at fx.sourceDir with optional
// exclude patterns.
func (fx *driveFixture) newScanner(t *testing.T, excludes ...string) *walk.Scanner {

	t.Helper()

	var matcher *filter.Matcher
	if len(excludes) > 0 {
		var err error
		matcher, err = filter.NewMatcher(excludes)
		if err != nil {
			t.Fatalf("NewMatcher: %v", err)
		}
	}

	sc, err := walk.New(fx.sourceDir, &walk.Config{Excludes: matcher})
	if err != nil {
		t.Fatalf("walk.New: %v", err)
	}

	return sc
}

// writeFile creates relPath under fx.sourceDir with content and returns its
// absolute path.
func (fx *driveFixture) writeFile(t *testing.T, relPath string, content []byte) string {

	t.Helper()

	abs := filepath.Join(fx.sourceDir, filepath.FromSlash(relPath))
	if err := os.MkdirAll(filepath.Dir(abs), 0o750); err != nil {
		t.Fatalf("MkdirAll(%s): %v", abs, err)
	}

	if err := os.WriteFile(abs, content, 0o600); err != nil {
		t.Fatalf("WriteFile(%s): %v", abs, err)
	}

	return abs
}
