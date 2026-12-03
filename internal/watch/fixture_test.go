package watch_test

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
	"github.com/jonreyna/neutron/internal/drive/events"
	"github.com/jonreyna/neutron/internal/drive/nodes"
	"github.com/jonreyna/neutron/internal/drive/upload"
	"github.com/jonreyna/neutron/internal/inotify"
	"github.com/jonreyna/neutron/internal/pace"
	"github.com/jonreyna/neutron/internal/pipeline"
	"github.com/jonreyna/neutron/internal/store"
	"github.com/jonreyna/neutron/internal/watch"
)

// watchFixture bundles an offline drivetest server, unlocked Drive backend,
// manifest store, local source dir, state dir, and block-upload counter.
type watchFixture struct {
	// srv is the fake Proton Drive v2 server.
	srv *drivetest.Server
	// nodesStore accesses remote Drive nodes for verification.
	nodesStore *nodes.Store
	// backend adapts nodesStore, uploader, and events to watch.BackendInterface.
	backend *pipeline.DriveBackend
	// manifest is the local manifest store.
	manifest *store.Store
	// sourceDir is the watched local root directory.
	sourceDir string
	// stateDir holds status.json and manifest state.
	stateDir string
	// blockUploads counts HTTP requests to /storage/blocks/.
	blockUploads *atomic.Int64
	// session holds the throwaway login session.
	session account.Session
	// keyrings holds the unlocked throwaway account keys.
	keyrings *account.Keyrings
}

// countingTransport counts block upload requests and optionally cancels a
// context on the first block upload.
type countingTransport struct {
	// base sends actual HTTP requests.
	base *http.Transport
	// blockUploads counts POSTs to /storage/blocks/.
	blockUploads *atomic.Int64
	// cancelOnBlock, when non-nil, cancels once on the first block upload.
	cancelOnBlock func()
	// armed enables cancelOnBlock when true.
	armed atomic.Bool
	// tripped ensures cancelOnBlock fires only once.
	tripped atomic.Bool
}

// fileChangedOnceBackend wraps a watch.BackendInterface to return
// upload.ErrFileChanged on the first Upload call for a target filename.
type fileChangedOnceBackend struct {
	// watch.BackendInterface delegates every call.
	watch.BackendInterface
	// targetName is the filename that fails once with upload.ErrFileChanged.
	targetName string
	// failedOnce ensures ErrFileChanged is injected only once.
	failedOnce atomic.Bool
	// attempts counts total Upload + UploadRevision calls for targetName.
	attempts atomic.Int32
}

// injectableWatcher wraps a real Linux inotify.Watcher so tests can inject
// synthetic events like IN_Q_OVERFLOW without overflowing the kernel queue.
type injectableWatcher struct {
	// real is the underlying Linux inotify watcher.
	real *inotify.Watcher
	// mu guards closed and stopCh.
	mu sync.Mutex
	// closed reports whether Close has been called.
	closed bool
	// injected carries synthetic event batches to ReadEvents.
	injected chan []inotify.Event
	// out merges real and injected event batches.
	out chan []inotify.Event
	// errCh reports terminal read errors.
	errCh chan error
	// wg tracks the real reader goroutine.
	wg sync.WaitGroup
}

const (
	// testWatchUser is the throwaway username configured on drivetest.
	testWatchUser = "watch-test@proton.me"
	// testWatchPass is the throwaway password configured on drivetest.
	testWatchPass = "watch-test-password"
	// pollTimeout is the upper bound for waiting on watch state changes.
	pollTimeout = 30 * time.Second
	// readyTimeout allows large initial syncs (such as 1,000 files under -race).
	readyTimeout = 2 * time.Minute
	// pollStep is the sleep between status/store checks in tests.
	pollStep = 25 * time.Millisecond
)

// RoundTrip counts /storage/blocks/ requests and optionally cancels on the
// first armed block upload.
func (ct *countingTransport) RoundTrip(req *http.Request) (*http.Response, error) {

	if strings.Contains(req.URL.Path, "/storage/blocks") {
		ct.blockUploads.Add(1)
		if ct.cancelOnBlock != nil && ct.armed.Load() && ct.tripped.CompareAndSwap(false, true) {
			ct.cancelOnBlock()
			return nil, context.Canceled
		}
	}

	resp, err := ct.base.RoundTrip(req)
	if err != nil {
		return nil, fmt.Errorf("round trip: %w", err)
	}

	return resp, nil
}

// Upload injects upload.ErrFileChanged once for targetName, then delegates.
func (b *fileChangedOnceBackend) Upload(
	ctx context.Context,
	parentID string,
	name string,
	absPath string,
	mtime time.Time,
) (upload.Result, error) {

	if name == b.targetName {
		b.attempts.Add(1)
		if b.failedOnce.CompareAndSwap(false, true) {
			return upload.Result{}, upload.ErrFileChanged
		}
	}

	res, err := b.BackendInterface.Upload(ctx, parentID, name, absPath, mtime)
	if err != nil {
		return upload.Result{}, fmt.Errorf("delegate upload: %w", err)
	}

	return res, nil
}

// newInjectableWatcher starts a wrapper around a real inotify.Watcher.
func newInjectableWatcher(t *testing.T) *injectableWatcher {

	t.Helper()

	realWatcher, err := inotify.New()
	if err != nil {
		t.Fatalf("inotify.New: %v", err)
	}

	iw := &injectableWatcher{
		real:     realWatcher,
		injected: make(chan []inotify.Event, 8),
		out:      make(chan []inotify.Event, 64),
		errCh:    make(chan error, 1),
	}

	iw.wg.Go(func() {
		buf := make([]byte, inotify.ReadBufSize)
		for {
			evs, readErr := iw.real.ReadEvents(buf)
			if readErr != nil {
				iw.errCh <- readErr
				return
			}

			if len(evs) > 0 {
				iw.out <- evs
			}
		}
	})

	return iw
}

// AddWatch delegates watch registration to the underlying Linux inotify fd.
func (iw *injectableWatcher) AddWatch(dirPath string) (int32, error) {

	wd, err := iw.real.AddWatch(dirPath)
	if err != nil {
		return 0, fmt.Errorf("injectable AddWatch: %w", err)
	}

	return wd, nil
}

// ReadEvents returns either an injected batch or a real kernel batch.
func (iw *injectableWatcher) ReadEvents(_ []byte) ([]inotify.Event, error) {

	select {
	case evs := <-iw.injected:
		return evs, nil
	case evs := <-iw.out:
		return evs, nil
	case err := <-iw.errCh:
		return nil, err
	}
}

// Close closes the underlying watcher and waits for its reader to exit.
func (iw *injectableWatcher) Close() error {

	iw.mu.Lock()
	if iw.closed {
		iw.mu.Unlock()
		return nil
	}

	iw.closed = true
	iw.mu.Unlock()

	err := iw.real.Close()
	iw.wg.Wait()
	if err != nil {
		return fmt.Errorf("close injectable watcher: %w", err)
	}

	return nil
}

// inject queues a synthetic inotify event batch for ReadEvents.
func (iw *injectableWatcher) inject(evs ...inotify.Event) {
	iw.injected <- evs
}

// newWatchFixture creates a complete offline drivetest stack for watch tests.
func newWatchFixture(t *testing.T, cancelOnBlock func()) (*watchFixture, *countingTransport) {

	t.Helper()

	srv := drivetest.New(nil)
	t.Cleanup(srv.Close)

	err := srv.ConfigureAccount(&drivetest.AccountConfig{
		Username: testWatchUser,
		Password: testWatchPass,
	})
	if err != nil {
		t.Fatalf("ConfigureAccount: %v", err)
	}

	blockUploads := &atomic.Int64{}
	tr := &countingTransport{
		base:          &http.Transport{},
		blockUploads:  blockUploads,
		cancelOnBlock: cancelOnBlock,
	}
	t.Cleanup(tr.base.CloseIdleConnections)

	httpClient := &http.Client{Transport: tr}
	ctx := t.Context()

	sess, err := account.Login(ctx, account.LoginInput{
		Username: testWatchUser,
		Password: func(context.Context) ([]byte, error) { return []byte(testWatchPass), nil },
		ClientConfig: &api.ClientConfig{
			BaseURL:    srv.URL(),
			HTTPClient: httpClient,
		},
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
		ClientUID: "neutron-watch-test",
		Tool:      "neutron-test",
	})
	if err != nil {
		t.Fatalf("upload.New: %v", err)
	}

	evClient, err := events.New(&events.Config{API: apiClient, Nodes: nodesStore})
	if err != nil {
		t.Fatalf("events.New: %v", err)
	}

	stateDir := filepath.Join(t.TempDir(), "state")
	manifest, err := store.Open(stateDir)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}

	t.Cleanup(func() {
		if closeErr := manifest.Close(); closeErr != nil {
			t.Errorf("manifest.Close: %v", closeErr)
		}
	})

	return &watchFixture{
		srv:          srv,
		nodesStore:   nodesStore,
		backend:      pipeline.NewDriveBackend(nodesStore, uploader, nil).WithEvents(evClient),
		manifest:     manifest,
		sourceDir:    t.TempDir(),
		stateDir:     stateDir,
		blockUploads: blockUploads,
		session:      sess,
		keyrings:     kr,
	}, tr
}

// newSecondaryBackend builds a second DriveBackend with a different ClientUID
// against the same drivetest server to verify no leftover drafts remain.
func (fx *watchFixture) newSecondaryBackend(t *testing.T, clientUID string) *pipeline.DriveBackend {

	t.Helper()

	tr := &http.Transport{}
	t.Cleanup(tr.CloseIdleConnections)

	apiClient := fx.srv.Client(&api.ClientConfig{
		HTTPClient: &http.Client{Transport: tr},
		Credentials: api.Credentials{
			UID:         fx.session.UID,
			AccessToken: fx.session.AccessToken,
		},
	})

	nodesStore, err := nodes.New(&nodes.Config{API: apiClient, Keyrings: fx.keyrings})
	if err != nil {
		t.Fatalf("secondary nodes.New: %v", err)
	}

	uploader, err := upload.New(&upload.Config{
		API:       apiClient,
		Nodes:     nodesStore,
		ClientUID: clientUID,
		Tool:      "neutron-test",
	})
	if err != nil {
		t.Fatalf("secondary upload.New: %v", err)
	}

	return pipeline.NewDriveBackend(nodesStore, uploader, nil)
}

// writeFile writes relPath under fx.sourceDir, creating parent directories.
func (fx *watchFixture) writeFile(t *testing.T, relPath string, data []byte) string {

	t.Helper()

	abs := filepath.Join(fx.sourceDir, filepath.FromSlash(relPath))
	if err := os.MkdirAll(filepath.Dir(abs), 0o750); err != nil {
		t.Fatalf("MkdirAll(%s): %v", abs, err)
	}

	if err := os.WriteFile(abs, data, 0o600); err != nil {
		t.Fatalf("WriteFile(%s): %v", abs, err)
	}

	return abs
}

// startDaemon starts d in a goroutine and waits for OnReady before returning
// cancel and a wait helper.
func startDaemon(t *testing.T, cfg *watch.Config) (context.CancelFunc, func() error) {

	t.Helper()

	ready := make(chan struct{})
	cfgCopy := *cfg
	cfgCopy.OnReady = func() { close(ready) }

	daemon, err := watch.New(&cfgCopy)
	if err != nil {
		t.Fatalf("watch.New: %v", err)
	}

	ctx, cancelFn := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() {
		done <- daemon.Run(ctx)
	}()

	select {
	case <-ready:
	case runErr := <-done:
		cancelFn()
		t.Fatalf("daemon exited before ready: %v", runErr)
	case <-time.After(readyTimeout):
		cancelFn()
		t.Fatal("timed out waiting for daemon ready")
	}

	var stopOnce sync.Once
	var runErr error
	waitFn := func() error {
		stopOnce.Do(func() {
			cancelFn()
			runErr = <-done
		})

		return runErr
	}

	t.Cleanup(func() {
		if err := waitFn(); err != nil {
			t.Errorf("daemon shutdown: %v", err)
		}
	})

	return cancelFn, waitFn
}

// waitUntil polls cond until it returns true or times out.
func waitUntil(t *testing.T, desc string, cond func() bool) {

	t.Helper()

	deadline := time.Now().Add(pollTimeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}

		time.Sleep(pollStep)
	}

	t.Fatalf("timed out waiting for %s", desc)
}
