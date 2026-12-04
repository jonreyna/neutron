package pipeline_test

import (
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jonreyna/neutron/internal/drive/api"
	"github.com/jonreyna/neutron/internal/drive/events"
	"github.com/jonreyna/neutron/internal/drive/nodes"
	"github.com/jonreyna/neutron/internal/drive/upload"
	"github.com/jonreyna/neutron/internal/filter"
	"github.com/jonreyna/neutron/internal/pipeline"
	"github.com/jonreyna/neutron/internal/store"
	"github.com/jonreyna/neutron/internal/walk"
)

// eventRunnerSpec configures buildEventRunner without boolean flag coupling.
type eventRunnerSpec struct {
	// excludes holds optional glob patterns passed to walk.
	excludes []string
	// deleteMode enables rule-5 trashing when set to deleteEnabled.
	deleteMode deleteMode
	// maxDelete overrides DefaultMaxDelete when non-zero.
	maxDelete int
	// dryRun makes the runner a dry run.
	dryRun bool
}

// deleteMode selects whether buildEventRunner enables rule-5 deletes.
type deleteMode int

const (
	// deleteEnabled enables rule-5 trashing.
	deleteEnabled deleteMode = 1
)

// attachEvents wires an events.Client onto fx.backend for C5 event tests.
func attachEvents(t *testing.T, fx *driveFixture) {

	t.Helper()

	evClient, err := events.New(&events.Config{
		API:   fx.apiClient,
		Nodes: fx.nodesStore,
	})
	if err != nil {
		t.Fatalf("events.New: %v", err)
	}

	fx.backend.WithEvents(evClient)
}

// buildEventRunner builds a pipeline Runner with optional excludes and delete
// settings on fx.
func buildEventRunner(t *testing.T, fx *driveFixture, spec eventRunnerSpec) *pipeline.Runner {

	t.Helper()

	var matcher *filter.Matcher
	if len(spec.excludes) > 0 {
		m, err := filter.NewMatcher(spec.excludes)
		if err != nil {
			t.Fatalf("filter.NewMatcher: %v", err)
		}

		matcher = m
	}

	scanner, err := walk.New(fx.sourceDir, &walk.Config{Excludes: matcher})
	if err != nil {
		t.Fatalf("walk.New: %v", err)
	}

	runner, err := pipeline.New(&pipeline.Config{
		Source:        fx.sourceDir,
		Dest:          "/my-files/c5-sync",
		Scanner:       scanner,
		Store:         fx.manifest,
		Backend:       fx.backend,
		FolderWorkers: 2,
		FileWorkers:   2,
		Delete:        spec.deleteMode == deleteEnabled,
		MaxDelete:     spec.maxDelete,
		DryRun:        spec.dryRun,
	})
	if err != nil {
		t.Fatalf("pipeline.New: %v", err)
	}

	return runner
}

// newExternalClients constructs a second Drive client acting as another
// device making remote edits or trashes.
func newExternalClients(t *testing.T, fx *driveFixture) (*nodes.Store, *upload.Client) {

	t.Helper()

	extAPI := fx.srv.Client(&api.ClientConfig{
		Credentials: api.Credentials{
			UID:         fx.session.UID,
			AccessToken: fx.session.AccessToken,
		},
	})

	extNodes, err := nodes.New(&nodes.Config{
		API:      extAPI,
		Keyrings: fx.keyrings,
	})
	if err != nil {
		t.Fatalf("external nodes.New: %v", err)
	}

	extUpload, err := upload.New(&upload.Config{
		API:       extAPI,
		Nodes:     extNodes,
		ClientUID: "other-device-client",
		Tool:      "other-client",
	})
	if err != nil {
		t.Fatalf("external upload.New: %v", err)
	}

	return extNodes, extUpload
}

// uploadRemoteRevision simulates another client uploading a new revision on
// fileID.
func uploadRemoteRevision(
	ctx context.Context,
	t *testing.T,
	extUpload *upload.Client,
	fileID string,
	content string,
) {

	t.Helper()

	p := filepath.Join(t.TempDir(), "remote-edit.txt")
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	f, err := os.Open(p)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() {
		if closeErr := f.Close(); closeErr != nil {
			t.Errorf("close remote edit file: %v", closeErr)
		}
	})

	if _, err := extUpload.UploadRevision(ctx, fileID, f, nil); err != nil {
		t.Fatalf("external UploadRevision: %v", err)
	}
}

// writeTestFile creates parent directories and writes content under root/rel.
func writeTestFile(t *testing.T, root, rel, content string) {

	t.Helper()

	full := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(full), 0o750); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}

	if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
		t.Fatalf("WriteFile %s: %v", rel, err)
	}
}

// mustGetRecord loads a manifest record from fx.manifest or fails the test.
func mustGetRecord(t *testing.T, st *store.Store, dir, name string) store.Record {

	t.Helper()

	rec, err := st.Get(dir, name)
	if err != nil {
		t.Fatalf("manifest.Get(%q, %q): %v", dir, name, err)
	}

	return rec
}

// countLoadLinksRequests counts POST /drive/v2/volumes/.../links calls.
func countLoadLinksRequests(fx *driveFixture) int {

	n := 0
	for _, req := range fx.srv.Requests() {
		if req.Method == http.MethodPost && strings.HasSuffix(req.Path, "/links") {
			n++
		}
	}

	return n
}

// TestRemoteEditAndTrashRecheckOnlyAffectedNode verifies C5 check 1:
// a remote edit or remote trash makes the next run re-check exactly that node.
func TestRemoteEditAndTrashRecheckOnlyAffectedNode(t *testing.T) {

	t.Parallel()

	fx := newDriveFixture(t, nil)
	attachEvents(t, fx)
	ctx := t.Context()

	writeTestFile(t, fx.sourceDir, "alpha.txt", "alpha original")
	writeTestFile(t, fx.sourceDir, "beta.txt", "beta original")
	writeTestFile(t, fx.sourceDir, "gamma.txt", "gamma original")

	runner := buildEventRunner(t, fx, eventRunnerSpec{})
	sum1, err := runner.Run(ctx)
	if err != nil {
		t.Fatalf("run 1: %v", err)
	}

	if sum1.FilesUploaded != 3 {
		t.Fatalf("run 1 uploaded = %d, want 3", sum1.FilesUploaded)
	}

	alphaRec := mustGetRecord(t, fx.manifest, "", "alpha.txt")
	betaRec := mustGetRecord(t, fx.manifest, "", "beta.txt")

	extNodes, extUpload := newExternalClients(t, fx)
	uploadRemoteRevision(ctx, t, extUpload, alphaRec.NodeID, "alpha remote change")

	fx.srv.ResetRequests()
	sum2, err := runner.Run(ctx)
	if err != nil {
		t.Fatalf("run 2: %v", err)
	}

	if sum2.FilesSkippedConflict != 1 || sum2.FilesUnchanged != 2 {
		t.Fatalf(
			"run 2 conflict=%d unchanged=%d, want 1 and 2",
			sum2.FilesSkippedConflict,
			sum2.FilesUnchanged,
		)
	}

	if loads := countLoadLinksRequests(fx); loads != 1 {
		t.Fatalf("run 2 LoadLinks count = %d, want 1", loads)
	}

	if trashErr := extNodes.Trash(ctx, betaRec.NodeID); trashErr != nil {
		t.Fatalf("external Trash beta: %v", trashErr)
	}

	fx.srv.ResetRequests()
	sum3, err := runner.Run(ctx)
	if err != nil {
		t.Fatalf("run 3: %v", err)
	}

	if sum3.FilesUploaded != 1 {
		t.Fatalf("run 3 uploaded = %d, want 1 (recreated beta.txt)", sum3.FilesUploaded)
	}

	newBeta := mustGetRecord(t, fx.manifest, "", "beta.txt")
	if newBeta.NodeID == betaRec.NodeID {
		t.Fatalf("recreated beta.txt kept old NodeID %s", betaRec.NodeID)
	}
}

// TestExpiredEventCursorTriggersFullVerifyOnce verifies C5 check 2:
// an expired cursor forces full verification once and saves a fresh cursor.
func TestExpiredEventCursorTriggersFullVerifyOnce(t *testing.T) {

	t.Parallel()

	fx := newDriveFixture(t, nil)
	attachEvents(t, fx)
	ctx := t.Context()

	writeTestFile(t, fx.sourceDir, "one.txt", "one")
	writeTestFile(t, fx.sourceDir, "two.txt", "two")

	runner := buildEventRunner(t, fx, eventRunnerSpec{})
	if _, err := runner.Run(ctx); err != nil {
		t.Fatalf("run 1: %v", err)
	}

	savedCursor := fx.manifest.Meta().EventCursor
	if savedCursor == "" {
		t.Fatal("expected saved event cursor after run 1")
	}

	// Advance the server's event stream past savedCursor, then expire
	// savedCursor (matching real cursor expiry when newer events accumulate).
	extNodes, _ := newExternalClients(t, fx)
	extRoot, err := extNodes.Root(ctx)
	if err != nil {
		t.Fatalf("external Root: %v", err)
	}

	if _, folderErr := extNodes.CreateFolder(ctx, extRoot.ID, "unrelated", fx.manifest.Meta().LastRun); folderErr != nil {
		t.Fatalf("external CreateFolder: %v", folderErr)
	}

	fx.srv.ExpireCursor(savedCursor)
	fx.srv.ResetRequests()

	sum2, err := runner.Run(ctx)
	if err != nil {
		t.Fatalf("run 2 (expired cursor): %v", err)
	}

	if !sum2.FullVerify {
		t.Fatal("run 2 FullVerify = false, want true")
	}

	if loads := countLoadLinksRequests(fx); loads < 2 {
		t.Fatalf("run 2 LoadLinks = %d, want >= 2 (all tracked files verified)", loads)
	}

	fx.srv.ResetRequests()
	sum3, err := runner.Run(ctx)
	if err != nil {
		t.Fatalf("run 3: %v", err)
	}

	if sum3.FullVerify {
		t.Fatal("run 3 FullVerify = true, want false")
	}

	if loads := countLoadLinksRequests(fx); loads != 0 {
		t.Fatalf("run 3 LoadLinks = %d, want 0", loads)
	}
}

// TestDeleteTrashesExactlyLocallyDeletedAndSubtreeTombstones verifies C5
// check 3: --delete trashes locally deleted files and folders (once per
// folder with subtree tombstones) while leaving surviving items active.
func TestDeleteTrashesExactlyLocallyDeletedAndSubtreeTombstones(t *testing.T) {

	t.Parallel()

	fx := newDriveFixture(t, nil)
	attachEvents(t, fx)
	ctx := t.Context()

	writeTestFile(t, fx.sourceDir, "keep.txt", "keep me")
	writeTestFile(t, fx.sourceDir, "gone.txt", "delete me")
	writeTestFile(t, fx.sourceDir, "olddir/a.txt", "inside deleted dir")
	writeTestFile(t, fx.sourceDir, "olddir/sub/b.txt", "nested inside deleted dir")

	syncer := buildEventRunner(t, fx, eventRunnerSpec{})
	if _, err := syncer.Run(ctx); err != nil {
		t.Fatalf("run 1: %v", err)
	}

	keepRec := mustGetRecord(t, fx.manifest, "", "keep.txt")
	goneRec := mustGetRecord(t, fx.manifest, "", "gone.txt")
	dirRec := mustGetRecord(t, fx.manifest, "", "olddir")

	if err := os.Remove(filepath.Join(fx.sourceDir, "gone.txt")); err != nil {
		t.Fatalf("remove gone.txt: %v", err)
	}

	if err := os.RemoveAll(filepath.Join(fx.sourceDir, "olddir")); err != nil {
		t.Fatalf("remove olddir: %v", err)
	}

	deleter := buildEventRunner(t, fx, eventRunnerSpec{deleteMode: deleteEnabled, maxDelete: 100})
	sum2, err := deleter.Run(ctx)
	if err != nil {
		t.Fatalf("run 2 (--delete): %v", err)
	}

	if sum2.Trashed != 2 {
		t.Fatalf("run 2 Trashed = %d, want 2 (gone.txt and olddir)", sum2.Trashed)
	}

	assertNodeState(ctx, t, fx.nodesStore, keepRec.NodeID, api.LinkStateActive)
	assertNodeState(ctx, t, fx.nodesStore, goneRec.NodeID, api.LinkStateTrashed)
	assertNodeState(ctx, t, fx.nodesStore, dirRec.NodeID, api.LinkStateTrashed)

	if _, err := fx.manifest.Get("olddir/sub", "b.txt"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("manifest.Get(olddir/sub, b.txt) err = %v, want store.ErrNotFound", err)
	}

	if _, err := fx.manifest.Get("", "gone.txt"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("manifest.Get('', gone.txt) err = %v, want store.ErrNotFound", err)
	}
}

// TestMaxDeleteAbortsBeforeTrashingAnything verifies C5 check 4: exceeding
// --max-delete aborts before trashing any remote item.
func TestMaxDeleteAbortsBeforeTrashingAnything(t *testing.T) {

	t.Parallel()

	fx := newDriveFixture(t, nil)
	attachEvents(t, fx)
	ctx := t.Context()

	writeTestFile(t, fx.sourceDir, "a.txt", "a")
	writeTestFile(t, fx.sourceDir, "b.txt", "b")
	writeTestFile(t, fx.sourceDir, "c.txt", "c")

	syncer := buildEventRunner(t, fx, eventRunnerSpec{})
	if _, err := syncer.Run(ctx); err != nil {
		t.Fatalf("run 1: %v", err)
	}

	recA := mustGetRecord(t, fx.manifest, "", "a.txt")
	recB := mustGetRecord(t, fx.manifest, "", "b.txt")
	recC := mustGetRecord(t, fx.manifest, "", "c.txt")

	for _, name := range []string{"a.txt", "b.txt", "c.txt"} {
		if err := os.Remove(filepath.Join(fx.sourceDir, name)); err != nil {
			t.Fatalf("remove %s: %v", name, err)
		}
	}

	deleter := buildEventRunner(t, fx, eventRunnerSpec{deleteMode: deleteEnabled, maxDelete: 2})
	sum2, err := deleter.Run(ctx)
	if !errors.Is(err, pipeline.ErrMaxDeleteExceeded) {
		t.Fatalf("run 2 err = %v, want ErrMaxDeleteExceeded", err)
	}

	if !sum2.DeletesAborted || sum2.Trashed != 0 {
		t.Fatalf("run 2 DeletesAborted=%v Trashed=%d, want true and 0", sum2.DeletesAborted, sum2.Trashed)
	}

	assertNodeState(ctx, t, fx.nodesStore, recA.NodeID, api.LinkStateActive)
	assertNodeState(ctx, t, fx.nodesStore, recB.NodeID, api.LinkStateActive)
	assertNodeState(ctx, t, fx.nodesStore, recC.NodeID, api.LinkStateActive)
}

// TestDryRunDeleteReportsWithoutTrashing checks that --dry-run --delete
// counts what a real run would trash (a deleted folder once), trashes
// nothing, leaves the manifest alone, and still stops at --max-delete.
func TestDryRunDeleteReportsWithoutTrashing(t *testing.T) {

	t.Parallel()

	tests := []struct {
		name      string
		maxDelete int
		wantErr   error
		want      int64
	}{
		{name: "within the limit", maxDelete: 100, want: 2},
		{name: "over the limit", maxDelete: 1, wantErr: pipeline.ErrMaxDeleteExceeded},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {

			t.Parallel()

			fx := newDriveFixture(t, nil)
			attachEvents(t, fx)
			ctx := t.Context()

			writeTestFile(t, fx.sourceDir, "keep.txt", "keep me")
			writeTestFile(t, fx.sourceDir, "gone.txt", "delete me")
			writeTestFile(t, fx.sourceDir, "olddir/a.txt", "inside deleted dir")

			if _, err := buildEventRunner(t, fx, eventRunnerSpec{}).Run(ctx); err != nil {
				t.Fatalf("run 1: %v", err)
			}

			goneRec := mustGetRecord(t, fx.manifest, "", "gone.txt")
			dirRec := mustGetRecord(t, fx.manifest, "", "olddir")

			if err := os.Remove(filepath.Join(fx.sourceDir, "gone.txt")); err != nil {
				t.Fatalf("remove gone.txt: %v", err)
			}

			if err := os.RemoveAll(filepath.Join(fx.sourceDir, "olddir")); err != nil {
				t.Fatalf("remove olddir: %v", err)
			}

			dryRun := buildEventRunner(t, fx, eventRunnerSpec{deleteMode: deleteEnabled, maxDelete: tc.maxDelete, dryRun: true})

			sum, err := dryRun.Run(ctx)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("dry run err = %v, want %v", err, tc.wantErr)
			}

			if sum.Trashed != tc.want {
				t.Errorf("dry run Trashed = %d, want %d", sum.Trashed, tc.want)
			}

			assertNodeState(ctx, t, fx.nodesStore, goneRec.NodeID, api.LinkStateActive)
			assertNodeState(ctx, t, fx.nodesStore, dirRec.NodeID, api.LinkStateActive)
			mustGetRecord(t, fx.manifest, "", "gone.txt")
			mustGetRecord(t, fx.manifest, "olddir", "a.txt")
		})
	}
}

// TestNewlyExcludedItemIsNeverTrashed verifies C5 check 5: adding an exclude
// pattern for a previously synced file or directory never trashes it.
func TestNewlyExcludedItemIsNeverTrashed(t *testing.T) {

	t.Parallel()

	fx := newDriveFixture(t, nil)
	attachEvents(t, fx)
	ctx := t.Context()

	writeTestFile(t, fx.sourceDir, "keep.txt", "keep")
	writeTestFile(t, fx.sourceDir, "secret.log", "do not trash me")
	writeTestFile(t, fx.sourceDir, "cache/item.dat", "cached file")

	syncer := buildEventRunner(t, fx, eventRunnerSpec{})
	if _, err := syncer.Run(ctx); err != nil {
		t.Fatalf("run 1: %v", err)
	}

	secretRec := mustGetRecord(t, fx.manifest, "", "secret.log")
	cacheDirRec := mustGetRecord(t, fx.manifest, "", "cache")
	cacheFileRec := mustGetRecord(t, fx.manifest, "cache", "item.dat")

	deleter := buildEventRunner(t, fx, eventRunnerSpec{
		excludes:   []string{"*.log", "cache/"},
		deleteMode: deleteEnabled,
		maxDelete:  100,
	})
	sum2, err := deleter.Run(ctx)
	if err != nil {
		t.Fatalf("run 2: %v", err)
	}

	if sum2.Trashed != 0 || sum2.NowExcluded != 2 {
		t.Fatalf("run 2 Trashed=%d NowExcluded=%d, want 0 and 2", sum2.Trashed, sum2.NowExcluded)
	}

	assertNodeState(ctx, t, fx.nodesStore, secretRec.NodeID, api.LinkStateActive)
	assertNodeState(ctx, t, fx.nodesStore, cacheDirRec.NodeID, api.LinkStateActive)
	assertNodeState(ctx, t, fx.nodesStore, cacheFileRec.NodeID, api.LinkStateActive)
}

// assertNodeState reloads nodeID from server and asserts its LinkState.
func assertNodeState(
	ctx context.Context,
	t *testing.T,
	ns *nodes.Store,
	nodeID string,
	want api.LinkState,
) {

	t.Helper()

	ns.Invalidate(nodeID)
	node, err := ns.Get(ctx, nodeID)
	if err != nil {
		t.Fatalf("Get(%s): %v", nodeID, err)
	}

	if node.State != want {
		t.Fatalf("node %s state = %v, want %v", nodeID, node.State, want)
	}
}
