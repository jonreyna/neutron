package pipeline_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jonreyna/neutron/internal/drive/api"
	"github.com/jonreyna/neutron/internal/drive/drivetest"
	"github.com/jonreyna/neutron/internal/drive/nodes"
	"github.com/jonreyna/neutron/internal/drive/upload"
	"github.com/jonreyna/neutron/internal/pipeline"
	"github.com/jonreyna/neutron/internal/store"
	"github.com/jonreyna/neutron/internal/testutil"
)

// faultInjectBackend wraps a BackendInterface to inject permanent errors on
// named folders/files and optional one-shot ErrFileChanged failures.
type faultInjectBackend struct {
	// pipeline.BackendInterface delegates normal operations.
	pipeline.BackendInterface
	// failFolder causes CreateFolder for this name to return a permanent 400.
	failFolder string
	// failFile causes Prepare for this name to return a permanent 400.
	failFile string
	// fileChangedOnce causes the first Prepare for this name to return
	// upload.ErrFileChanged.
	fileChangedOnce string
	// changedTripped tracks whether fileChangedOnce already fired.
	changedTripped atomic.Bool
}

// errPermanentInjected is a non-retryable test error for Check 4.
var errPermanentInjected = errors.New("permanent injected failure")

// CreateFolder fails permanently when name matches failFolder.
func (fb *faultInjectBackend) CreateFolder(
	ctx context.Context,
	parentID string,
	name string,
	mtime time.Time,
) (nodes.Node, error) {

	if name == fb.failFolder {
		return nodes.Node{}, &api.Error{Status: http.StatusBadRequest, Message: errPermanentInjected.Error()}
	}

	node, err := fb.BackendInterface.CreateFolder(ctx, parentID, name, mtime)
	if err != nil {
		return nodes.Node{}, fmt.Errorf("fault create folder: %w", err)
	}

	return node, nil
}

// Prepare injects permanent or one-shot ErrFileChanged errors by filename.
func (fb *faultInjectBackend) Prepare(
	ctx context.Context,
	parentID string,
	name string,
	absPath string,
	mtime time.Time,
) (*pipeline.PreparedFile, error) {

	if name == fb.failFile {
		return nil, &api.Error{Status: http.StatusBadRequest, Message: errPermanentInjected.Error()}
	}

	if name == fb.fileChangedOnce && fb.changedTripped.CompareAndSwap(false, true) {
		return nil, upload.ErrFileChanged
	}

	prep, err := fb.BackendInterface.Prepare(ctx, parentID, name, absPath, mtime)
	if err != nil {
		return nil, fmt.Errorf("fault prepare: %w", err)
	}

	return prep, nil
}

// TestParentBeforeChildAndSiblingConcurrency verifies C3 checks 1 and 2:
// no child starts before its parent folder exists, and sibling folders run
// concurrently up to FolderWorkers.
func TestParentBeforeChildAndSiblingConcurrency(t *testing.T) {

	t.Parallel()

	fx := newDriveFixture(t, nil)
	fx.writeFile(t, "a/b/c/d/leaf.txt", []byte("deep leaf"))
	for i := range 8 {
		fx.writeFile(t, fmt.Sprintf("sib-%02d/item.txt", i), []byte("sibling"))
	}

	tb := &trackingBackend{
		BackendInterface: fx.backend,
		createdIDs:       make(map[string]struct{}),
		dirDelay:         20 * time.Millisecond,
	}

	runner, err := pipeline.New(&pipeline.Config{
		Source:         fx.sourceDir,
		Dest:           "/my-files/tree",
		Scanner:        fx.newScanner(t),
		Store:          fx.manifest,
		Backend:        tb,
		FolderWorkers:  4,
		FileWorkers:    6,
		RetryBaseDelay: time.Millisecond,
	})
	if err != nil {
		t.Fatalf("pipeline.New: %v", err)
	}

	sum, err := runner.Run(t.Context())
	if err != nil {
		t.Fatalf("Runner.Run: %v", err)
	}

	if len(tb.violations) > 0 {
		t.Fatalf("parent-before-child violations: %v", tb.violations)
	}

	if peak := tb.peakDirs.Load(); peak < 2 || peak > 4 {
		t.Fatalf("peak concurrent folders = %d, want in [2, 4]", peak)
	}

	if sum.DirsCreated != 12 || sum.FilesUploaded != 9 || sum.FilesFailed != 0 || sum.DirsFailed != 0 {
		t.Fatalf("unexpected summary: %+v", sum)
	}
}

// TestByteBudgetEnforcedWith100Files verifies C3 check 3: bytes in flight
// never exceed MaxBufferBytes across 100 concurrent files.
func TestByteBudgetEnforcedWith100Files(t *testing.T) {

	t.Parallel()

	fx := newDriveFixture(t, nil)
	payload := bytes.Repeat([]byte("A"), 16<<10)
	for i := range 100 {
		fx.writeFile(t, fmt.Sprintf("f-%03d.bin", i), payload)
	}

	const budgetLimit int64 = 64 << 10
	runner, err := pipeline.New(&pipeline.Config{
		Source:         fx.sourceDir,
		Dest:           "/my-files/budget",
		Scanner:        fx.newScanner(t),
		Store:          fx.manifest,
		Backend:        fx.backend,
		FolderWorkers:  4,
		FileWorkers:    12,
		PrepareWorkers: 12,
		MaxBufferBytes: budgetLimit,
		RetryBaseDelay: time.Millisecond,
	})
	if err != nil {
		t.Fatalf("pipeline.New: %v", err)
	}

	sum, err := runner.Run(t.Context())
	if err != nil {
		t.Fatalf("Runner.Run: %v", err)
	}

	if sum.FilesUploaded != 100 || sum.FilesFailed != 0 {
		t.Fatalf("summary = %+v, want 100 uploaded and 0 failed", sum)
	}

	if sum.PeakBufferBytes <= 0 || sum.PeakBufferBytes > budgetLimit {
		t.Fatalf("PeakBufferBytes = %d, want in (0, %d]", sum.PeakBufferBytes, budgetLimit)
	}
}

// TestTransientRecoveryAndPermanentFailureIsolation verifies C3 check 4:
// transient 502s recover via retries, ErrFileChanged retries once at the end,
// and permanent folder/file errors are reported while the rest of the tree
// finishes.
func TestTransientRecoveryAndPermanentFailureIsolation(t *testing.T) {

	t.Parallel()

	fx := newDriveFixture(t, nil)
	fx.writeFile(t, "good.txt", []byte("good content"))
	fx.writeFile(t, "bad.txt", []byte("fails permanently"))
	fx.writeFile(t, "changing.txt", []byte("changes once"))
	fx.writeFile(t, "bad-dir/unreachable.txt", []byte("skipped with bad-dir"))
	fx.writeFile(t, "good-dir/ok.txt", []byte("sibling succeeds"))

	// Inject transient HTTP 502s on block uploads to prove recovery.
	fault502 := drivetest.FaultBadGateway("/storage/blocks/", 2)
	fx.srv.AddFault(&fault502)

	fb := &faultInjectBackend{
		BackendInterface: fx.backend,
		failFolder:       "bad-dir",
		failFile:         "bad.txt",
		fileChangedOnce:  "changing.txt",
	}

	runner, err := pipeline.New(&pipeline.Config{
		Source:         fx.sourceDir,
		Dest:           "/my-files/faults",
		Scanner:        fx.newScanner(t),
		Store:          fx.manifest,
		Backend:        fb,
		FolderWorkers:  4,
		FileWorkers:    4,
		MaxRetries:     4,
		RetryBaseDelay: time.Millisecond,
		RetryMaxDelay:  5 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("pipeline.New: %v", err)
	}

	sum, err := runner.Run(t.Context())
	if err != nil {
		t.Fatalf("Runner.Run: %v", err)
	}

	if sum.FilesUploaded != 3 || sum.FilesFailed != 1 || sum.DirsCreated != 1 || sum.DirsFailed != 1 {
		t.Fatalf("summary = %+v, want 3 uploaded, 1 failed file, 1 created dir, 1 failed dir", sum)
	}

	if len(sum.Failures) != 2 {
		t.Fatalf("Failures = %+v, want 2 entries", sum.Failures)
	}
}

// TestQuotaAndCaptchaStopWithConsistentStore verifies C3 check 5: quota
// exhaustion and human verification both halt the run immediately and leave
// the manifest store consistent.
func TestQuotaAndCaptchaStopWithConsistentStore(t *testing.T) {

	t.Parallel()

	tests := []struct {
		name     string
		fault    drivetest.Fault
		wantErr  error
		wantStop bool
	}{
		{
			name:    "quota exceeded",
			fault:   drivetest.FaultQuota("/drive/v2/volumes/", api.CodeInsufficientQuota, 10),
			wantErr: api.ErrQuotaExceeded,
		},
		{
			name:     "human verification",
			fault:    drivetest.FaultHumanVerification("/drive/v2/volumes/", 10),
			wantErr:  api.ErrHumanVerification,
			wantStop: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {

			t.Parallel()

			fx := newDriveFixture(t, nil)
			for i := range 6 {
				fx.writeFile(t, fmt.Sprintf("f-%d.txt", i), []byte("payload"))
			}

			// Resolve destination before arming the fault so the failure
			// hits inside the active pipeline workers.
			if _, err := fx.nodesStore.Resolve(t.Context(), "/my-files/stop", nodes.ResolveCreate); err != nil {
				t.Fatalf("seed dest: %v", err)
			}

			fault := tc.fault
			fx.srv.AddFault(&fault)

			runner, err := pipeline.New(&pipeline.Config{
				Source:         fx.sourceDir,
				Dest:           "/my-files/stop",
				Scanner:        fx.newScanner(t),
				Store:          fx.manifest,
				Backend:        fx.backend,
				FolderWorkers:  2,
				FileWorkers:    4,
				RetryBaseDelay: time.Millisecond,
			})
			if err != nil {
				t.Fatalf("pipeline.New: %v", err)
			}

			_, runErr := runner.Run(t.Context())
			if !errors.Is(runErr, tc.wantErr) {
				t.Fatalf("Runner.Run err = %v, want %v", runErr, tc.wantErr)
			}

			if tc.wantStop && !fx.gate.Stopped() {
				t.Fatal("pace.Gate.Stopped() = false after CAPTCHA")
			}

			if checkErr := fx.manifest.Check(); checkErr != nil {
				t.Fatalf("store.Check after fatal stop: %v", checkErr)
			}
		})
	}
}

// TestCancelLeavesNoDraftsAndNoLeakedGoroutines verifies C3 check 6:
// canceling mid-upload rolls back drafts cleanly, keeps the store consistent,
// and leaks zero goroutines.
//
//nolint:paralleltest // testutil.CheckGoroutines inspects all goroutines in the process
func TestCancelLeavesNoDraftsAndNoLeakedGoroutines(t *testing.T) {

	testutil.CheckGoroutines(t)

	runCtx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)

	transport := &cancelTransport{
		base:   &http.Transport{},
		prefix: "/storage/blocks/",
		cancel: cancel,
	}
	t.Cleanup(transport.base.CloseIdleConnections)

	fx := newDriveFixture(t, &http.Client{Transport: transport})
	fx.writeFile(t, "cancel-me.bin", bytes.Repeat([]byte("Z"), 8<<10))

	runner, err := pipeline.New(&pipeline.Config{
		Source:         fx.sourceDir,
		Dest:           "/my-files/cancel-test",
		Scanner:        fx.newScanner(t),
		Store:          fx.manifest,
		Backend:        fx.backend,
		FolderWorkers:  2,
		FileWorkers:    2,
		RetryBaseDelay: time.Millisecond,
	})
	if err != nil {
		t.Fatalf("pipeline.New: %v", err)
	}

	_, err = runner.Run(runCtx)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("Runner.Run err = %v, want context.Canceled", err)
	}

	if checkErr := fx.manifest.Check(); checkErr != nil {
		t.Fatalf("store.Check after cancel: %v", checkErr)
	}

	// A second client with a distinct ClientUID must upload the same file
	// without hitting a 2500 draft conflict, proving the draft was rolled back.
	otherAPI := fx.srv.Client(&api.ClientConfig{
		Credentials: api.Credentials{UID: fx.session.UID, AccessToken: fx.session.AccessToken},
	})
	otherNodes, err := nodes.New(&nodes.Config{API: otherAPI, Keyrings: fx.keyrings})
	if err != nil {
		t.Fatalf("nodes.New(other): %v", err)
	}

	otherUp, err := upload.New(&upload.Config{
		API:       otherAPI,
		Nodes:     otherNodes,
		ClientUID: "other-client",
		Tool:      "other",
	})
	if err != nil {
		t.Fatalf("upload.New(other): %v", err)
	}

	destNode, err := otherNodes.Resolve(t.Context(), "/my-files/cancel-test", nodes.ResolveExisting)
	if err != nil {
		t.Fatalf("Resolve(cancel-test): %v", err)
	}

	f, err := os.Open(filepath.Join(fx.sourceDir, "cancel-me.bin"))
	if err != nil {
		t.Fatalf("open cancel-me.bin: %v", err)
	}

	t.Cleanup(func() {
		if closeErr := f.Close(); closeErr != nil {
			t.Errorf("close cancel-me.bin: %v", closeErr)
		}
	})

	if _, err = otherUp.Upload(t.Context(), destNode.ID, "cancel-me.bin", f, nil); err != nil {
		t.Fatalf("other client upload after cancel (draft leaked?): %v", err)
	}
}

// TestSyncDirtyFileComparesRemoteWithLastUpload verifies a dirty file edited
// locally is revised when its remote content is still what was last
// uploaded (only a rename or move touched it), and is a conflict when the
// remote content changed too.
func TestSyncDirtyFileComparesRemoteWithLastUpload(t *testing.T) {

	t.Parallel()

	tests := []struct {
		name string
		// remoteEdit uploads a new remote revision before the sync.
		remoteEdit bool
		// wantRevised and wantConflicts are the second sync's counts.
		wantRevised, wantConflicts int64
	}{
		{name: "only metadata changed remotely", remoteEdit: false, wantRevised: 1, wantConflicts: 0},
		{name: "content changed remotely", remoteEdit: true, wantRevised: 0, wantConflicts: 1},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {

			t.Parallel()

			fx := newDriveFixture(t, nil)
			aPath := fx.writeFile(t, "a.txt", []byte("version one"))

			runSync := func() pipeline.Summary {

				t.Helper()

				r, err := pipeline.New(&pipeline.Config{
					Source:         fx.sourceDir,
					Dest:           "/my-files/dirty",
					Scanner:        fx.newScanner(t),
					Store:          fx.manifest,
					Backend:        fx.backend,
					FolderWorkers:  1,
					FileWorkers:    1,
					OnChange:       pipeline.ChangeRevision,
					OnConflict:     pipeline.ConflictSkip,
					RetryBaseDelay: time.Millisecond,
				})
				if err != nil {
					t.Fatalf("pipeline.New: %v", err)
				}

				sum, err := r.Run(t.Context())
				if err != nil {
					t.Fatalf("Runner.Run: %v", err)
				}

				return sum
			}

			if s1 := runSync(); s1.FilesUploaded != 1 {
				t.Fatalf("first sync summary = %+v, want 1 uploaded", s1)
			}

			rec, err := fx.manifest.Get("", "a.txt")
			if err != nil {
				t.Fatalf("store.Get(a.txt): %v", err)
			}

			if tc.remoteEdit {
				otherPath := filepath.Join(t.TempDir(), "other.txt")
				if err = os.WriteFile(otherPath, []byte("edited remotely"), 0o600); err != nil {
					t.Fatalf("write other.txt: %v", err)
				}

				if _, err = fx.backend.UploadRevision(t.Context(), rec.NodeID, otherPath, time.Now()); err != nil {
					t.Fatalf("remote UploadRevision: %v", err)
				}
			}

			if err = fx.manifest.AddDirty(rec.NodeID); err != nil {
				t.Fatalf("AddDirty: %v", err)
			}

			if err = os.WriteFile(aPath, []byte("version two, edited locally"), 0o600); err != nil {
				t.Fatalf("WriteFile(a.txt v2): %v", err)
			}

			s2 := runSync()
			if s2.FilesRevised != tc.wantRevised || s2.FilesSkippedConflict != tc.wantConflicts {
				t.Fatalf("second sync summary = %+v, want %d revised, %d conflicts",
					s2, tc.wantRevised, tc.wantConflicts)
			}
		})
	}
}

// TestSyncRules1Through4AndDryRun exercises unchanged skips (rule 1),
// mtime-only vs content changes (rule 2), conflict adoption & skip/revision
// (rule 3), dirty-node recovery (rule 4), and dry-run mode.
func TestSyncRules1Through4AndDryRun(t *testing.T) {

	t.Parallel()

	fx := newDriveFixture(t, nil)
	aPath := fx.writeFile(t, "a.txt", []byte("version one"))
	bPath := fx.writeFile(t, "b.txt", []byte("unchanged content"))
	fx.writeFile(t, ".cache/ignored.txt", []byte("excluded"))

	runSync := func(onChange pipeline.ChangePolicy, onConflict pipeline.ConflictPolicy, dryRun bool) pipeline.Summary {
		t.Helper()

		r, err := pipeline.New(&pipeline.Config{
			Source:         fx.sourceDir,
			Dest:           "/my-files/rules",
			Scanner:        fx.newScanner(t, ".cache/"),
			Store:          fx.manifest,
			Backend:        fx.backend,
			FolderWorkers:  2,
			FileWorkers:    4,
			OnChange:       onChange,
			OnConflict:     onConflict,
			DryRun:         dryRun,
			RetryBaseDelay: time.Millisecond,
		})
		if err != nil {
			t.Fatalf("pipeline.New: %v", err)
		}

		sum, err := r.Run(t.Context())
		if err != nil {
			t.Fatalf("Runner.Run: %v", err)
		}

		return sum
	}

	// Run 1: initial upload of 2 files (plus 1 excluded folder).
	s1 := runSync(pipeline.ChangeRevision, pipeline.ConflictSkip, false)
	if s1.FilesUploaded != 2 || s1.Excluded != 1 {
		t.Fatalf("run 1 summary = %+v, want 2 uploaded, 1 excluded", s1)
	}

	// Run 2 (Rule 1): unchanged files skip with zero uploads.
	s2 := runSync(pipeline.ChangeRevision, pipeline.ConflictSkip, false)
	if s2.FilesUnchanged != 2 || s2.FilesUploaded != 0 || s2.FilesRevised != 0 {
		t.Fatalf("run 2 (rule 1) summary = %+v, want 2 unchanged", s2)
	}

	// Dry run leaves store untouched.
	sDry := runSync(pipeline.ChangeRevision, pipeline.ConflictSkip, true)
	if sDry.FilesUnchanged != 2 {
		t.Fatalf("dry run summary = %+v, want 2 unchanged", sDry)
	}

	// Rule 2a: touch mtime on b.txt without changing content -> SHA-1 match, 0 revisions.
	future := time.Now().Add(2 * time.Minute)
	if err := os.Chtimes(bPath, future, future); err != nil {
		t.Fatalf("Chtimes(b.txt): %v", err)
	}

	s2a := runSync(pipeline.ChangeRevision, pipeline.ConflictSkip, false)
	if s2a.FilesUnchanged != 2 || s2a.FilesRevised != 0 {
		t.Fatalf("rule 2a (mtime-only) summary = %+v, want 2 unchanged, 0 revised", s2a)
	}

	// Rule 2b: modify a.txt -> skipped under ChangeSkip, revised under ChangeRevision.
	if err := os.WriteFile(aPath, []byte("version two"), 0o600); err != nil {
		t.Fatalf("WriteFile(a.txt v2): %v", err)
	}

	sSkip := runSync(pipeline.ChangeSkip, pipeline.ConflictSkip, false)
	if sSkip.FilesSkippedChanged != 1 || sSkip.FilesRevised != 0 {
		t.Fatalf("rule 2b (ChangeSkip) summary = %+v, want 1 skipped changed", sSkip)
	}

	sRev := runSync(pipeline.ChangeRevision, pipeline.ConflictSkip, false)
	if sRev.FilesRevised != 1 || sRev.FilesUnchanged != 1 {
		t.Fatalf("rule 2b (ChangeRevision) summary = %+v, want 1 revised, 1 unchanged", sRev)
	}

	// Rule 4: mark b.txt dirty and trash it remotely -> re-uploaded fresh.
	recB, err := fx.manifest.Get("", "b.txt")
	if err != nil {
		t.Fatalf("store.Get(b.txt): %v", err)
	}

	if _, err = fx.apiClient.TrashLinks(t.Context(), fx.srv.VolumeID(), []string{recB.NodeID}); err != nil {
		t.Fatalf("TrashLinks(b.txt): %v", err)
	}

	if err = fx.manifest.AddDirty(recB.NodeID); err != nil {
		t.Fatalf("AddDirty: %v", err)
	}

	sDirty := runSync(pipeline.ChangeRevision, pipeline.ConflictSkip, false)
	if sDirty.FilesUploaded != 1 || sDirty.FilesUnchanged != 1 {
		t.Fatalf("rule 4 (dirty trashed) summary = %+v, want 1 re-uploaded, 1 unchanged", sDirty)
	}

	// Rule 3: fresh empty store against existing remote files.
	// b.txt matches remote -> adopted; a.txt differs locally -> skipped_conflict.
	if err = os.WriteFile(aPath, []byte("local diverged"), 0o600); err != nil {
		t.Fatalf("WriteFile(a.txt diverged): %v", err)
	}

	freshStore, err := store.Open(filepath.Join(t.TempDir(), "fresh-state"))
	if err != nil {
		t.Fatalf("store.Open(fresh): %v", err)
	}

	t.Cleanup(func() {
		if closeErr := freshStore.Close(); closeErr != nil {
			t.Errorf("freshStore.Close: %v", closeErr)
		}
	})

	freshRunner, err := pipeline.New(&pipeline.Config{
		Source:         fx.sourceDir,
		Dest:           "/my-files/rules",
		Scanner:        fx.newScanner(t, ".cache/"),
		Store:          freshStore,
		Backend:        fx.backend,
		OnConflict:     pipeline.ConflictSkip,
		RetryBaseDelay: time.Millisecond,
	})
	if err != nil {
		t.Fatalf("pipeline.New(fresh): %v", err)
	}

	sAdopt, err := freshRunner.Run(t.Context())
	if err != nil {
		t.Fatalf("Runner.Run(fresh): %v", err)
	}

	if sAdopt.FilesAdopted != 1 || sAdopt.FilesSkippedConflict != 1 {
		t.Fatalf("rule 3 summary = %+v, want 1 adopted and 1 skipped_conflict", sAdopt)
	}

	recA, err := freshStore.Get("", "a.txt")
	if err != nil || recA.Status != store.StatusSkippedConflict {
		t.Fatalf("freshStore.Get(a.txt) = (%+v, %v), want StatusSkippedConflict", recA, err)
	}
}
