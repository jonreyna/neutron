package watch_test

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jonreyna/neutron/internal/drive/api"
	"github.com/jonreyna/neutron/internal/drive/nodes"
	"github.com/jonreyna/neutron/internal/inotify"
	"github.com/jonreyna/neutron/internal/store"
	"github.com/jonreyna/neutron/internal/testutil"
	"github.com/jonreyna/neutron/internal/watch"
)

// errTransientSnapshot simulates a temporary snapshot upload error.
var errTransientSnapshot = errors.New("transient snapshot")

// TestWatchEditorSaveBurstAndExcludes verifies editor atomic-save bursts
// coalesce into a single upload and excluded/editor temp files never upload.
func TestWatchEditorSaveBurstAndExcludes(t *testing.T) {

	t.Parallel()

	fx, _ := newWatchFixture(t, nil)
	_, wait := startDaemon(t, &watch.Config{
		Profile:        "editor-test",
		Source:         fx.sourceDir,
		Dest:           "/my-files/watch-editor",
		StateDir:       fx.stateDir,
		Store:          fx.manifest,
		Backend:        fx.backend,
		Excludes:       []string{"*.log"},
		QuietPeriod:    250 * time.Millisecond,
		MaxDelay:       3 * time.Second,
		RemotePoll:     time.Hour,
		ReconcileEvery: time.Hour,
	})

	// Write editor temp files and excluded files, then atomic-rename over
	// doc.txt and touch it again within QuietPeriod.
	fx.writeFile(t, "doc.txt.swp", []byte("swap"))
	fx.writeFile(t, "doc.txt~", []byte("backup"))
	fx.writeFile(t, ".#doc.txt", []byte("emacs-lock"))
	fx.writeFile(t, "4913", []byte("vim-probe"))
	fx.writeFile(t, "debug.log", []byte("excluded"))
	tmpPath := fx.writeFile(t, "doc.txt.tmp", []byte("draft-1"))

	docPath := filepath.Join(fx.sourceDir, "doc.txt")
	if err := os.Rename(tmpPath, docPath); err != nil {
		t.Fatalf("rename tmp -> doc.txt: %v", err)
	}

	time.Sleep(50 * time.Millisecond)
	if err := os.WriteFile(docPath, []byte("final-content"), 0o600); err != nil {
		t.Fatalf("rewrite doc.txt: %v", err)
	}

	waitUntil(t, "doc.txt synced", func() bool {
		rec, err := fx.manifest.Get("", "doc.txt")
		return err == nil && rec.Status == store.StatusSynced && rec.Size == int64(len("final-content"))
	})

	// Wait one extra quiet period to confirm no duplicate upload or temp upload.
	time.Sleep(350 * time.Millisecond)

	st, err := watch.ReadStatus(fx.stateDir)
	if err != nil {
		t.Fatalf("ReadStatus: %v", err)
	}

	if st.Uploads != 1 {
		t.Fatalf("Uploads = %d, want 1 coalesced upload", st.Uploads)
	}

	for _, ignored := range []string{"doc.txt.swp", "doc.txt~", ".#doc.txt", "4913", "debug.log", "doc.txt.tmp"} {
		if _, err := fx.manifest.Get("", ignored); err == nil {
			t.Errorf("ignored file %q was unexpectedly synced", ignored)
		}
	}

	if err := wait(); err != nil {
		t.Fatalf("wait: %v", err)
	}
}

// TestWatchContinuousWriteUploadsAtMaxDelayAndRetriesFileChanged verifies
// continuous writes upload when MaxDelay elapses and ErrFileChanged retries.
func TestWatchContinuousWriteUploadsAtMaxDelayAndRetriesFileChanged(t *testing.T) {

	t.Parallel()

	fx, _ := newWatchFixture(t, nil)
	wrapped := &fileChangedOnceBackend{
		BackendInterface: fx.backend,
		targetName:       "stream.txt",
	}

	_, wait := startDaemon(t, &watch.Config{
		Profile:        "max-delay-test",
		Source:         fx.sourceDir,
		Dest:           "/my-files/watch-maxdelay",
		StateDir:       fx.stateDir,
		Store:          fx.manifest,
		Backend:        wrapped,
		QuietPeriod:    500 * time.Millisecond,
		MaxDelay:       600 * time.Millisecond,
		RemotePoll:     time.Hour,
		ReconcileEvery: time.Hour,
	})

	// Continuously rewrite stream.txt faster than QuietPeriod so only
	// MaxDelay triggers the upload.
	stopWrite := make(chan struct{})
	writerDone := make(chan struct{})
	go func() {
		defer close(writerDone)
		for i := range 20 {
			select {
			case <-stopWrite:
				return
			default:
			}

			fx.writeFile(t, "stream.txt", fmt.Appendf(nil, "tick-%02d", i))
			time.Sleep(100 * time.Millisecond)
		}
	}()

	waitUntil(t, "stream.txt uploaded after max-delay + ErrFileChanged retry", func() bool {
		rec, err := fx.manifest.Get("", "stream.txt")
		return err == nil && rec.Status == store.StatusSynced
	})

	close(stopWrite)
	<-writerDone

	if wrapped.attempts.Load() < 2 {
		t.Fatalf("Upload attempts = %d, want >= 2 (initial ErrFileChanged + retry)", wrapped.attempts.Load())
	}

	if err := wait(); err != nil {
		t.Fatalf("wait: %v", err)
	}
}

// TestWatchRenameFileAnd1000FileDirUsesZeroBlockUploads verifies renaming a
// file and a 1,000-file directory uses MoveNode with zero block uploads and
// re-keys all 1,000 manifest entries.
func TestWatchRenameFileAnd1000FileDirUsesZeroBlockUploads(t *testing.T) {

	t.Parallel()

	const bulkCount = 1000

	fx, _ := newWatchFixture(t, nil)
	fx.writeFile(t, "solo.txt", []byte("solo-data"))
	fx.writeFile(t, "bulk/f0000.txt", []byte("x"))

	// Write the remaining 999 files on disk and pre-seed matching synced
	// manifest records so initial sync creates real solo.txt, bulk/, and
	// bulk/f0000.txt on drivetest while skipping the rest via Rule 1.
	for i := 1; i < bulkCount; i++ {
		name := fmt.Sprintf("f%04d.txt", i)
		abs := fx.writeFile(t, "bulk/"+name, []byte("x"))
		info, err := os.Stat(abs)
		if err != nil {
			t.Fatalf("stat %s: %v", abs, err)
		}

		rec := store.Record{
			Kind:      store.KindFile,
			Size:      info.Size(),
			MtimeSec:  info.ModTime().Unix(),
			MtimeNsec: int32(info.ModTime().Nanosecond()), //nolint:gosec // G115: bounded nanoseconds
			NodeID:    fmt.Sprintf("seeded-node-%04d", i),
			Status:    store.StatusSynced,
		}
		if err := fx.manifest.Put("bulk", name, &rec); err != nil {
			t.Fatalf("seed manifest bulk/%s: %v", name, err)
		}
	}

	if err := fx.manifest.Flush(); err != nil {
		t.Fatalf("flush seeded manifest: %v", err)
	}

	_, wait := startDaemon(t, &watch.Config{
		Profile:        "rename-1000-test",
		Source:         fx.sourceDir,
		Dest:           "/my-files/watch-rename",
		StateDir:       fx.stateDir,
		Store:          fx.manifest,
		Backend:        fx.backend,
		FolderWorkers:  4,
		FileWorkers:    8,
		QuietPeriod:    100 * time.Millisecond,
		MaxDelay:       time.Second,
		RemotePoll:     time.Hour,
		ReconcileEvery: time.Hour,
	})

	blocksBefore := fx.blockUploads.Load()

	soloOld := filepath.Join(fx.sourceDir, "solo.txt")
	soloNew := filepath.Join(fx.sourceDir, "solo-renamed.txt")
	if err := os.Rename(soloOld, soloNew); err != nil {
		t.Fatalf("rename solo.txt: %v", err)
	}

	bulkOld := filepath.Join(fx.sourceDir, "bulk")
	bulkNew := filepath.Join(fx.sourceDir, "bulk-renamed")
	if err := os.Rename(bulkOld, bulkNew); err != nil {
		t.Fatalf("rename bulk: %v", err)
	}

	waitUntil(t, "both renames applied", func() bool {
		st, err := watch.ReadStatus(fx.stateDir)
		return err == nil && st.Moves >= 2
	})

	if got := fx.blockUploads.Load() - blocksBefore; got != 0 {
		t.Fatalf("block uploads during renames = %d, want 0", got)
	}

	if _, err := fx.manifest.Get("", "solo-renamed.txt"); err != nil {
		t.Fatalf("manifest missing solo-renamed.txt: %v", err)
	}

	if _, err := fx.manifest.Get("", "solo.txt"); err == nil {
		t.Fatal("manifest still has old solo.txt key")
	}

	for i := range bulkCount {
		name := fmt.Sprintf("f%04d.txt", i)
		if _, err := fx.manifest.Get("bulk-renamed", name); err != nil {
			t.Fatalf("manifest missing bulk-renamed/%s: %v", name, err)
		}

		if _, err := fx.manifest.Get("bulk", name); err == nil {
			t.Fatalf("manifest still has old bulk/%s key", name)
		}
	}

	root, err := fx.nodesStore.Resolve(t.Context(), "/my-files/watch-rename", nodes.ResolveExisting)
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}

	var bulkID string
	foundSolo := false
	for ch, iterErr := range fx.nodesStore.Children(t.Context(), root.ID) {
		if iterErr != nil {
			t.Fatalf("Children(root): %v", iterErr)
		}

		if ch.Name == "solo-renamed.txt" {
			foundSolo = true
		}

		if ch.Name == "bulk-renamed" {
			bulkID = ch.ID
		}
	}

	if !foundSolo || bulkID == "" {
		t.Fatalf("remote children missing renamed items: foundSolo=%v bulkID=%q", foundSolo, bulkID)
	}

	foundChild := false
	for ch, iterErr := range fx.nodesStore.Children(t.Context(), bulkID) {
		if iterErr != nil {
			t.Fatalf("Children(bulk-renamed): %v", iterErr)
		}

		if ch.Name == "f0000.txt" {
			foundChild = true
		}
	}

	if !foundChild {
		t.Fatal("remote bulk-renamed missing real child f0000.txt")
	}

	if err := wait(); err != nil {
		t.Fatalf("wait: %v", err)
	}
}

// TestWatchMoveAcrossFoldersUsesZeroBlockUploads verifies a file or a
// folder moved into another folder moves its Drive node, with no block
// uploads, and leaves nothing behind in the old folder.
func TestWatchMoveAcrossFoldersUsesZeroBlockUploads(t *testing.T) {

	t.Parallel()

	tests := []struct {
		name string
		// oldRel and newRel are the source-relative paths before and after.
		oldRel, newRel string
		// wantKeys are the manifest (dir, name) keys that must exist after.
		wantKeys [][2]string
	}{
		{
			name:     "file into a sibling folder",
			oldRel:   "a/one.txt",
			newRel:   "b/one-moved.txt",
			wantKeys: [][2]string{{"b", "one-moved.txt"}},
		},
		{
			name:     "folder into a sibling folder",
			oldRel:   "a/sub",
			newRel:   "b/sub-moved",
			wantKeys: [][2]string{{"b", "sub-moved"}, {"b/sub-moved", "two.txt"}},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {

			t.Parallel()

			fx, _ := newWatchFixture(t, nil)
			fx.writeFile(t, "a/one.txt", []byte("one"))
			fx.writeFile(t, "a/sub/two.txt", []byte("two"))
			fx.writeFile(t, "b/keep.txt", []byte("keep"))

			_, wait := startDaemon(t, &watch.Config{
				Profile:        "move-across-test",
				Source:         fx.sourceDir,
				Dest:           "/my-files/watch-move",
				StateDir:       fx.stateDir,
				Store:          fx.manifest,
				Backend:        fx.backend,
				QuietPeriod:    100 * time.Millisecond,
				MaxDelay:       time.Second,
				RemotePoll:     time.Hour,
				ReconcileEvery: time.Hour,
			})

			blocksBefore := fx.blockUploads.Load()

			oldAbs := filepath.Join(fx.sourceDir, filepath.FromSlash(tc.oldRel))
			newAbs := filepath.Join(fx.sourceDir, filepath.FromSlash(tc.newRel))
			if err := os.Rename(oldAbs, newAbs); err != nil {
				t.Fatalf("rename %s: %v", tc.oldRel, err)
			}

			waitUntil(t, "move applied", func() bool {
				st, err := watch.ReadStatus(fx.stateDir)
				return err == nil && st.Moves >= 1
			})

			if got := fx.blockUploads.Load() - blocksBefore; got != 0 {
				t.Fatalf("block uploads during move = %d, want 0", got)
			}

			for _, key := range tc.wantKeys {
				if _, err := fx.manifest.Get(key[0], key[1]); err != nil {
					t.Fatalf("manifest missing %s/%s: %v", key[0], key[1], err)
				}
			}

			ctx := t.Context()
			newPath := "/my-files/watch-move/" + tc.newRel
			if _, err := fx.nodesStore.Resolve(ctx, newPath, nodes.ResolveExisting); err != nil {
				t.Fatalf("Resolve %s: %v", newPath, err)
			}

			oldPath := "/my-files/watch-move/" + tc.oldRel
			if _, err := fx.nodesStore.Resolve(ctx, oldPath, nodes.ResolveExisting); err == nil {
				t.Fatalf("Resolve %s succeeded after the move", oldPath)
			}

			if err := wait(); err != nil {
				t.Fatalf("wait: %v", err)
			}
		})
	}
}

// TestWatchRenameCarriesPendingChanges verifies an edit, create or delete
// still waiting for its quiet period is applied at the new path when the
// file or its folder is renamed before the change is sent.
func TestWatchRenameCarriesPendingChanges(t *testing.T) {

	t.Parallel()

	edited := []byte("edited after the first sync")

	tests := []struct {
		name string
		// change edits the tree, just before the rename.
		change func(t *testing.T, fx *watchFixture)
		// oldRel and newRel are the source-relative paths renamed.
		oldRel, newRel string
		// wantDir and wantName are the manifest key checked afterward.
		wantDir, wantName string
		// wantSize is the record's size, or -1 when the record must be gone.
		wantSize int64
	}{
		{
			name:     "file edited then renamed",
			change:   func(t *testing.T, fx *watchFixture) { t.Helper(); fx.writeFile(t, "a/one.txt", edited) },
			oldRel:   "a/one.txt",
			newRel:   "a/renamed.txt",
			wantDir:  "a",
			wantName: "renamed.txt",
			wantSize: int64(len(edited)),
		},
		{
			name:     "file edited then its folder renamed",
			change:   func(t *testing.T, fx *watchFixture) { t.Helper(); fx.writeFile(t, "a/sub/two.txt", edited) },
			oldRel:   "a/sub",
			newRel:   "a/sub-renamed",
			wantDir:  "a/sub-renamed",
			wantName: "two.txt",
			wantSize: int64(len(edited)),
		},
		{
			name:     "file created then its folder renamed",
			change:   func(t *testing.T, fx *watchFixture) { t.Helper(); fx.writeFile(t, "a/sub/three.txt", edited) },
			oldRel:   "a/sub",
			newRel:   "a/sub-renamed",
			wantDir:  "a/sub-renamed",
			wantName: "three.txt",
			wantSize: int64(len(edited)),
		},
		{
			name: "file deleted then its folder renamed",
			change: func(t *testing.T, fx *watchFixture) {

				t.Helper()

				if err := os.Remove(filepath.Join(fx.sourceDir, "a", "sub", "two.txt")); err != nil {
					t.Fatalf("remove two.txt: %v", err)
				}
			},
			oldRel:   "a/sub",
			newRel:   "a/sub-renamed",
			wantDir:  "a/sub-renamed",
			wantName: "two.txt",
			wantSize: -1,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {

			t.Parallel()

			fx, _ := newWatchFixture(t, nil)
			fx.writeFile(t, "a/one.txt", []byte("one"))
			fx.writeFile(t, "a/sub/two.txt", []byte("two"))

			_, wait := startDaemon(t, &watch.Config{
				Profile:        "rename-pending-test",
				Source:         fx.sourceDir,
				Dest:           "/my-files/watch-rename-pending",
				StateDir:       fx.stateDir,
				Store:          fx.manifest,
				Backend:        fx.backend,
				QuietPeriod:    2 * time.Second,
				MaxDelay:       10 * time.Second,
				RemotePoll:     time.Hour,
				ReconcileEvery: time.Hour,
				Delete:         true,
			})

			tc.change(t, fx)

			oldAbs := filepath.Join(fx.sourceDir, filepath.FromSlash(tc.oldRel))
			newAbs := filepath.Join(fx.sourceDir, filepath.FromSlash(tc.newRel))
			if err := os.Rename(oldAbs, newAbs); err != nil {
				t.Fatalf("rename %s: %v", tc.oldRel, err)
			}

			waitUntil(t, "pending change applied at the new path", func() bool {

				rec, err := fx.manifest.Get(tc.wantDir, tc.wantName)
				if tc.wantSize < 0 {
					st, stErr := watch.ReadStatus(fx.stateDir)
					return stErr == nil && st.Moves >= 1 && st.Deletes >= 1 && err != nil
				}

				return err == nil && rec.Size == tc.wantSize
			})

			if err := wait(); err != nil {
				t.Fatalf("wait: %v", err)
			}
		})
	}
}

// TestWatchRenameDuringUploadUploadsTheRest verifies the files of a new
// folder still get uploaded when the folder is renamed while the daemon is
// partway through uploading them.
func TestWatchRenameDuringUploadUploadsTheRest(t *testing.T) {

	t.Parallel()

	fx, _ := newWatchFixture(t, nil)
	wrapped := &backendRenameAfterUpload{
		BackendInterface: fx.backend,
		oldDir:           filepath.Join(fx.sourceDir, "incoming"),
		newDir:           filepath.Join(fx.sourceDir, "renamed"),
	}

	_, wait := startDaemon(t, &watch.Config{
		Profile:        "rename-during-upload-test",
		Source:         fx.sourceDir,
		Dest:           "/my-files/watch-rename-upload",
		StateDir:       fx.stateDir,
		Store:          fx.manifest,
		Backend:        wrapped,
		QuietPeriod:    100 * time.Millisecond,
		MaxDelay:       time.Second,
		RemotePoll:     time.Hour,
		ReconcileEvery: time.Hour,
	})

	names := []string{"f0.txt", "f1.txt", "f2.txt", "f3.txt", "f4.txt"}
	staged := filepath.Join(t.TempDir(), "incoming")
	if err := os.Mkdir(staged, 0o750); err != nil {
		t.Fatalf("mkdir staged: %v", err)
	}

	for _, name := range names {
		if err := os.WriteFile(filepath.Join(staged, name), []byte(name), 0o600); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
	}

	if err := os.Rename(staged, wrapped.oldDir); err != nil {
		t.Fatalf("move staged folder in: %v", err)
	}

	waitUntil(t, "every file uploaded under the new folder name", func() bool {

		for _, name := range names {
			if _, err := fx.manifest.Get("renamed", name); err != nil {
				return false
			}
		}

		return true
	})

	if err, ok := wrapped.renameErr.Load().(error); ok {
		t.Fatalf("rename during upload: %v", err)
	}

	if err := wait(); err != nil {
		t.Fatalf("wait: %v", err)
	}
}

// TestWatchFolderCreatedBeforeParentRenameStaysWatched verifies a folder
// created just before its parent folder is renamed keeps getting watched
// when the daemon handles the folder's create event only after the rename,
// so later changes inside it still sync.
func TestWatchFolderCreatedBeforeParentRenameStaysWatched(t *testing.T) {

	t.Parallel()

	tests := []struct {
		name string
		// change edits the new folder after it reached Drive.
		change func(t *testing.T, fx *watchFixture)
		// synced reports whether the change reached the manifest.
		synced func(fx *watchFixture) bool
	}{
		{
			name: "file deleted",
			change: func(t *testing.T, fx *watchFixture) {

				t.Helper()

				if err := os.Remove(filepath.Join(fx.sourceDir, "b", "new", "f.txt")); err != nil {
					t.Fatalf("remove f.txt: %v", err)
				}
			},
			synced: func(fx *watchFixture) bool {
				_, err := fx.manifest.Get("b/new", "f.txt")
				return errors.Is(err, store.ErrNotFound)
			},
		},
		{
			name:   "file created",
			change: func(t *testing.T, fx *watchFixture) { t.Helper(); fx.writeFile(t, "b/new/g.txt", []byte("g")) },
			synced: func(fx *watchFixture) bool {
				_, err := fx.manifest.Get("b/new", "g.txt")
				return err == nil
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {

			t.Parallel()

			fx, _ := newWatchFixture(t, nil)
			fx.writeFile(t, "a/one.txt", []byte("one"))

			// Create a/new and rename a to b while the daemon is busy
			// uploading trigger.txt, so it reads the create event for
			// a/new only after a/new is gone.
			wrapped := &backendActAfterUpload{
				BackendInterface: fx.backend,
				trash:            fx.backend,
				trigger:          filepath.Join(fx.sourceDir, "trigger.txt"),
				act: func() error {

					if err := os.Mkdir(filepath.Join(fx.sourceDir, "a", "new"), 0o750); err != nil {
						return fmt.Errorf("mkdir a/new: %w", err)
					}

					if err := os.WriteFile(filepath.Join(fx.sourceDir, "a", "new", "f.txt"), []byte("f"), 0o600); err != nil {
						return fmt.Errorf("write a/new/f.txt: %w", err)
					}

					if err := os.Rename(filepath.Join(fx.sourceDir, "a"), filepath.Join(fx.sourceDir, "b")); err != nil {
						return fmt.Errorf("rename a to b: %w", err)
					}

					return nil
				},
			}

			_, wait := startDaemon(t, &watch.Config{
				Profile:        "new-folder-parent-renamed-test",
				Source:         fx.sourceDir,
				Dest:           "/my-files/watch-new-folder-parent-renamed",
				StateDir:       fx.stateDir,
				Store:          fx.manifest,
				Backend:        wrapped,
				QuietPeriod:    100 * time.Millisecond,
				MaxDelay:       time.Second,
				RemotePoll:     time.Hour,
				ReconcileEvery: time.Hour,
				Delete:         true,
			})

			fx.writeFile(t, "trigger.txt", []byte("trigger"))

			waitUntil(t, "b/new/f.txt uploaded", func() bool {
				_, err := fx.manifest.Get("b/new", "f.txt")
				return err == nil
			})

			if err, ok := wrapped.actErr.Load().(error); ok {
				t.Fatalf("change during upload: %v", err)
			}

			tc.change(t, fx)
			waitUntil(t, "change inside b/new synced", func() bool { return tc.synced(fx) })

			if err := wait(); err != nil {
				t.Fatalf("wait: %v", err)
			}
		})
	}
}

// TestWatchReportsRunningOnlyAfterWatchesAreAdded verifies status.json
// doesn't say running while the daemon is still adding its watches, since
// a change made then would be missed until the next reconcile. It is one
// startup sequence, so it has no table.
func TestWatchReportsRunningOnlyAfterWatchesAreAdded(t *testing.T) {

	t.Parallel()

	fx, _ := newWatchFixture(t, nil)
	fx.writeFile(t, "a/one.txt", []byte("one"))

	probe := &watcherStatusOnAdd{WatcherInterface: newInjectableWatcher(t), stateDir: fx.stateDir}

	_, wait := startDaemon(t, &watch.Config{
		Profile:        "starting-state-test",
		Source:         fx.sourceDir,
		Dest:           "/my-files/watch-starting",
		StateDir:       fx.stateDir,
		Store:          fx.manifest,
		Backend:        fx.backend,
		Watcher:        probe,
		QuietPeriod:    100 * time.Millisecond,
		MaxDelay:       time.Second,
		RemotePoll:     time.Hour,
		ReconcileEvery: time.Hour,
	})

	if probe.state == watch.StateRunning {
		t.Fatalf("status.json said %q before the first watch was added", probe.state)
	}

	st, err := watch.ReadStatus(fx.stateDir)
	if err != nil || st.State != watch.StateRunning {
		t.Fatalf("status after ready = %+v, err %v; want state %q", st, err, watch.StateRunning)
	}

	if err := wait(); err != nil {
		t.Fatalf("wait: %v", err)
	}
}

// TestWatchNewDirWithPreexistingFilesUploadsAll verifies files already
// present inside a newly created or moved-in directory are uploaded.
func TestWatchNewDirWithPreexistingFilesUploadsAll(t *testing.T) {

	t.Parallel()

	fx, _ := newWatchFixture(t, nil)
	_, wait := startDaemon(t, &watch.Config{
		Profile:        "new-dir-test",
		Source:         fx.sourceDir,
		Dest:           "/my-files/watch-newdir",
		StateDir:       fx.stateDir,
		Store:          fx.manifest,
		Backend:        fx.backend,
		QuietPeriod:    100 * time.Millisecond,
		MaxDelay:       time.Second,
		RemotePoll:     time.Hour,
		ReconcileEvery: time.Hour,
	})

	// Stage a directory with nested files outside sourceDir and atomically
	// move it in so files exist before any watch is attached to it.
	stageParent := t.TempDir()
	stagedDir := filepath.Join(stageParent, "moved-in")
	if err := os.MkdirAll(filepath.Join(stagedDir, "sub"), 0o750); err != nil {
		t.Fatalf("MkdirAll staged: %v", err)
	}

	if err := os.WriteFile(filepath.Join(stagedDir, "a.txt"), []byte("aaa"), 0o600); err != nil {
		t.Fatalf("write a.txt: %v", err)
	}

	if err := os.WriteFile(filepath.Join(stagedDir, "sub", "b.txt"), []byte("bbb"), 0o600); err != nil {
		t.Fatalf("write b.txt: %v", err)
	}

	if err := os.Rename(stagedDir, filepath.Join(fx.sourceDir, "moved-in")); err != nil {
		t.Fatalf("rename staged dir into source: %v", err)
	}

	waitUntil(t, "both pre-existing nested files synced", func() bool {
		_, errA := fx.manifest.Get("moved-in", "a.txt")
		_, errB := fx.manifest.Get("moved-in/sub", "b.txt")
		return errA == nil && errB == nil
	})

	if err := wait(); err != nil {
		t.Fatalf("wait: %v", err)
	}
}

// TestWatchQueueOverflowTriggersFullReconcile verifies an injected
// IN_Q_OVERFLOW event triggers a full reconcile pass.
func TestWatchQueueOverflowTriggersFullReconcile(t *testing.T) {

	t.Parallel()

	fx, _ := newWatchFixture(t, nil)
	iw := newInjectableWatcher(t)

	_, wait := startDaemon(t, &watch.Config{
		Profile:        "overflow-test",
		Source:         fx.sourceDir,
		Dest:           "/my-files/watch-overflow",
		StateDir:       fx.stateDir,
		Store:          fx.manifest,
		Backend:        fx.backend,
		Watcher:        iw,
		QuietPeriod:    200 * time.Millisecond,
		MaxDelay:       time.Second,
		RemotePoll:     time.Hour,
		ReconcileEvery: time.Hour,
	})

	iw.inject(inotify.Event{Mask: inotify.MaskQOverflow})

	waitUntil(t, "reconcile count incremented after IN_Q_OVERFLOW", func() bool {
		st, err := watch.ReadStatus(fx.stateDir)
		return err == nil && st.Reconciles >= 2
	})

	if err := wait(); err != nil {
		t.Fatalf("wait: %v", err)
	}
}

// TestWatchMaxDeleteWindowPausesDeletesButUploadsContinue verifies exceeding
// --max-delete pauses deletions, records paused paths in status.json, and
// lets subsequent uploads continue.
func TestWatchMaxDeleteWindowPausesDeletesButUploadsContinue(t *testing.T) {

	t.Parallel()

	fx, _ := newWatchFixture(t, nil)
	fx.writeFile(t, "d1.txt", []byte("one"))
	fx.writeFile(t, "d2.txt", []byte("two"))
	fx.writeFile(t, "d3.txt", []byte("three"))

	_, wait := startDaemon(t, &watch.Config{
		Profile:        "max-delete-test",
		Source:         fx.sourceDir,
		Dest:           "/my-files/watch-maxdel",
		StateDir:       fx.stateDir,
		Store:          fx.manifest,
		Backend:        fx.backend,
		Delete:         true,
		MaxDelete:      1,
		DeleteWindow:   time.Minute,
		QuietPeriod:    100 * time.Millisecond,
		MaxDelay:       time.Second,
		RemotePoll:     time.Hour,
		ReconcileEvery: time.Hour,
	})

	// First delete is within the cap of 1.
	if err := os.Remove(filepath.Join(fx.sourceDir, "d1.txt")); err != nil {
		t.Fatalf("remove d1.txt: %v", err)
	}

	waitUntil(t, "d1.txt deleted remotely", func() bool {
		st, err := watch.ReadStatus(fx.stateDir)
		return err == nil && st.Deletes == 1
	})

	// Second delete exceeds the sliding window cap and pauses deletions.
	if err := os.Remove(filepath.Join(fx.sourceDir, "d2.txt")); err != nil {
		t.Fatalf("remove d2.txt: %v", err)
	}

	waitUntil(t, "deletions paused in status.json", func() bool {
		st, err := watch.ReadStatus(fx.stateDir)
		return err == nil && st.DeletesPaused && slices.Contains(st.PausedDeletes, "d2.txt")
	})

	// Verify d2.txt was NOT deleted from manifest/remote.
	if _, err := fx.manifest.Get("", "d2.txt"); err != nil {
		t.Fatalf("d2.txt was deleted despite pause: %v", err)
	}

	// Verify new uploads still succeed while deletions are paused.
	fx.writeFile(t, "after-pause.txt", []byte("still-uploading"))
	waitUntil(t, "after-pause.txt uploaded while deletes paused", func() bool {
		rec, err := fx.manifest.Get("", "after-pause.txt")
		return err == nil && rec.Status == store.StatusSynced
	})

	if err := wait(); err != nil {
		t.Fatalf("wait: %v", err)
	}
}

// TestWatchCancelMidUploadLeavesNoDraftAndZeroLeakedGoroutines cancels the
// daemon mid-block-upload, verifies no draft remains on drivetest, checks
// for zero leaked goroutines, and confirms restarting uploads the file.
//
//nolint:paralleltest // CheckGoroutines inspects the process-wide goroutine count
func TestWatchCancelMidUploadLeavesNoDraftAndZeroLeakedGoroutines(t *testing.T) {

	testutil.CheckGoroutines(t)

	var cancelDaemon context.CancelFunc
	fx, tr := newWatchFixture(t, func() {
		if cancelDaemon != nil {
			cancelDaemon()
		}
	})

	var wait func() error
	cancelDaemon, wait = startDaemon(t, &watch.Config{
		Profile:        "cancel-test",
		Source:         fx.sourceDir,
		Dest:           "/my-files/watch-cancel",
		StateDir:       fx.stateDir,
		Store:          fx.manifest,
		Backend:        fx.backend,
		QuietPeriod:    100 * time.Millisecond,
		MaxDelay:       time.Second,
		RemotePoll:     time.Hour,
		ReconcileEvery: time.Hour,
	})

	// Arm cancellation on the next block upload and write a new file.
	tr.armed.Store(true)
	fx.writeFile(t, "interrupted.bin", []byte("payload-for-mid-upload-cancel"))

	// Wait for the transport to fire cancelDaemon and daemon to exit cleanly.
	waitUntil(t, "mid-upload cancel triggered", func() bool {
		return tr.tripped.Load()
	})

	if err := wait(); err != nil {
		t.Fatalf("first daemon Run returned error on cancel: %v", err)
	}

	if _, err := fx.manifest.Get("", "interrupted.bin"); err == nil {
		t.Fatal("interrupted.bin should not be recorded as synced after cancel")
	}

	// Restart with a DIFFERENT ClientUID: if a draft were left behind, the
	// second client would hit a draft conflict instead of uploading cleanly.
	secondary := fx.newSecondaryBackend(t, "other-watch-client")
	_, wait2 := startDaemon(t, &watch.Config{
		Profile:        "cancel-test",
		Source:         fx.sourceDir,
		Dest:           "/my-files/watch-cancel",
		StateDir:       fx.stateDir,
		Store:          fx.manifest,
		Backend:        secondary,
		QuietPeriod:    100 * time.Millisecond,
		MaxDelay:       time.Second,
		RemotePoll:     time.Hour,
		ReconcileEvery: time.Hour,
	})

	waitUntil(t, "restarted daemon synced interrupted.bin", func() bool {
		rec, err := fx.manifest.Get("", "interrupted.bin")
		return err == nil && rec.Status == store.StatusSynced
	})

	if err := wait2(); err != nil {
		t.Fatalf("second daemon shutdown: %v", err)
	}
}

// TestWatchLowMaxWatchesReportsUnwatchedAndReconciles verifies watch-limit
// exhaustion records unwatched subtrees in status.json and periodic
// reconcile still syncs files inside them.
func TestWatchLowMaxWatchesReportsUnwatchedAndReconciles(t *testing.T) {

	t.Parallel()

	fx, _ := newWatchFixture(t, nil)
	if err := os.MkdirAll(filepath.Join(fx.sourceDir, "unwatched-sub"), 0o750); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}

	_, wait := startDaemon(t, &watch.Config{
		Profile:        "limit-test",
		Source:         fx.sourceDir,
		Dest:           "/my-files/watch-limit",
		StateDir:       fx.stateDir,
		Store:          fx.manifest,
		Backend:        fx.backend,
		MaxWatches:     1,
		QuietPeriod:    100 * time.Millisecond,
		MaxDelay:       time.Second,
		RemotePoll:     time.Hour,
		ReconcileEvery: 200 * time.Millisecond,
	})

	st, err := watch.ReadStatus(fx.stateDir)
	if err != nil {
		t.Fatalf("ReadStatus: %v", err)
	}

	if !slices.Contains(st.UnwatchedSubtrees, "unwatched-sub") {
		t.Fatalf("UnwatchedSubtrees = %v, want unwatched-sub", st.UnwatchedSubtrees)
	}

	// Write a file inside the unwatched subtree; periodic reconcile picks it up.
	fx.writeFile(t, "unwatched-sub/deep.txt", []byte("reconciled"))

	waitUntil(t, "unwatched-sub/deep.txt synced by periodic reconcile", func() bool {
		rec, getErr := fx.manifest.Get("unwatched-sub", "deep.txt")
		return getErr == nil && rec.Status == store.StatusSynced
	})

	if err := wait(); err != nil {
		t.Fatalf("wait: %v", err)
	}
}

// TestWatchOnReconcileHook verifies OnReconcile runs on initial and periodic
// reconciles, continues watching on transient errors, and stops on fatal
// watch errors.
func TestWatchOnReconcileHook(t *testing.T) {

	t.Parallel()

	cases := []struct {
		name      string
		hookErr   error
		wantFatal bool
	}{
		{name: "succeeds on initial and periodic reconcile"},
		{name: "transient error logs and keeps watching", hookErr: errTransientSnapshot},
		{name: "fatal quota error stops daemon", hookErr: api.ErrQuotaExceeded, wantFatal: true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {

			t.Parallel()

			fx, _ := newWatchFixture(t, nil)
			var calls atomic.Int32
			cfg := &watch.Config{
				Profile:        "reconcile-hook",
				Source:         fx.sourceDir,
				Dest:           "/my-files/watch-hook",
				StateDir:       fx.stateDir,
				Store:          fx.manifest,
				Backend:        fx.backend,
				QuietPeriod:    100 * time.Millisecond,
				MaxDelay:       time.Second,
				RemotePoll:     time.Hour,
				ReconcileEvery: 150 * time.Millisecond,
				OnReconcile: func(context.Context) error {
					calls.Add(1)
					return tc.hookErr
				},
			}

			if tc.wantFatal {
				d, err := watch.New(cfg)
				if err != nil {
					t.Fatalf("watch.New: %v", err)
				}

				runErr := d.Run(t.Context())
				if !errors.Is(runErr, tc.hookErr) {
					t.Fatalf("Run err = %v, want %v", runErr, tc.hookErr)
				}

				return
			}

			_, wait := startDaemon(t, cfg)
			waitUntil(t, "OnReconcile called at least twice", func() bool {
				return calls.Load() >= 2
			})

			if err := wait(); err != nil {
				t.Fatalf("wait: %v", err)
			}
		})
	}
}
