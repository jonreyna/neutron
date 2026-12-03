package nodes_test

import (
	"errors"
	"testing"
	"time"

	"github.com/jonreyna/neutron/internal/drive/api"
	"github.com/jonreyna/neutron/internal/drive/cryptomodel"
	"github.com/jonreyna/neutron/internal/drive/nodes"
)

// TestMoveBetweenFoldersRenameInPlaceAndConflict verifies D8 checks:
// moving between folders (with full decryption under the new parent after
// cache eviction), renaming in place, and returning *api.ConflictError on
// name collisions (2500).
func TestMoveBetweenFoldersRenameInPlaceAndConflict(t *testing.T) {

	t.Parallel()

	fx := newTestFixture(t, 0, 0)
	ctx := t.Context()

	root, err := fx.store.Root(ctx)
	if err != nil {
		t.Fatalf("Root: %v", err)
	}

	srcDir, err := fx.store.CreateFolder(ctx, root.ID, "src", time.Now().UTC())
	if err != nil {
		t.Fatalf("CreateFolder src: %v", err)
	}

	dstDir, err := fx.store.CreateFolder(ctx, root.ID, "dst", time.Now().UTC())
	if err != nil {
		t.Fatalf("CreateFolder dst: %v", err)
	}

	childDir, err := fx.store.CreateFolder(ctx, srcDir.ID, "project", time.Now().UTC())
	if err != nil {
		t.Fatalf("CreateFolder project: %v", err)
	}

	grandchild, err := fx.store.CreateFolder(ctx, childDir.ID, "nested", time.Now().UTC())
	if err != nil {
		t.Fatalf("CreateFolder nested: %v", err)
	}

	// 1. Rename in place (same parent).
	renamed, err := fx.store.Move(ctx, childDir.ID, srcDir.ID, "project-renamed")
	if err != nil {
		t.Fatalf("Move (rename in place): %v", err)
	}

	if renamed.Name != "project-renamed" || renamed.ParentID != srcDir.ID {
		t.Fatalf("renamed = (%q, %s), want (project-renamed, %s)", renamed.Name, renamed.ParentID, srcDir.ID)
	}

	// Evict from cache and verify resolution and decryption from drivetest.
	fx.store.Invalidate(childDir.ID)
	resolvedRenamed, err := fx.store.Resolve(ctx, "/my-files/src/project-renamed", nodes.ResolveExisting)
	if err != nil || resolvedRenamed.ID != childDir.ID {
		t.Fatalf("Resolve renamed = (%s, %v), want %s", resolvedRenamed.ID, err, childDir.ID)
	}

	// 2. Move across folders with a new name.
	moved, err := fx.store.Move(ctx, childDir.ID, dstDir.ID, "moved-project")
	if err != nil {
		t.Fatalf("Move across folders: %v", err)
	}

	if moved.Name != "moved-project" || moved.ParentID != dstDir.ID {
		t.Fatalf("moved = (%q, %s), want (moved-project, %s)", moved.Name, moved.ParentID, dstDir.ID)
	}

	// Clear cache for moved folder and its child, then verify full decryption
	// under dstDir's key and hash key!
	fx.store.Invalidate(childDir.ID)
	fx.store.Invalidate(grandchild.ID)

	resolvedMoved, err := fx.store.Resolve(ctx, "/my-files/dst/moved-project/nested", nodes.ResolveExisting)
	if err != nil || resolvedMoved.ID != grandchild.ID {
		t.Fatalf("Resolve moved subtree = (%s, %v), want %s", resolvedMoved.ID, err, grandchild.ID)
	}

	_, oldErr := fx.store.Resolve(ctx, "/my-files/src/project-renamed", nodes.ResolveExisting)
	if !errors.Is(oldErr, api.ErrNotFound) {
		t.Fatalf("old path still resolved: err=%v, want api.ErrNotFound", oldErr)
	}

	// 3. Conflict (2500) when moving onto an existing name in dstDir.
	existing, err := fx.store.CreateFolder(ctx, dstDir.ID, "taken", time.Now().UTC())
	if err != nil {
		t.Fatalf("CreateFolder taken: %v", err)
	}

	_, err = fx.store.Move(ctx, childDir.ID, dstDir.ID, "taken")
	conflict, ok := errors.AsType[*api.ConflictError](err)
	if !ok || conflict.ExistingID != existing.ID {
		t.Fatalf("Move conflict err = %v, want *api.ConflictError(ExistingID=%s)", err, existing.ID)
	}
}

// TestMoveFailureModeRow18WrongParentHashKey verifies failure-mode row 18
// (05-crypto-verification-and-remediation.md §1): hashing the moved name
// with the old parent's hash key instead of the new parent's hash key breaks
// destination hash lookup and is caught when comparing against the new
// parent's hash key.
func TestMoveFailureModeRow18WrongParentHashKey(t *testing.T) {

	t.Parallel()

	fx := newTestFixture(t, 0, 0)
	ctx := t.Context()

	root, err := fx.store.Root(ctx)
	if err != nil {
		t.Fatalf("Root: %v", err)
	}

	srcDir, err := fx.store.CreateFolder(ctx, root.ID, "old-parent", time.Now().UTC())
	if err != nil {
		t.Fatalf("CreateFolder old-parent: %v", err)
	}

	dstDir, err := fx.store.CreateFolder(ctx, root.ID, "new-parent", time.Now().UTC())
	if err != nil {
		t.Fatalf("CreateFolder new-parent: %v", err)
	}

	item, err := fx.store.CreateFolder(ctx, srcDir.ID, "doc", time.Now().UTC())
	if err != nil {
		t.Fatalf("CreateFolder doc: %v", err)
	}

	moved, err := fx.store.Move(ctx, item.ID, dstDir.ID, "doc-moved")
	if err != nil {
		t.Fatalf("Move: %v", err)
	}

	srcEntry, err := fx.store.GetEntry(ctx, srcDir.ID)
	if err != nil {
		t.Fatalf("GetEntry src: %v", err)
	}

	dstEntry, err := fx.store.GetEntry(ctx, dstDir.ID)
	if err != nil {
		t.Fatalf("GetEntry dst: %v", err)
	}

	model := cryptomodel.New(nil)
	oldParentHash, err := model.HashName("doc-moved", srcEntry.Keys.HashKey)
	if err != nil {
		t.Fatalf("HashName old parent: %v", err)
	}

	newParentHash, err := model.HashName("doc-moved", dstEntry.Keys.HashKey)
	if err != nil {
		t.Fatalf("HashName new parent: %v", err)
	}

	if moved.NameHash != newParentHash {
		t.Fatalf("moved NameHash = %s, want new parent hash %s", moved.NameHash, newParentHash)
	}

	if moved.NameHash == oldParentHash {
		t.Fatal("moved NameHash matched old parent hash key (row 18 bug)")
	}
}
