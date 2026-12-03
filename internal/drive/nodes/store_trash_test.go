package nodes_test

import (
	"errors"
	"testing"
	"time"

	"github.com/jonreyna/neutron/internal/drive/api"
)

// TestStoreTrashAndVolumeQuota verifies volume quota reporting, batch trash,
// cache invalidation, and missing-link errors.
func TestStoreTrashAndVolumeQuota(t *testing.T) {

	t.Parallel()

	fx := newTestFixture(t, 0, 0)
	ctx := t.Context()

	vol, err := fx.store.Volume(ctx)
	if err != nil {
		t.Fatalf("Volume: %v", err)
	}

	if !vol.HasMaxSpace || vol.MaxSpace <= 0 {
		t.Fatalf("Volume quota = (%d, %v), want positive quota", vol.MaxSpace, vol.HasMaxSpace)
	}

	root, err := fx.store.Root(ctx)
	if err != nil {
		t.Fatalf("Root: %v", err)
	}

	f1, err := fx.store.CreateFolder(ctx, root.ID, "trash-one", time.Now().UTC())
	if err != nil {
		t.Fatalf("CreateFolder f1: %v", err)
	}

	f2, err := fx.store.CreateFolder(ctx, root.ID, "trash-two", time.Now().UTC())
	if err != nil {
		t.Fatalf("CreateFolder f2: %v", err)
	}

	if trashErr := fx.store.Trash(ctx); trashErr != nil {
		t.Fatalf("Trash(): %v", trashErr)
	}

	if trashErr := fx.store.Trash(ctx, f1.ID, f2.ID); trashErr != nil {
		t.Fatalf("Trash(f1, f2): %v", trashErr)
	}

	reloaded, err := fx.store.Get(ctx, f1.ID)
	if err != nil {
		t.Fatalf("Get trashed f1: %v", err)
	}

	if reloaded.State != api.LinkStateTrashed {
		t.Fatalf("trashed state = %v, want LinkStateTrashed", reloaded.State)
	}

	if missingErr := fx.store.Trash(ctx, "missing-link-id"); !errors.Is(missingErr, api.ErrNotFound) {
		t.Fatalf("Trash(missing) err = %v, want api.ErrNotFound", missingErr)
	}
}
