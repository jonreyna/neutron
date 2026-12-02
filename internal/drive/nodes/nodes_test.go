package nodes_test

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jonreyna/neutron/internal/drive/account"
	"github.com/jonreyna/neutron/internal/drive/api"
	"github.com/jonreyna/neutron/internal/drive/cryptomodel"
	"github.com/jonreyna/neutron/internal/drive/drivetest"
	"github.com/jonreyna/neutron/internal/drive/nodes"
)

// testFixture bundles a configured drivetest server, unlocked account
// keyrings, API client, and a ready Store.
type testFixture struct {
	// srv is the in-memory fake Proton Drive server.
	srv *drivetest.Server
	// client is the authenticated API client talking to srv.
	client *api.Client
	// keyrings holds the unlocked account keys.
	keyrings *account.Keyrings
	// store is the nodes.Store under test.
	store *nodes.Store
}

const (
	// testUsername is the throwaway test account email configured on drivetest.
	testUsername = "nodes-test@proton.me"
	// testPassword is the throwaway test account password configured on drivetest.
	testPassword = "nodes-test-password"
	// testConcurrentWorkers matches the D4 concurrency test requirement.
	testConcurrentWorkers = 32
)

// errTestAssertion wraps goroutine assertion failures in concurrency tests.
var errTestAssertion = errors.New("test assertion")

// newTestFixture boots drivetest with a real throwaway account and returns an
// authenticated Store with the given cache capacity and page size.
func newTestFixture(t *testing.T, cacheCap, pageSize int) *testFixture {

	t.Helper()

	srv := drivetest.New(&drivetest.Config{PageSize: pageSize})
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
		Username: testUsername,
		Password: func(context.Context) ([]byte, error) { return []byte(testPassword), nil },
		ClientConfig: &api.ClientConfig{
			BaseURL: srv.URL(),
		},
	})
	if err != nil {
		t.Fatalf("account.Login: %v", err)
	}

	client := srv.Client(&api.ClientConfig{
		Credentials: api.Credentials{
			UID:         sess.UID,
			AccessToken: sess.AccessToken,
		},
	})

	kr, err := account.Unlock(ctx, client, sess.KeyPassphrase)
	if err != nil {
		t.Fatalf("account.Unlock: %v", err)
	}

	store, err := nodes.New(&nodes.Config{
		API:           client,
		Keyrings:      kr,
		CacheCapacity: cacheCap,
	})
	if err != nil {
		t.Fatalf("nodes.New: %v", err)
	}

	return &testFixture{
		srv:      srv,
		client:   client,
		keyrings: kr,
		store:    store,
	}
}

// newColdStore returns a fresh Store with an empty cache pointing at the same
// server and unlocked account keyrings as fx.
func (fx *testFixture) newColdStore(t *testing.T, cacheCap int) *nodes.Store {

	t.Helper()

	store, err := nodes.New(&nodes.Config{
		API:           fx.client,
		Keyrings:      fx.keyrings,
		CacheCapacity: cacheCap,
	})
	if err != nil {
		t.Fatalf("nodes.New(cold): %v", err)
	}

	return store
}

// createTestFile seeds an active file link under parentID using the store's
// unlocked parent keys so file-specific tests run end-to-end.
func (fx *testFixture) createTestFile(t *testing.T, parentID, name string) string {

	t.Helper()

	ctx := t.Context()
	parentKeys, err := fx.store.GetKeys(ctx, parentID)
	if err != nil {
		t.Fatalf("GetKeys(%s): %v", parentID, err)
	}

	addr, err := fx.keyrings.PrimaryAddress()
	if err != nil {
		t.Fatalf("PrimaryAddress: %v", err)
	}

	model := cryptomodel.New(nil)
	signingKey := addr.Keyring.Keys[0]
	fileNode, err := model.GenerateNodeKey(&cryptomodel.NodeKeyParams{
		ParentKey:  parentKeys.Key,
		SigningKey: signingKey,
		File:       true,
	})
	if err != nil {
		t.Fatalf("GenerateNodeKey(file): %v", err)
	}

	ck, err := model.GenerateContentKey(fileNode.Key)
	if err != nil {
		t.Fatalf("GenerateContentKey: %v", err)
	}

	encName, err := model.EncryptName(&cryptomodel.EncryptNameInput{
		Name:       name,
		ParentKey:  parentKeys.Key,
		SigningKey: signingKey,
	})
	if err != nil {
		t.Fatalf("EncryptName(%q): %v", name, err)
	}

	nameHash, err := model.HashName(name, parentKeys.HashKey)
	if err != nil {
		t.Fatalf("HashName(%q): %v", name, err)
	}

	createResp, err := fx.client.CreateFile(ctx, fx.srv.VolumeID(), &api.CreateFileRequest{
		ParentLinkID:              parentID,
		Name:                      encName,
		Hash:                      nameHash,
		MIMEType:                  "text/plain",
		NodeKey:                   fileNode.ArmoredKey,
		NodePassphrase:            fileNode.ArmoredPassphrase,
		NodePassphraseSignature:   fileNode.ArmoredPassphraseSignature,
		SignatureAddress:          addr.Email,
		ContentKeyPacket:          ck.Base64Packet,
		ContentKeyPacketSignature: ck.ArmoredSignature,
		ClientUID:                 "test-client",
	})
	if err != nil {
		t.Fatalf("CreateFile(%q): %v", name, err)
	}

	manifestSig, err := model.SignManifest(nil, signingKey)
	if err != nil {
		t.Fatalf("SignManifest: %v", err)
	}

	err = fx.client.CommitRevision(
		ctx,
		fx.srv.VolumeID(),
		createResp.File.ID,
		createResp.File.RevisionID,
		api.CommitRevisionRequest{
			ManifestSignature: manifestSig,
			SignatureAddress:  addr.Email,
		},
	)
	if err != nil {
		t.Fatalf("CommitRevision(%q): %v", name, err)
	}

	return createResp.File.ID
}

// TestNewValidation checks required Config fields and default cache capacity.
func TestNewValidation(t *testing.T) {

	t.Parallel()

	if _, err := nodes.New(nil); !errors.Is(err, nodes.ErrMissingAPI) {
		t.Fatalf("New(nil) err = %v, want ErrMissingAPI", err)
	}

	client := api.NewClient(nil)
	if _, err := nodes.New(&nodes.Config{API: client}); !errors.Is(err, nodes.ErrMissingKeyrings) {
		t.Fatalf("New(missing keyrings) err = %v, want ErrMissingKeyrings", err)
	}

	store, err := nodes.New(&nodes.Config{API: client, Keyrings: &account.Keyrings{}})
	if err != nil {
		t.Fatalf("New(defaults): %v", err)
	}

	if store.CacheCap() != nodes.DefaultCacheCapacity {
		t.Fatalf("CacheCap = %d, want %d", store.CacheCap(), nodes.DefaultCacheCapacity)
	}
}

// TestVolumeAndRootDiscovery verifies MyFiles bootstrap, quota lookup, and
// unlocked root folder keys.
func TestVolumeAndRootDiscovery(t *testing.T) {

	t.Parallel()

	fx := newTestFixture(t, 0, 0)
	ctx := t.Context()

	vol, err := fx.store.Volume(ctx)
	if err != nil {
		t.Fatalf("Volume: %v", err)
	}

	if vol.ID != fx.srv.VolumeID() || vol.RootID != fx.srv.RootLinkID() {
		t.Fatalf("Volume = %+v, want ID=%q RootID=%q", vol, fx.srv.VolumeID(), fx.srv.RootLinkID())
	}

	if !vol.HasMaxSpace || vol.MaxSpace <= 0 {
		t.Fatalf("Volume quota = (%d, %v), want positive bounded quota", vol.MaxSpace, vol.HasMaxSpace)
	}

	root, err := fx.store.Root(ctx)
	if err != nil {
		t.Fatalf("Root: %v", err)
	}

	if !root.IsFolder() || root.ID != fx.srv.RootLinkID() {
		t.Fatalf("Root = %+v, want folder ID=%q", root, fx.srv.RootLinkID())
	}

	if root.NameVerifyErr != nil || root.KeyVerifyErr != nil || root.HashKeyVerifyErr != nil {
		t.Fatalf(
			"root signature verify errors: name=%v key=%v hash=%v",
			root.NameVerifyErr,
			root.KeyVerifyErr,
			root.HashKeyVerifyErr,
		)
	}

	keys, err := fx.store.GetKeys(ctx, root.ID)
	if err != nil {
		t.Fatalf("GetKeys(root): %v", err)
	}

	if keys.Key == nil || len(keys.HashKey) == 0 {
		t.Fatalf("root keys incomplete: key=%v hashKeyLen=%d", keys.Key != nil, len(keys.HashKey))
	}

	if countRequests(fx.srv.Requests(), http.MethodGet, "/drive/v2/shares/my-files") != 1 {
		t.Fatal("expected exactly one my-files bootstrap request")
	}
}

// TestCreateFolderDirectCacheAndConflict proves newly created folders go
// straight into the cache (zero LoadLinks fetches), encrypt optional XAttr,
// and surface Proton Code 2500 as *api.ConflictError.
func TestCreateFolderDirectCacheAndConflict(t *testing.T) {

	t.Parallel()

	fx := newTestFixture(t, 64, 0)
	ctx := t.Context()

	root, err := fx.store.Root(ctx)
	if err != nil {
		t.Fatalf("Root: %v", err)
	}

	mtime := time.Date(2026, time.June, 15, 12, 30, 45, 0, time.UTC)
	folderA, err := fx.store.CreateFolder(ctx, root.ID, "alpha", mtime)
	if err != nil {
		t.Fatalf("CreateFolder(alpha): %v", err)
	}

	if folderA.XAttr == "" {
		t.Fatal("CreateFolder(alpha) returned empty XAttr for non-zero mtime")
	}

	fx.srv.ResetRequests()

	gotA, err := fx.store.Get(ctx, folderA.ID)
	if err != nil {
		t.Fatalf("Get(alpha): %v", err)
	}

	if gotA.Name != "alpha" || gotA.ParentID != root.ID {
		t.Fatalf("Get(alpha) = %+v, want name=alpha parent=%s", gotA, root.ID)
	}

	keysA, err := fx.store.GetKeys(ctx, folderA.ID)
	if err != nil {
		t.Fatalf("GetKeys(alpha): %v", err)
	}

	decXAttr, err := cryptomodel.New(nil).DecryptXAttr(&cryptomodel.DecryptXAttrInput{
		ArmoredXAttr: folderA.XAttr,
		NodeKey:      keysA.Key,
	})
	if err != nil {
		t.Fatalf("DecryptXAttr(alpha): %v", err)
	}

	if !decXAttr.XAttr.HasModificationTime || !decXAttr.XAttr.ModificationTime.Equal(mtime) {
		t.Fatalf("folder XAttr mtime = %v, want %v", decXAttr.XAttr.ModificationTime, mtime)
	}

	folderB, err := fx.store.CreateFolder(ctx, folderA.ID, "beta", time.Time{})
	if err != nil {
		t.Fatalf("CreateFolder(beta): %v", err)
	}

	resolvedB, err := fx.store.Resolve(ctx, "/my-files/alpha/beta", nodes.ResolveExisting)
	if err != nil {
		t.Fatalf("Resolve(/my-files/alpha/beta): %v", err)
	}

	if resolvedB.ID != folderB.ID {
		t.Fatalf("resolved beta ID = %q, want %q", resolvedB.ID, folderB.ID)
	}

	reqs := fx.srv.Requests()
	if n := countRequests(reqs, http.MethodPost, "/links"); n != 0 {
		t.Fatalf("LoadLinks called %d times for newly created folders, want 0", n)
	}

	if n := countRequests(reqs, http.MethodGet, "/children"); n != 0 {
		t.Fatalf("ListChildren called %d times for cached created path, want 0", n)
	}

	_, err = fx.store.CreateFolder(ctx, root.ID, "alpha", time.Time{})
	conflict, ok := errors.AsType[*api.ConflictError](err)
	if !ok {
		t.Fatalf("duplicate CreateFolder err = %v, want *api.ConflictError", err)
	}

	if conflict.ExistingID != folderA.ID {
		t.Fatalf("ConflictError.ExistingID = %q, want %q", conflict.ExistingID, folderA.ID)
	}

	if _, err = fx.store.CreateFolder(ctx, root.ID, "bad/name", time.Time{}); !errors.Is(err, cryptomodel.ErrInvalidName) {
		t.Fatalf("invalid name CreateFolder err = %v, want ErrInvalidName", err)
	}
}

// TestResolvePathsAndHashMismatchFallback tests root paths, nested creation,
// hash lookup, rclone#9622 decrypted-name fallback, file handling, and
// invalid paths.
func TestResolvePathsAndHashMismatchFallback(t *testing.T) {

	t.Parallel()

	fx := newTestFixture(t, 64, 2)
	ctx := t.Context()

	root, err := fx.store.Root(ctx)
	if err != nil {
		t.Fatalf("Root: %v", err)
	}

	for _, p := range []string{"", "/", "/my-files", "/my-files/", "my-files"} {
		got, resolveErr := fx.store.Resolve(ctx, p, nodes.ResolveExisting)
		if resolveErr != nil || got.ID != root.ID {
			t.Fatalf("Resolve(%q) = (%q, %v), want (%q, nil)", p, got.ID, resolveErr, root.ID)
		}
	}

	for _, bad := range []string{"/my-files/..", "/my-files/.", "/my-files/a//b"} {
		if _, resolveErr := fx.store.Resolve(ctx, bad, nodes.ResolveExisting); !errors.Is(resolveErr, nodes.ErrInvalidPath) {
			t.Fatalf("Resolve(%q) err = %v, want ErrInvalidPath", bad, resolveErr)
		}
	}

	created, err := fx.store.Resolve(ctx, "/my-files/docs/2026/reports", nodes.ResolveCreate)
	if err != nil {
		t.Fatalf("ResolveCreate nested: %v", err)
	}

	legacy, err := fx.store.CreateFolder(ctx, root.ID, "legacy-mismatch", time.Time{})
	if err != nil {
		t.Fatalf("CreateFolder(legacy-mismatch): %v", err)
	}

	if !fx.srv.SetNodeNameHash(legacy.ID, "00000000000000000000000000000000000000000000000000000000deadbeef") {
		t.Fatalf("SetNodeNameHash(%s) returned false", legacy.ID)
	}

	fileID := fx.createTestFile(t, created.ID, "summary.txt")

	cold := fx.newColdStore(t, 64)

	gotNested, err := cold.Resolve(ctx, "/my-files/docs/2026/reports", nodes.ResolveExisting)
	if err != nil || gotNested.ID != created.ID {
		t.Fatalf("cold Resolve nested = (%q, %v), want (%q, nil)", gotNested.ID, err, created.ID)
	}

	gotLegacy, err := cold.Resolve(ctx, "/my-files/legacy-mismatch", nodes.ResolveExisting)
	if err != nil || gotLegacy.ID != legacy.ID || gotLegacy.Name != "legacy-mismatch" {
		t.Fatalf("cold Resolve rclone#9622 fallback = (%+v, %v), want ID=%q", gotLegacy, err, legacy.ID)
	}

	gotFile, err := cold.Resolve(ctx, "/my-files/docs/2026/reports/summary.txt", nodes.ResolveExisting)
	if err != nil || gotFile.ID != fileID || !gotFile.IsFile() {
		t.Fatalf("cold Resolve file = (%+v, %v), want file ID=%q", gotFile, err, fileID)
	}

	if _, err = cold.Resolve(ctx, "/my-files/docs/2026/reports/summary.txt", nodes.ResolveCreate); !errors.Is(err, nodes.ErrNotFolder) {
		t.Fatalf("ResolveCreate on file err = %v, want ErrNotFolder", err)
	}

	if _, err = cold.Resolve(ctx, "/my-files/docs/2026/reports/summary.txt/sub", nodes.ResolveExisting); !errors.Is(err, nodes.ErrNotFolder) {
		t.Fatalf("Resolve through file err = %v, want ErrNotFolder", err)
	}

	if _, err = cold.Resolve(ctx, "/my-files/does-not-exist", nodes.ResolveExisting); !errors.Is(err, api.ErrNotFound) {
		t.Fatalf("Resolve missing err = %v, want api.ErrNotFound", err)
	}
}

// TestChildrenPaginationAndEarlyBreak verifies paginated listing,
// FoldersOnly filtering, and stopping iteration early.
func TestChildrenPaginationAndEarlyBreak(t *testing.T) {

	t.Parallel()

	fx := newTestFixture(t, 32, 3)
	ctx := t.Context()

	root, err := fx.store.Root(ctx)
	if err != nil {
		t.Fatalf("Root: %v", err)
	}

	wantFolders := make([]string, 0, 8)
	for i := range 8 {
		name := fmt.Sprintf("dir-%02d", i)
		if _, createErr := fx.store.CreateFolder(ctx, root.ID, name, time.Time{}); createErr != nil {
			t.Fatalf("CreateFolder(%s): %v", name, createErr)
		}

		wantFolders = append(wantFolders, name)
	}

	fx.createTestFile(t, root.ID, "readme.txt")
	wantAll := append(slices.Clone(wantFolders), "readme.txt")
	slices.Sort(wantAll)

	cold := fx.newColdStore(t, 4)

	var gotAll []string
	for child, iterErr := range cold.Children(ctx, root.ID) {
		if iterErr != nil {
			t.Fatalf("Children: %v", iterErr)
		}

		gotAll = append(gotAll, child.Name)
		if cold.CacheLen() > cold.CacheCap() {
			t.Fatalf("CacheLen = %d exceeded CacheCap = %d during iteration", cold.CacheLen(), cold.CacheCap())
		}
	}

	slices.Sort(gotAll)
	if !slices.Equal(gotAll, wantAll) {
		t.Fatalf("Children names = %v, want %v", gotAll, wantAll)
	}

	var gotFolders []string
	for child, iterErr := range cold.ChildrenWithOptions(ctx, root.ID, nodes.ChildrenOptions{FoldersOnly: true}) {
		if iterErr != nil {
			t.Fatalf("ChildrenWithOptions(FoldersOnly): %v", iterErr)
		}

		gotFolders = append(gotFolders, child.Name)
	}

	slices.Sort(gotFolders)
	if !slices.Equal(gotFolders, wantFolders) {
		t.Fatalf("FoldersOnly names = %v, want %v", gotFolders, wantFolders)
	}

	fx.srv.ResetRequests()
	seen := 0
	for _, iterErr := range cold.Children(ctx, root.ID) {
		if iterErr != nil {
			t.Fatalf("early-break Children: %v", iterErr)
		}

		seen++
		if seen == 2 {
			break
		}
	}

	if listCalls := countRequests(fx.srv.Requests(), http.MethodGet, "/children"); listCalls != 1 {
		t.Fatalf("early break issued %d ListChildren pages, want 1", listCalls)
	}
}

// TestCacheBoundEvictionAndSingleFlight verifies strict LRU capacity
// enforcement, Invalidate, and SingleFlight collapse of concurrent misses.
func TestCacheBoundEvictionAndSingleFlight(t *testing.T) {

	t.Parallel()

	fx := newTestFixture(t, 6, 0)
	ctx := t.Context()

	root, err := fx.store.Root(ctx)
	if err != nil {
		t.Fatalf("Root: %v", err)
	}

	var firstID string
	for i := range 20 {
		created, createErr := fx.store.CreateFolder(ctx, root.ID, fmt.Sprintf("evict-%02d", i), time.Time{})
		if createErr != nil {
			t.Fatalf("CreateFolder(%d): %v", i, createErr)
		}

		if i == 0 {
			firstID = created.ID
		}

		if fx.store.CacheLen() > fx.store.CacheCap() {
			t.Fatalf("CacheLen = %d exceeded CacheCap = %d", fx.store.CacheLen(), fx.store.CacheCap())
		}
	}

	fx.store.Invalidate(firstID)
	fx.srv.ResetRequests()

	var wg sync.WaitGroup
	errs := make(chan error, 16)
	for range 16 {
		wg.Go(func() {
			got, getErr := fx.store.Get(ctx, firstID)
			if getErr != nil {
				errs <- getErr
				return
			}

			if got.ID != firstID || got.Name != "evict-00" {
				errs <- fmt.Errorf("%w: unexpected node %+v", errTestAssertion, got)
			}
		})
	}

	wg.Wait()
	close(errs)

	for getErr := range errs {
		t.Fatalf("concurrent Get after eviction: %v", getErr)
	}

	if fx.store.CacheLen() > fx.store.CacheCap() {
		t.Fatalf("CacheLen = %d exceeded CacheCap = %d after reload", fx.store.CacheLen(), fx.store.CacheCap())
	}

	if loads := countRequests(fx.srv.Requests(), http.MethodPost, "/links"); loads > 2 {
		t.Fatalf("expected singleflight-collapsed LoadLinks (<=2 incl. root if evicted), got %d", loads)
	}
}

// TestConcurrentCreateAndResolveOneParent exercises 32 goroutines
// concurrently resolving and creating folders under a single parent with a
// tight cache bound.
func TestConcurrentCreateAndResolveOneParent(t *testing.T) {

	t.Parallel()

	fx := newTestFixture(t, 16, 4)
	ctx := t.Context()

	sharedIDs := make([]string, testConcurrentWorkers)
	errs := make(chan error, testConcurrentWorkers*3)
	var wg sync.WaitGroup

	for i := range testConcurrentWorkers {
		wg.Go(func() {
			shared, err := fx.store.Resolve(ctx, "/my-files/shared/target", nodes.ResolveCreate)
			if err != nil {
				errs <- fmt.Errorf("worker %d resolve shared: %w", i, err)
				return
			}

			sharedIDs[i] = shared.ID
			checkCacheBound(fx.store, errs)

			child, err := fx.store.CreateFolder(ctx, shared.ID, fmt.Sprintf("item-%02d", i), time.Time{})
			if err != nil {
				errs <- fmt.Errorf("worker %d create unique: %w", i, err)
				return
			}

			if child.ParentID != shared.ID {
				errs <- fmt.Errorf("%w: worker %d parent = %q, want %q", errTestAssertion, i, child.ParentID, shared.ID)
			}

			checkCacheBound(fx.store, errs)
		})
	}

	wg.Wait()

	var winners atomic.Int32
	var conflicts atomic.Int32
	sharedID := sharedIDs[0]

	for range testConcurrentWorkers {
		wg.Go(func() {
			_, err := fx.store.CreateFolder(ctx, sharedID, "contended", time.Time{})
			if err == nil {
				winners.Add(1)
				return
			}

			if conflict, ok := errors.AsType[*api.ConflictError](err); ok && conflict.ExistingID != "" {
				conflicts.Add(1)
				return
			}

			errs <- fmt.Errorf("unexpected contended CreateFolder error: %w", err)
		})
	}

	wg.Wait()
	close(errs)

	for err := range errs {
		t.Fatal(err)
	}

	for i, id := range sharedIDs {
		if id == "" || id != sharedID {
			t.Fatalf("sharedIDs[%d] = %q, want %q", i, id, sharedID)
		}
	}

	if winners.Load() != 1 || conflicts.Load() != testConcurrentWorkers-1 {
		t.Fatalf("contended creates: winners=%d conflicts=%d, want 1 and %d", winners.Load(), conflicts.Load(), testConcurrentWorkers-1)
	}

	if fx.store.CacheLen() > fx.store.CacheCap() {
		t.Fatalf("final CacheLen = %d exceeded CacheCap = %d", fx.store.CacheLen(), fx.store.CacheCap())
	}
}

// TestConcurrentCreateAndResolveManyParents exercises 32 goroutines
// concurrently creating and resolving nested folders across many parents
// while staying within a small cache capacity.
func TestConcurrentCreateAndResolveManyParents(t *testing.T) {

	t.Parallel()

	fx := newTestFixture(t, 12, 4)
	ctx := t.Context()

	leafIDs := make([]string, testConcurrentWorkers)
	errs := make(chan error, testConcurrentWorkers*2)
	var wg sync.WaitGroup

	for i := range testConcurrentWorkers {
		wg.Go(func() {
			path := fmt.Sprintf("/my-files/parent-%02d/leaf-%02d", i%8, i)
			leaf, err := fx.store.Resolve(ctx, path, nodes.ResolveCreate)
			if err != nil {
				errs <- fmt.Errorf("worker %d ResolveCreate(%s): %w", i, path, err)
				return
			}

			leafIDs[i] = leaf.ID
			checkCacheBound(fx.store, errs)

			again, err := fx.store.Resolve(ctx, path, nodes.ResolveExisting)
			if err != nil {
				errs <- fmt.Errorf("worker %d ResolveExisting(%s): %w", i, path, err)
				return
			}

			if again.ID != leaf.ID {
				errs <- fmt.Errorf("%w: worker %d re-resolve ID = %q, want %q", errTestAssertion, i, again.ID, leaf.ID)
			}

			checkCacheBound(fx.store, errs)
		})
	}

	wg.Wait()
	close(errs)

	for err := range errs {
		t.Fatal(err)
	}

	seen := make(map[string]struct{}, testConcurrentWorkers)
	for i, id := range leafIDs {
		if id == "" {
			t.Fatalf("leafIDs[%d] is empty", i)
		}

		if _, dup := seen[id]; dup {
			t.Fatalf("duplicate leaf ID %q", id)
		}

		seen[id] = struct{}{}
	}

	if fx.store.CacheLen() > fx.store.CacheCap() {
		t.Fatalf("final CacheLen = %d exceeded CacheCap = %d", fx.store.CacheLen(), fx.store.CacheCap())
	}
}

// checkCacheBound sends an error on errs if store exceeds its cache capacity.
func checkCacheBound(store *nodes.Store, errs chan<- error) {

	if n, capN := store.CacheLen(), store.CacheCap(); n > capN {
		errs <- fmt.Errorf("%w: cache len %d exceeded cap %d", errTestAssertion, n, capN)
	}
}

// countRequests counts recorded drivetest requests matching method and a path
// substring.
func countRequests(reqs []drivetest.RequestLog, method, substr string) int {

	n := 0
	for _, r := range reqs {
		if r.Method == method && strings.Contains(r.Path, substr) {
			n++
		}
	}

	return n
}
