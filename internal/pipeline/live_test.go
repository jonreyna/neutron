//go:build live_proton

package pipeline_test

import (
	"context"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/jonreyna/neutron/internal/drive/account"
	"github.com/jonreyna/neutron/internal/drive/api"
	"github.com/jonreyna/neutron/internal/drive/download"
	"github.com/jonreyna/neutron/internal/drive/events"
	"github.com/jonreyna/neutron/internal/drive/nodes"
	"github.com/jonreyna/neutron/internal/drive/upload"
	"github.com/jonreyna/neutron/internal/filter"
	"github.com/jonreyna/neutron/internal/keyring"
	"github.com/jonreyna/neutron/internal/pace"
	"github.com/jonreyna/neutron/internal/pipeline"
	"github.com/jonreyna/neutron/internal/profile"
	"github.com/jonreyna/neutron/internal/store"
	"github.com/jonreyna/neutron/internal/walk"
)

// liveHarness holds live throwaway-account clients, source tree, and remote
// test destination for the six-run C7 integration test.
type liveHarness struct {
	// nodesStore accesses the live throwaway Proton Drive account.
	nodesStore *nodes.Store
	// downloader downloads files for Run 5 restore verification.
	downloader *download.Client
	// backend adapts nodesStore, upload.Client, and events.Client.
	backend *pipeline.DriveBackend
	// stateDir holds the temporary manifest store for the live run.
	stateDir string
	// sourceDir holds the local integration test fixture tree.
	sourceDir string
	// destPath is the unique remote folder under /my-files cleaned up on exit.
	destPath string
	// matcher applies the fixture's exclude rules (.cache/).
	matcher *filter.Matcher
}

const (
	// liveSmallFileSize is 1 KiB for the C7 Run 1 fixture.
	liveSmallFileSize = 1 << 10
	// liveBigFileSize is 6 MiB for the C7 Run 1 multi-block fixture.
	liveBigFileSize = 6 << 20
	// liveHTTPTimeout bounds individual live HTTP requests.
	liveHTTPTimeout = 2 * time.Minute
)

// TestLiveProtonIntegration runs the six-run live integration suite against
// a throwaway Proton Drive account selected by NEUTRON_LIVE_PROFILE and
// trashes its remote test folder on teardown.
func TestLiveProtonIntegration(t *testing.T) {

	t.Parallel()

	profName := strings.TrimSpace(os.Getenv("NEUTRON_LIVE_PROFILE"))
	if profName == "" {
		t.Skip("set NEUTRON_LIVE_PROFILE to a logged-in throwaway profile to run live integration tests")
	}

	ctx := t.Context()
	h := newLiveHarness(ctx, t, profName)
	seedLiveFixture(t, h.sourceDir)

	runLiveStep1Upload(ctx, t, h)
	runLiveStep2ModifyAndDelete(ctx, t, h)
	runLiveStep3StateLossAdoption(ctx, t, h)
	runLiveStep4ExternalEvents(ctx, t, h)
	runLiveStep5RestoreVerify(ctx, t, h)
	runLiveStep6SpotCheck(ctx, t, h)
}

// newLiveHarness unlocks profName's session and schedules remote folder
// cleanup when the test ends.
func newLiveHarness(ctx context.Context, t *testing.T, profName string) *liveHarness {

	t.Helper()

	prof, err := profile.New(profName, os.Getenv)
	if err != nil {
		t.Fatalf("profile.New(%q): %v", profName, err)
	}

	prof.Secrets = keyring.New(os.Getenv)

	sess, err := prof.ReadSession(ctx)
	if err != nil {
		t.Fatalf("ReadSession: %v", err)
	}
	t.Cleanup(func() { account.ClearSession(&sess) })

	clientUID, err := prof.ClientUID()
	if err != nil {
		t.Fatalf("ClientUID: %v", err)
	}

	apiCfg := &api.ClientConfig{
		HTTPClient: &http.Client{Timeout: liveHTTPTimeout},
		Gate:       pace.NewGate(nil),
	}
	if baseURL := strings.TrimSpace(os.Getenv("NEUTRON_TEST_API_URL")); baseURL != "" {
		apiCfg.BaseURL = baseURL
	}

	acct, err := account.NewClient(sess, &account.ClientConfig{
		API: apiCfg,
		RefreshHook: func(ctx context.Context, rotated account.Session) error {
			defer account.ClearSession(&rotated)
			return prof.WriteSession(ctx, rotated)
		},
	})
	if err != nil {
		t.Fatalf("account.NewClient: %v", err)
	}

	kr, err := acct.Unlock(ctx)
	if err != nil {
		t.Fatalf("account.Unlock: %v", err)
	}

	nodesStore, err := nodes.New(&nodes.Config{API: acct.APIClient(), Keyrings: kr})
	if err != nil {
		t.Fatalf("nodes.New: %v", err)
	}

	uploader, err := upload.New(&upload.Config{
		API:       acct.APIClient(),
		Nodes:     nodesStore,
		ClientUID: clientUID,
		Tool:      "neutron-live-test",
	})
	if err != nil {
		t.Fatalf("upload.New: %v", err)
	}

	evClient, err := events.New(&events.Config{API: acct.APIClient(), Nodes: nodesStore})
	if err != nil {
		t.Fatalf("events.New: %v", err)
	}

	downloader, err := download.New(&download.Config{API: acct.APIClient(), Nodes: nodesStore})
	if err != nil {
		t.Fatalf("download.New: %v", err)
	}

	matcher, err := filter.NewMatcher([]string{".cache/"})
	if err != nil {
		t.Fatalf("filter.NewMatcher: %v", err)
	}

	destPath := "/my-files/neutron-live-" + time.Now().UTC().Format("20060102T150405Z")
	t.Cleanup(func() {
		cleanCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
		defer cancel()
		if root, resolveErr := nodesStore.Resolve(cleanCtx, destPath, nodes.ResolveExisting); resolveErr == nil {
			if trashErr := nodesStore.Trash(cleanCtx, root.ID); trashErr != nil {
				t.Logf("cleanup trash %s: %v", destPath, trashErr)
			}
		}
	})

	return &liveHarness{
		nodesStore: nodesStore,
		downloader: downloader,
		backend:    pipeline.NewDriveBackend(nodesStore, uploader, nil).WithEvents(evClient),
		stateDir:   filepath.Join(t.TempDir(), "state"),
		sourceDir:  filepath.Join(t.TempDir(), "src"),
		destPath:   destPath,
		matcher:    matcher,
	}
}

// seedLiveFixture creates the C7 Run 1 fixture tree under srcDir.
func seedLiveFixture(t *testing.T, srcDir string) {

	t.Helper()

	if err := os.MkdirAll(srcDir, 0o750); err != nil {
		t.Fatalf("MkdirAll srcDir: %v", err)
	}

	writeLiveBytes(t, srcDir, "empty.txt", nil)
	writeLiveBytes(t, srcDir, "small.bin", filledLiveBytes(liveSmallFileSize, 13))
	writeLiveBytes(t, srcDir, "a/b/c/big.bin", filledLiveBytes(liveBigFileSize, 29))
	writeLiveBytes(t, srcDir, "badname.", []byte("invalid trailing dot"))
	writeLiveBytes(t, srcDir, ".cache/ignored.dat", []byte("excluded cache"))

	if err := os.Symlink("small.bin", filepath.Join(srcDir, "link.txt")); err != nil {
		t.Fatalf("Symlink: %v", err)
	}

	if err := syscall.Mkfifo(filepath.Join(srcDir, "pipe.fifo"), 0o600); err != nil {
		t.Fatalf("Mkfifo: %v", err)
	}
}

// runLiveStep1Upload runs C7 Run 1: initial upload and official CLI checks.
func runLiveStep1Upload(ctx context.Context, t *testing.T, h *liveHarness) {

	t.Helper()

	sum := runLiveSync(ctx, t, h, false)
	if sum.FilesUploaded != 3 || sum.Excluded != 1 || sum.Skipped != 3 {
		t.Fatalf(
			"Run 1 uploaded=%d excluded=%d skipped=%d, want 3, 1, 3",
			sum.FilesUploaded,
			sum.Excluded,
			sum.Skipped,
		)
	}

	cliBin := officialCLIBinary(t)
	for _, rel := range []string{"empty.txt", "small.bin", "a/b/c/big.bin"} {
		outFile := filepath.Join(t.TempDir(), path.Base(rel))
		if err := downloadWithOfficialCLI(ctx, cliBin, path.Join(h.destPath, rel), outFile); err != nil {
			t.Fatalf("Run 1 official CLI download %s: %v", rel, err)
		}

		want, err := localFileSHA1Hex(filepath.Join(h.sourceDir, filepath.FromSlash(rel)))
		if err != nil {
			t.Fatalf("local SHA-1 %s: %v", rel, err)
		}

		got, err := localFileSHA1Hex(outFile)
		if err != nil {
			t.Fatalf("downloaded SHA-1 %s: %v", rel, err)
		}

		if got != want {
			t.Fatalf("Run 1 SHA-1 mismatch for %s: got %s, want %s", rel, got, want)
		}
	}
}

// runLiveStep2ModifyAndDelete runs C7 Run 2: edit 1 KiB file, delete empty
// file, verify 6 MiB file is unchanged and empty file is trashed.
func runLiveStep2ModifyAndDelete(ctx context.Context, t *testing.T, h *liveHarness) {

	t.Helper()

	writeLiveBytes(t, h.sourceDir, "small.bin", filledLiveBytes(liveSmallFileSize, 41))
	if err := os.Remove(filepath.Join(h.sourceDir, "empty.txt")); err != nil {
		t.Fatalf("remove empty.txt: %v", err)
	}

	sum := runLiveSync(ctx, t, h, true)
	if sum.FilesRevised != 1 || sum.FilesUnchanged != 1 || sum.Trashed != 1 {
		t.Fatalf(
			"Run 2 revised=%d unchanged=%d trashed=%d, want 1, 1, 1",
			sum.FilesRevised,
			sum.FilesUnchanged,
			sum.Trashed,
		)
	}
}

// runLiveStep3StateLossAdoption runs C7 Run 3: wipes state dir, alters one
// file, and verifies folder merge, adoption, and skipped_conflict.
func runLiveStep3StateLossAdoption(ctx context.Context, t *testing.T, h *liveHarness) {

	t.Helper()

	if err := os.RemoveAll(h.stateDir); err != nil {
		t.Fatalf("RemoveAll stateDir: %v", err)
	}

	writeLiveBytes(t, h.sourceDir, "small.bin", filledLiveBytes(liveSmallFileSize, 59))

	sum := runLiveSync(ctx, t, h, false)
	if sum.FilesAdopted != 1 || sum.FilesSkippedConflict != 1 {
		t.Fatalf(
			"Run 3 adopted=%d skippedConflict=%d, want 1 and 1",
			sum.FilesAdopted,
			sum.FilesSkippedConflict,
		)
	}
}

// runLiveStep4ExternalEvents runs C7 Run 4: mutates remote files through the
// official CLI and verifies the next sync detects them via Drive events.
func runLiveStep4ExternalEvents(ctx context.Context, t *testing.T, h *liveHarness) {

	t.Helper()

	cliBin := officialCLIBinary(t)
	tmpEdit := filepath.Join(t.TempDir(), "small.bin")
	if err := os.WriteFile(tmpEdit, filledLiveBytes(liveSmallFileSize, 73), 0o600); err != nil {
		t.Fatalf("WriteFile tmpEdit: %v", err)
	}

	//nolint:gosec // G204: cliBin is resolved via LookPath in live_proton test
	cliUpload := exec.CommandContext(ctx, cliBin, "filesystem", "upload", "--file-conflict-strategy", "create-new-revision",
		tmpEdit, h.destPath)
	if out, err := cliUpload.CombinedOutput(); err != nil {
		t.Fatalf("Run 4 official CLI upload of a new small.bin revision: %v: %s", err, strings.TrimSpace(string(out)))
	}

	sum := runLiveSync(ctx, t, h, false)
	if sum.EventsPolled == 0 {
		t.Fatal("Run 4 observed 0 Drive events after external CLI edit")
	}
}

// runLiveStep5RestoreVerify runs C7 Run 5: downloads the fixture via
// download.Client and checks SHA-1 and mtime fidelity.
func runLiveStep5RestoreVerify(ctx context.Context, t *testing.T, h *liveHarness) {

	t.Helper()

	bigNode, err := h.nodesStore.Resolve(ctx, path.Join(h.destPath, "a/b/c/big.bin"), nodes.ResolveExisting)
	if err != nil {
		t.Fatalf("Run 5 resolve big.bin: %v", err)
	}

	r, err := h.downloader.Open(ctx, bigNode.ID, 0, -1)
	if err != nil {
		t.Fatalf("Run 5 Open big.bin: %v", err)
	}

	restoredPath := filepath.Join(t.TempDir(), "big.bin")
	out, err := os.Create(restoredPath)
	if err != nil {
		t.Fatalf("Create restored big.bin: %v", err)
	}

	_, copyErr := io.Copy(out, r)
	closeErr := r.Close()
	outCloseErr := out.Close()
	if copyErr != nil || closeErr != nil || outCloseErr != nil {
		t.Fatalf("Run 5 copy/close errs = (%v, %v, %v)", copyErr, closeErr, outCloseErr)
	}

	want, err := localFileSHA1Hex(filepath.Join(h.sourceDir, "a", "b", "c", "big.bin"))
	if err != nil {
		t.Fatalf("Run 5 local SHA-1: %v", err)
	}

	got, err := localFileSHA1Hex(restoredPath)
	if err != nil {
		t.Fatalf("Run 5 restored SHA-1: %v", err)
	}

	if got != want {
		t.Fatalf("Run 5 SHA-1 mismatch: got %s, want %s", got, want)
	}

	attrs := r.Attributes()
	if attrs.SHA1 != want || attrs.ModTime.IsZero() {
		t.Fatalf("Run 5 attrs = (%s, %v), want sha1=%s non-zero mtime", attrs.SHA1, attrs.ModTime, want)
	}
}

// runLiveStep6SpotCheck runs C7 Run 6: spot-checks the live fixture manifest
// through the official CLI.
func runLiveStep6SpotCheck(ctx context.Context, t *testing.T, h *liveHarness) {

	t.Helper()

	st, err := store.Open(h.stateDir)
	if err != nil {
		t.Fatalf("Run 6 store.Open: %v", err)
	}
	t.Cleanup(func() {
		if closeErr := st.Close(); closeErr != nil {
			t.Errorf("close live store: %v", closeErr)
		}
	})

	runSpotCheckAgainstCLI(ctx, t, st, h.destPath)
}

// runLiveSync executes one pipeline.Runner pass against h.
func runLiveSync(ctx context.Context, t *testing.T, h *liveHarness, deleteItems bool) pipeline.Summary {

	t.Helper()

	st, err := store.Open(h.stateDir)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer func() {
		if closeErr := st.Close(); closeErr != nil {
			t.Errorf("close store: %v", closeErr)
		}
	}()

	scanner, err := walk.New(h.sourceDir, &walk.Config{Excludes: h.matcher})
	if err != nil {
		t.Fatalf("walk.New: %v", err)
	}

	runner, err := pipeline.New(&pipeline.Config{
		Source:  h.sourceDir,
		Dest:    h.destPath,
		Scanner: scanner,
		Store:   st,
		Backend: h.backend,
		Delete:  deleteItems,
	})
	if err != nil {
		t.Fatalf("pipeline.New: %v", err)
	}

	sum, err := runner.Run(ctx)
	if err != nil {
		t.Fatalf("pipeline.Run: %v", err)
	}

	return sum
}

// writeLiveBytes creates parent directories and writes data to root/rel.
func writeLiveBytes(t *testing.T, root, rel string, data []byte) {

	t.Helper()

	full := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(full), 0o750); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}

	if err := os.WriteFile(full, data, 0o600); err != nil {
		t.Fatalf("WriteFile %s: %v", rel, err)
	}
}

// filledLiveBytes returns n deterministic non-zero bytes.
func filledLiveBytes(n, step int) []byte {

	buf := make([]byte, n)
	for i := range buf {
		buf[i] = byte((i*step + 7) & 0xff)
	}

	return buf
}
