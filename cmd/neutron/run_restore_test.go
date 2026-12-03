package main

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// cancelAfterNthStorageGet cancels cancel on the Nth GET /storage/blocks/
// request to simulate a mid-restore cancellation.
type cancelAfterNthStorageGet struct {
	// base sends actual HTTP requests.
	base http.RoundTripper
	// triggerAt is the 1-based storage GET count that triggers cancellation.
	triggerAt int32
	// count tracks GET /storage/blocks/ calls observed so far.
	count atomic.Int32
	// cancel cancels the restore context.
	cancel context.CancelFunc
}

const (
	// restoreMultiBlockBytes is 4 MiB + 1 KiB to test multi-block restore.
	restoreMultiBlockBytes = 4<<20 + 1024
)

// RoundTrip forwards req to base, canceling on the triggerAt-th storage GET.
func (tr *cancelAfterNthStorageGet) RoundTrip(req *http.Request) (*http.Response, error) {

	if req.Method == http.MethodGet && strings.HasPrefix(req.URL.Path, "/storage/blocks/") {
		if tr.count.Add(1) == tr.triggerAt {
			tr.cancel()
			return nil, context.Canceled
		}
	}

	resp, err := tr.base.RoundTrip(req)
	if err != nil {
		return nil, fmt.Errorf("round trip: %w", err)
	}

	return resp, nil
}

// TestRestoreTreeSHA1MtimeOverwriteAndResume verifies all three C6 checks:
// matching SHA-1 and mtimes, refusing overwrite without --overwrite, and
// resuming after cancellation by skipping already-complete files.
func TestRestoreTreeSHA1MtimeOverwriteAndResume(t *testing.T) {

	t.Parallel()

	fx := newSyncCLIFixture(t)
	ctx := t.Context()

	tEmpty := time.Date(2024, time.January, 10, 8, 15, 0, 0, time.UTC)
	tSmall := time.Date(2024, time.June, 20, 14, 30, 12, 0, time.UTC)
	tBig := time.Date(2025, time.March, 5, 19, 45, 33, 0, time.UTC)

	bigData := make([]byte, restoreMultiBlockBytes)
	const byteStep = 29
	for i := range bigData {
		bigData[i] = byte((i * byteStep) & 0xff)
	}

	writeDatedFile(t, fx.sourceDir, "a-empty.txt", nil, tEmpty)
	writeDatedFile(t, fx.sourceDir, "b-small.txt", []byte("restore small file content"), tSmall)
	writeDatedFile(t, fx.sourceDir, "sub/c-big.bin", bigData, tBig)

	_, code, err := fx.run(
		ctx,
		"sync",
		"--profile", fx.prof.Name,
		"--source", fx.sourceDir,
		"--dest", "/my-files/restore-src",
		"--api-url", fx.srv.URL(),
	)
	if err != nil || code != 0 {
		t.Fatalf("sync failed: code=%d err=%v", code, err)
	}

	assertFullRestoreMatches(ctx, t, fx, bigData, tEmpty, tSmall, tBig)
	assertOverwriteProtection(ctx, t, fx)
	assertResumeSkipsComplete(ctx, t, fx, bigData)
}

// assertFullRestoreMatches verifies C6 check 1: restored files match
// original SHA-1 digests and XAttr mtimes.
func assertFullRestoreMatches(
	ctx context.Context,
	t *testing.T,
	fx *syncCLIFixture,
	bigData []byte,
	tEmpty, tSmall, tBig time.Time,
) {

	t.Helper()

	outDir := filepath.Join(t.TempDir(), "restored")
	stdout, code, err := fx.run(
		ctx,
		"restore",
		"--profile", fx.prof.Name,
		"--from", "/my-files/restore-src",
		"--to", outDir,
		"--api-url", fx.srv.URL(),
	)
	if err != nil || code != 0 {
		t.Fatalf("restore failed: code=%d err=%v", code, err)
	}

	if !strings.Contains(stdout, "completed restore:") || !strings.Contains(stdout, "restored 3 files") {
		t.Fatalf("restore stdout = %q, want completed restore with 3 files", stdout)
	}

	assertRestoredFile(t, filepath.Join(outDir, "a-empty.txt"), nil, tEmpty)
	assertRestoredFile(t, filepath.Join(outDir, "b-small.txt"), []byte("restore small file content"), tSmall)
	assertRestoredFile(t, filepath.Join(outDir, "sub", "c-big.bin"), bigData, tBig)
}

// assertOverwriteProtection verifies C6 check 2: restore refuses to overwrite
// an existing differing file unless --overwrite is passed.
func assertOverwriteProtection(ctx context.Context, t *testing.T, fx *syncCLIFixture) {

	t.Helper()

	outDir := t.TempDir()
	conflictPath := filepath.Join(outDir, "b-small.txt")
	if err := os.WriteFile(conflictPath, []byte("local modification"), 0o600); err != nil {
		t.Fatalf("WriteFile conflict: %v", err)
	}

	_, code, err := fx.run(
		ctx,
		"restore",
		"--profile", fx.prof.Name,
		"--from", "/my-files/restore-src",
		"--to", outDir,
		"--api-url", fx.srv.URL(),
	)
	if err == nil || code == 0 {
		t.Fatal("restore without --overwrite succeeded, want failure")
	}

	stillLocal, err := os.ReadFile(conflictPath)
	if err != nil || string(stillLocal) != "local modification" {
		t.Fatalf("conflict file was modified without --overwrite: %q, err=%v", stillLocal, err)
	}

	_, code, err = fx.run(
		ctx,
		"restore",
		"--profile", fx.prof.Name,
		"--from", "/my-files/restore-src",
		"--to", outDir,
		"--overwrite",
		"--api-url", fx.srv.URL(),
	)
	if err != nil || code != 0 {
		t.Fatalf("restore with --overwrite failed: code=%d err=%v", code, err)
	}

	replaced, err := os.ReadFile(conflictPath)
	if err != nil || string(replaced) != "restore small file content" {
		t.Fatalf("overwritten file = %q, want remote content", replaced)
	}
}

// assertResumeSkipsComplete verifies C6 check 3: canceling mid-restore leaves
// no partial target files and resuming skips already-complete files.
func assertResumeSkipsComplete(ctx context.Context, t *testing.T, fx *syncCLIFixture, bigData []byte) {

	t.Helper()

	outDir := filepath.Join(t.TempDir(), "resumed")
	runCtx, cancel := context.WithCancel(ctx)
	t.Cleanup(cancel)

	tr := &cancelAfterNthStorageGet{
		base:      http.DefaultTransport,
		triggerAt: 2,
		cancel:    cancel,
	}

	var stdout, stderr bytes.Buffer
	proc := &process{
		stdout:    &stdout,
		stderr:    &stderr,
		getenv:    func(k string) string { return fx.env[k] },
		transport: tr,
	}

	err := run(runCtx, []string{
		"restore",
		"--profile", fx.prof.Name,
		"--from", "/my-files/restore-src",
		"--to", outDir,
		"--api-url", fx.srv.URL(),
	}, proc)
	if err == nil {
		t.Fatal("expected canceled restore to fail")
	}

	bigPath := filepath.Join(outDir, "sub", "c-big.bin")
	if _, statErr := os.Stat(bigPath); statErr == nil {
		t.Fatal("interrupted file exists at final path")
	}

	if _, statErr := os.Stat(bigPath + restoreTmpSuffix); statErr == nil {
		t.Fatal("interrupted temp file was not cleaned up")
	}

	fx.srv.ResetRequests()
	resumeOut, code, err := fx.run(
		ctx,
		"restore",
		"--profile", fx.prof.Name,
		"--from", "/my-files/restore-src",
		"--to", outDir,
		"--api-url", fx.srv.URL(),
	)
	if err != nil || code != 0 {
		t.Fatalf("resume restore failed: code=%d err=%v", code, err)
	}

	if !strings.Contains(resumeOut, "restored 1 files, skipped 2 complete") {
		t.Fatalf("resume stdout = %q, want restored 1 files, skipped 2 complete", resumeOut)
	}

	storageGets := 0
	for _, req := range fx.srv.Requests() {
		if req.Method == http.MethodGet && strings.HasPrefix(req.Path, "/storage/blocks/") {
			storageGets++
		}
	}

	if storageGets != 2 {
		t.Fatalf("resume storage GETs = %d, want 2 (only the 2 blocks of c-big.bin)", storageGets)
	}

	gotBig, err := os.ReadFile(bigPath)
	if err != nil || !bytes.Equal(gotBig, bigData) {
		t.Fatalf("resumed c-big.bin mismatch: len=%d err=%v", len(gotBig), err)
	}
}

// writeDatedFile creates a file under root/rel with data and explicit mtime.
func writeDatedFile(t *testing.T, root, rel string, data []byte, mtime time.Time) {

	t.Helper()

	full := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(full), 0o750); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}

	if err := os.WriteFile(full, data, 0o600); err != nil {
		t.Fatalf("WriteFile %s: %v", rel, err)
	}

	if err := os.Chtimes(full, mtime, mtime); err != nil {
		t.Fatalf("Chtimes %s: %v", rel, err)
	}
}

// assertRestoredFile checks that p exists with exact content and mtime.
func assertRestoredFile(t *testing.T, p string, want []byte, wantModTime time.Time) {

	t.Helper()

	got, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("ReadFile %s: %v", p, err)
	}

	if !bytes.Equal(got, want) {
		t.Fatalf("%s content length=%d mismatch, want %d", p, len(got), len(want))
	}

	info, err := os.Stat(p)
	if err != nil {
		t.Fatalf("Stat %s: %v", p, err)
	}

	if !info.ModTime().UTC().Equal(wantModTime.UTC()) {
		t.Fatalf("%s mtime = %v, want %v", p, info.ModTime().UTC(), wantModTime.UTC())
	}
}
