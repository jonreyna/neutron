package walk_test

import (
	"errors"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/jonreyna/neutron/internal/filter"
	"github.com/jonreyna/neutron/internal/walk"
)

// TestScanDirClassifiesAllEntryTypes builds a real directory containing
// regular files, subdirectories, symlinks (to files and directories), a
// FIFO, a Unix socket, invalid names, excluded paths, and a simulated mount
// crossing, verifying every output bucket and reason.
func TestScanDirClassifiesAllEntryTypes(t *testing.T) {

	t.Parallel()

	root := t.TempDir()
	mustWriteFile(t, filepath.Join(root, "alpha.txt"), "hello")
	mustWriteFile(t, filepath.Join(root, `ok:name*?.txt`), "punct")
	mustWriteFile(t, filepath.Join(root, "badname."), "trailing dot")
	mustWriteFile(t, filepath.Join(root, "temp.tmp"), "excluded file")

	mustMkdir(t, filepath.Join(root, "docs"))
	mustWriteFile(t, filepath.Join(root, "docs", "nested.txt"), "nested")
	mustMkdir(t, filepath.Join(root, ".cache"))
	mustWriteFile(t, filepath.Join(root, ".cache", "blob"), "ignored")
	mustMkdir(t, filepath.Join(root, "external-mnt"))

	outsideDir := t.TempDir()
	mustWriteFile(t, filepath.Join(outsideDir, "secret.txt"), "never follow")
	if err := os.Symlink(outsideDir, filepath.Join(root, "link-to-dir")); err != nil {
		t.Fatalf("symlink dir: %v", err)
	}

	if err := os.Symlink(filepath.Join(root, "alpha.txt"), filepath.Join(root, "link-to-file")); err != nil {
		t.Fatalf("symlink file: %v", err)
	}

	if err := syscall.Mkfifo(filepath.Join(root, "events.fifo"), 0o600); err != nil {
		t.Fatalf("mkfifo: %v", err)
	}

	sockPath := filepath.Join(root, "daemon.sock")
	var lc net.ListenConfig
	ln, err := lc.Listen(t.Context(), "unix", sockPath)
	if err != nil {
		t.Fatalf("listen unix socket: %v", err)
	}

	t.Cleanup(func() {
		if closeErr := ln.Close(); closeErr != nil {
			t.Errorf("close unix socket: %v", closeErr)
		}
	})

	matcher, err := filter.NewMatcher([]string{".cache/", "*.tmp"})
	if err != nil {
		t.Fatalf("NewMatcher: %v", err)
	}

	scanner, err := walk.New(root, &walk.Config{
		Excludes: matcher,
		DeviceOf: func(relPath string, info fs.FileInfo) (uint64, bool) {
			if relPath == "external-mnt" {
				return 999999, true
			}

			return filter.DeviceID(info)
		},
	})
	if err != nil {
		t.Fatalf("walk.New: %v", err)
	}

	res, err := scanner.ScanDir("")
	if err != nil {
		t.Fatalf("ScanDir(root): %v", err)
	}

	assertNames(t, "Dirs", entryNames(res.Dirs), []string{"docs"})
	assertNames(t, "Files", entryNames(res.Files), []string{"alpha.txt", `ok:name*?.txt`})

	wantExcluded := map[string]string{
		".cache":   ".cache/",
		"temp.tmp": "*.tmp",
	}
	assertExcluded(t, res.Excluded, wantExcluded)

	wantSkipped := map[string]filter.SkipReason{
		"badname.":     filter.SkipInvalidName,
		"daemon.sock":  filter.SkipSocket,
		"events.fifo":  filter.SkipNamedPipe,
		"external-mnt": filter.SkipMountPoint,
		"link-to-dir":  filter.SkipSymlink,
		"link-to-file": filter.SkipSymlink,
	}
	assertSkipped(t, res.Skipped, wantSkipped)

	// Confirm ScanDir only scanned root and can scan docs on demand.
	subRes, err := scanner.ScanDir("docs")
	if err != nil {
		t.Fatalf("ScanDir(docs): %v", err)
	}

	assertNames(t, "docs Files", entryNames(subRes.Files), []string{"nested.txt"})
	if subRes.Files[0].RelPath != "docs/nested.txt" {
		t.Fatalf("nested RelPath = %q, want docs/nested.txt", subRes.Files[0].RelPath)
	}

	// Refuses to enter a symlink even if passed directly to ScanDir.
	if _, err = scanner.ScanDir("link-to-dir"); !errors.Is(err, walk.ErrNotDirectory) {
		t.Fatalf("ScanDir(symlink) err = %v, want ErrNotDirectory", err)
	}

	// Refuses to enter a simulated mount crossing directly.
	if _, err = scanner.ScanDir("external-mnt"); !errors.Is(err, walk.ErrUnreadable) {
		t.Fatalf("ScanDir(mount) err = %v, want ErrUnreadable", err)
	}
}

// TestScanDirUnreadableFolder verifies permission errors return ErrUnreadable
// wrapping [fs.ErrPermission], and that invalid relative paths are rejected.
func TestScanDirUnreadableFolder(t *testing.T) {

	t.Parallel()

	root := t.TempDir()
	locked := filepath.Join(root, "locked")
	mustMkdir(t, locked)
	mustWriteFile(t, filepath.Join(locked, "inside.txt"), "secret")

	scanner, err := walk.New(root, nil)
	if err != nil {
		t.Fatalf("walk.New: %v", err)
	}

	for _, bad := range []string{"/abs", "../escape", "a/../b", "a//b", "a\x00b"} {
		if _, scanErr := scanner.ScanDir(bad); !errors.Is(scanErr, walk.ErrInvalidRelDir) {
			t.Fatalf("ScanDir(%q) err = %v, want ErrInvalidRelDir", bad, scanErr)
		}
	}

	if os.Geteuid() == 0 {
		t.Skip("chmod 000 does not deny reads when running as root")
	}

	if err = os.Chmod(locked, 0o000); err != nil {
		t.Fatalf("chmod 000: %v", err)
	}

	t.Cleanup(func() {
		//nolint:gosec // G302: restoring owner-rwx permissions on test directory for cleanup
		if chmodErr := os.Chmod(locked, 0o700); chmodErr != nil {
			t.Errorf("restore chmod 700: %v", chmodErr)
		}
	})

	if _, err = scanner.ScanDir("locked"); !errors.Is(err, walk.ErrUnreadable) || !errors.Is(err, fs.ErrPermission) {
		t.Fatalf("ScanDir(locked) err = %v, want ErrUnreadable + fs.ErrPermission", err)
	}
}

// TestNewValidation checks error handling for invalid root paths.
func TestNewValidation(t *testing.T) {

	t.Parallel()

	if _, err := walk.New("", nil); !errors.Is(err, walk.ErrInvalidRoot) {
		t.Fatalf("New(empty) err = %v, want ErrInvalidRoot", err)
	}

	filePath := filepath.Join(t.TempDir(), "file.txt")
	mustWriteFile(t, filePath, "not a dir")
	if _, err := walk.New(filePath, nil); !errors.Is(err, walk.ErrNotDirectory) {
		t.Fatalf("New(file) err = %v, want ErrNotDirectory", err)
	}
}

// mustWriteFile writes content to path or fails t.
func mustWriteFile(t *testing.T, path, content string) {

	t.Helper()

	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("WriteFile(%s): %v", path, err)
	}
}

// mustMkdir creates dir or fails t.
func mustMkdir(t *testing.T, dir string) {

	t.Helper()

	if err := os.Mkdir(dir, 0o750); err != nil {
		t.Fatalf("Mkdir(%s): %v", dir, err)
	}
}

// entryNames extracts Name values from entries in order.
func entryNames(entries []walk.Entry) []string {

	names := make([]string, len(entries))
	for i := range entries {
		names[i] = entries[i].Name
	}

	return names
}

// assertNames compares got against want string slices.
func assertNames(t *testing.T, label string, got, want []string) {

	t.Helper()

	if len(got) != len(want) {
		t.Fatalf("%s = %v, want %v", label, got, want)
	}

	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("%s[%d] = %q, want %q (all=%v)", label, i, got[i], want[i], got)
		}
	}
}

// assertExcluded compares excluded entries against want name->pattern pairs.
func assertExcluded(t *testing.T, got []walk.ExcludedEntry, want map[string]string) {

	t.Helper()

	if len(got) != len(want) {
		t.Fatalf("Excluded = %+v, want %v", got, want)
	}

	for _, e := range got {
		if wantPat, ok := want[e.Name]; !ok || e.Pattern != wantPat {
			t.Fatalf("unexpected excluded entry %+v", e)
		}
	}
}

// assertSkipped compares skipped entries against want name->reason pairs.
func assertSkipped(t *testing.T, got []walk.SkippedEntry, want map[string]filter.SkipReason) {

	t.Helper()

	if len(got) != len(want) {
		t.Fatalf("Skipped = %+v, want %v", got, want)
	}

	for _, s := range got {
		if wantReason, ok := want[s.Name]; !ok || s.Reason != wantReason {
			t.Fatalf("unexpected skipped entry %+v, want reason %v", s, wantReason)
		}
	}
}
