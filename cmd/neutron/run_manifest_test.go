package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/jonreyna/neutron/internal/profile"
	"github.com/jonreyna/neutron/internal/store"
)

// TestManifestSubcommands verifies get, ls, dump, stats, check, and writers
// against a populated profile manifest store.
func TestManifestSubcommands(t *testing.T) {

	t.Parallel()

	env := map[string]string{"XDG_STATE_HOME": t.TempDir()}
	getenv := func(k string) string { return env[k] }

	prof, err := profile.New("inspect", getenv)
	if err != nil {
		t.Fatalf("profile.New: %v", err)
	}

	st, err := store.Open(prof.StateDir)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}

	wID, err := st.RegisterWriter(store.WriterInfo{Tool: "neutron@0.1.0", Model: "openpgp-v1.5", Format: 1})
	if err != nil {
		t.Fatalf("RegisterWriter: %v", err)
	}

	dirRec := store.Record{Kind: store.KindDir, NodeID: "dir-1", Status: store.StatusSynced}
	if err = st.Put("", "docs", &dirRec); err != nil {
		t.Fatalf("Put(docs): %v", err)
	}

	fileRec := store.Record{
		Kind:     store.KindFile,
		Size:     42,
		HasSHA1:  true,
		SHA1:     [20]byte{0xaa, 0xbb},
		NodeID:   "file-1",
		Status:   store.StatusSynced,
		WriterID: wID,
	}
	if err = st.Put("docs", "readme.md", &fileRec); err != nil {
		t.Fatalf("Put(docs/readme.md): %v", err)
	}

	if err = st.Close(); err != nil {
		t.Fatalf("store.Close: %v", err)
	}

	exec := func(args ...string) (string, int, error) {
		var stdout, stderr bytes.Buffer
		runErr := run(t.Context(), args, &process{stdout: &stdout, stderr: &stderr, getenv: getenv})

		return stdout.String(), exitCodeOf(runErr), runErr
	}

	// Verify manifest get PATH --profile inspect.
	out, code, err := exec("manifest", "get", "docs/readme.md", "--profile", "inspect")
	if err != nil || code != 0 {
		t.Fatalf("manifest get = (%v, code %d)", err, code)
	}

	if !strings.Contains(out, "node_id=file-1") || !strings.Contains(out, "size=42") || !strings.Contains(out, "sha1=aabb") {
		t.Fatalf("unexpected manifest get output: %q", out)
	}

	// Verify manifest --profile inspect ls DIR.
	out, code, err = exec("manifest", "--profile", "inspect", "ls", "docs")
	if err != nil || code != 0 {
		t.Fatalf("manifest ls = (%v, code %d)", err, code)
	}

	if !strings.Contains(out, "file\tsynced\t42\tfile-1\treadme.md") {
		t.Fatalf("unexpected manifest ls output: %q", out)
	}

	// Verify manifest dump JSONL output.
	out, code, err = exec("manifest", "dump", "--profile", "inspect")
	if err != nil || code != 0 {
		t.Fatalf("manifest dump = (%v, code %d)", err, code)
	}

	lines := strings.Split(strings.TrimSpace(out), "\n")
	if len(lines) != 2 {
		t.Fatalf("manifest dump lines = %d, want 2 (%q)", len(lines), out)
	}

	var row manifestDumpRow
	if err = json.Unmarshal([]byte(lines[0]), &row); err != nil {
		t.Fatalf("Unmarshal dump row: %v", err)
	}

	// Verify manifest stats output.
	out, code, err = exec("manifest", "stats", "--profile", "inspect")
	if err != nil || code != 0 || !strings.Contains(out, "writers=1") {
		t.Fatalf("manifest stats = (%q, %v, code %d)", out, err, code)
	}

	// Verify manifest check output.
	out, code, err = exec("manifest", "check", "--profile", "inspect")
	if err != nil || code != 0 || !strings.Contains(out, "checked manifest store: ok") {
		t.Fatalf("manifest check = (%q, %v, code %d)", out, err, code)
	}

	// Verify manifest writers output.
	out, code, err = exec("manifest", "writers", "--profile", "inspect")
	if err != nil || code != 0 || !strings.Contains(out, "model=openpgp-v1.5") {
		t.Fatalf("manifest writers = (%q, %v, code %d)", out, err, code)
	}

	// Verify unknown subcommand returns exitUsage.
	if _, badCode, badErr := exec("manifest", "bogus"); badErr == nil || badCode != exitUsage {
		t.Fatalf("manifest bogus = (%v, code %d), want exitUsage (%d)", badErr, badCode, exitUsage)
	}
}
