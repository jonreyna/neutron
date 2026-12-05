//go:build live_proton

package pipeline_test

import (
	"context"
	"crypto/sha1" //nolint:gosec // G505: Proton Drive XAttr uses SHA-1 content digests
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/jonreyna/neutron/internal/profile"
	"github.com/jonreyna/neutron/internal/store"
)

// spotCheckSample holds one synced file record selected for official-CLI
// cross-check verification.
type spotCheckSample struct {
	// relPath is the slash-separated path relative to the sync root.
	relPath string
	// record is the manifest record for relPath.
	record store.Record
	// sizeClass classifies the file as empty, small, or multiblock.
	sizeClass string
}

const (
	// spotCheckMaxSamples is the target number of files verified per run.
	spotCheckMaxSamples = 50
	// spotCheckBlockBytes is Proton Drive's 4 MiB single-block threshold.
	spotCheckBlockBytes int64 = 4 << 20
	// spotCheckDefaultCLI is the default Proton Drive official CLI binary.
	spotCheckDefaultCLI = "proton-drive"
)

// errNameMismatch reports a local download path whose base name differs
// from the remote name the official CLI writes.
var errNameMismatch = errors.New("name mismatch")

// TestSpotCheck is a read-only cross-check of up to 50 synced records from
// NEUTRON_SPOTCHECK_PROFILE, downloaded via Proton's official CLI and
// compared by SHA-1, reported by writer identity.
func TestSpotCheck(t *testing.T) {

	t.Parallel()

	profName := strings.TrimSpace(os.Getenv("NEUTRON_SPOTCHECK_PROFILE"))
	if profName == "" {
		t.Skip("set NEUTRON_SPOTCHECK_PROFILE to run the read-only official CLI spot check")
	}

	prof, err := profile.New(profName, os.Getenv)
	if err != nil {
		t.Fatalf("profile.New(%q): %v", profName, err)
	}

	destRoot := resolveSpotCheckDest(t, prof)

	st, err := store.Open(prof.StateDir)
	if err != nil {
		t.Fatalf("store.Open(%s): %v", prof.StateDir, err)
	}
	t.Cleanup(func() {
		if closeErr := st.Close(); closeErr != nil {
			t.Errorf("close store: %v", closeErr)
		}
	})

	runSpotCheckAgainstCLI(t.Context(), t, st, destRoot)
}

// resolveSpotCheckDest reads NEUTRON_SPOTCHECK_DEST, falling back to the
// profile's configured dest in $XDG_CONFIG_HOME/neutron/profiles/<name>.json.
func resolveSpotCheckDest(t *testing.T, prof profile.Profile) string {

	t.Helper()

	if dest := strings.TrimSpace(os.Getenv("NEUTRON_SPOTCHECK_DEST")); dest != "" {
		return dest
	}

	cfg, found, err := prof.ReadConfig(os.Getenv)
	if err != nil {
		t.Fatalf("ReadConfig(%q): %v", prof.Name, err)
	}

	if found && strings.TrimSpace(cfg.Dest) != "" {
		return strings.TrimSpace(cfg.Dest)
	}

	t.Skip("set NEUTRON_SPOTCHECK_DEST or configure dest in the profile JSON for the official CLI spot check")

	return ""
}

// runSpotCheckAgainstCLI samples synced records spread across writer IDs and
// size classes, downloads each with Proton's official CLI, checks SHA-1, and
// logs per-writer pass counts.
func runSpotCheckAgainstCLI(ctx context.Context, t *testing.T, st *store.Store, destRoot string) {

	t.Helper()

	cliBin := officialCLIBinary(t)
	samples, err := collectSpotCheckSamples(st, spotCheckMaxSamples)
	if err != nil {
		t.Fatalf("collect spot-check samples: %v", err)
	}

	if len(samples) == 0 {
		t.Fatal("no synced file records with SHA-1 found to spot-check")
	}

	writers := st.Writers()
	passedByWriter := make(map[uint32]int)
	failedByWriter := make(map[uint32]int)

	for i := range samples {
		sample := &samples[i]
		remotePath := path.Join(destRoot, sample.relPath)
		outFile := filepath.Join(t.TempDir(), path.Base(sample.relPath))
		if dlErr := downloadWithOfficialCLI(ctx, cliBin, remotePath, outFile); dlErr != nil {
			failedByWriter[sample.record.WriterID]++
			t.Errorf("official CLI download %s (writer %d): %v", remotePath, sample.record.WriterID, dlErr)

			continue
		}

		gotHex, hashErr := localFileSHA1Hex(outFile)
		if hashErr != nil {
			failedByWriter[sample.record.WriterID]++
			t.Errorf("hash downloaded %s: %v", remotePath, hashErr)

			continue
		}

		wantHex := hex.EncodeToString(sample.record.SHA1[:])
		if gotHex != wantHex {
			failedByWriter[sample.record.WriterID]++
			t.Errorf(
				"SHA-1 mismatch on %s (writer %d, %s): official CLI got %s, store wants %s",
				remotePath,
				sample.record.WriterID,
				sample.sizeClass,
				gotHex,
				wantHex,
			)

			continue
		}

		passedByWriter[sample.record.WriterID]++
	}

	logSpotCheckSummary(t, writers, passedByWriter, failedByWriter)
}

// collectSpotCheckSamples selects up to limit synced file records spread
// evenly across writer IDs and size classes.
func collectSpotCheckSamples(st *store.Store, limit int) ([]spotCheckSample, error) {

	buckets := make(map[string][]spotCheckSample)
	var keys []string

	for entry, err := range st.All() {
		if err != nil {
			return nil, fmt.Errorf("scan manifest: %w", err)
		}

		if entry.Record.Kind != store.KindFile || entry.Record.Status != store.StatusSynced || !entry.Record.HasSHA1 {
			continue
		}

		rel := entry.Name
		if entry.Dir != "" {
			rel = path.Join(entry.Dir, entry.Name)
		}

		cls := classifySizeClass(entry.Record.Size)
		key := fmt.Sprintf("%d:%s", entry.Record.WriterID, cls)
		if _, exists := buckets[key]; !exists {
			keys = append(keys, key)
		}

		buckets[key] = append(buckets[key], spotCheckSample{
			relPath:   rel,
			record:    entry.Record,
			sizeClass: cls,
		})
	}

	slices.Sort(keys)

	return roundRobinPick(buckets, keys, limit), nil
}

// roundRobinPick draws up to limit samples evenly across sorted bucket keys.
func roundRobinPick(buckets map[string][]spotCheckSample, keys []string, limit int) []spotCheckSample {

	out := make([]spotCheckSample, 0, limit)
	for round := 0; len(out) < limit; round++ {
		progressed := false
		for _, k := range keys {
			b := buckets[k]
			if round >= len(b) {
				continue
			}

			out = append(out, b[round])
			progressed = true
			if len(out) >= limit {
				break
			}
		}

		if !progressed {
			break
		}
	}

	return out
}

// classifySizeClass maps plaintext size into empty, small, or multiblock.
func classifySizeClass(size int64) string {

	switch {
	case size == 0:
		return "empty"
	case size <= spotCheckBlockBytes:
		return "small"
	default:
		return "multiblock"
	}
}

// officialCLIBinary locates the official proton-drive CLI binary on PATH or
// via NEUTRON_PROTON_CLI, failing the live test clearly if missing.
func officialCLIBinary(t *testing.T) string {

	t.Helper()

	bin := strings.TrimSpace(os.Getenv("NEUTRON_PROTON_CLI"))
	if bin == "" {
		bin = spotCheckDefaultCLI
	}

	resolved, err := exec.LookPath(bin)
	if err != nil {
		t.Fatalf("official CLI %q not found on PATH: %v", bin, err)
	}

	return resolved
}

// downloadWithOfficialCLI downloads remotePath to outFile via proton-drive.
// The official CLI downloads into a folder under the remote name, so
// outFile's base name must match remotePath's; the folder holding outFile
// should be empty, and a local file already there is replaced.
func downloadWithOfficialCLI(ctx context.Context, cliBin, remotePath, outFile string) error {

	if path.Base(remotePath) != filepath.Base(outFile) {
		return fmt.Errorf("%w: %s for %s", errNameMismatch, outFile, remotePath)
	}

	//nolint:gosec // G204: cliBin is resolved via LookPath in live_proton test
	cmd := exec.CommandContext(ctx, cliBin, "filesystem", "download", "--file-conflict-strategy", "remove",
		remotePath, filepath.Dir(outFile))
	output, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s filesystem download %s: %w (%s)", cliBin, remotePath, err, strings.TrimSpace(string(output)))
	}

	if _, err := os.Stat(outFile); err != nil {
		return fmt.Errorf("%s filesystem download %s: %w (%s)", cliBin, remotePath, err, strings.TrimSpace(string(output)))
	}

	return nil
}

// localFileSHA1Hex computes the lowercase hex SHA-1 digest of p.
func localFileSHA1Hex(p string) (string, error) {

	f, err := os.Open(p)
	if err != nil {
		return "", fmt.Errorf("open %s: %w", p, err)
	}

	//nolint:gosec // G401: Proton Drive XAttr uses SHA-1 content digests
	h := sha1.New()
	_, copyErr := io.Copy(h, f)
	closeErr := f.Close()
	if copyErr != nil {
		return "", fmt.Errorf("hash %s: %w", p, copyErr)
	}

	if closeErr != nil {
		return "", fmt.Errorf("close %s: %w", p, closeErr)
	}

	return hex.EncodeToString(h.Sum(nil)), nil
}

// logSpotCheckSummary prints pass and failure counts per writer identity.
func logSpotCheckSummary(
	t *testing.T,
	writers []store.WriterInfo,
	passed map[uint32]int,
	failed map[uint32]int,
) {

	t.Helper()

	byID := make(map[uint32]store.WriterInfo, len(writers))
	for _, w := range writers {
		byID[w.ID] = w
	}

	for id, okCount := range passed {
		w := byID[id]
		t.Logf(
			"spot-check writer %d (%s / %s / fmt %d): passed=%d failed=%d",
			id,
			w.Tool,
			w.Model,
			w.Format,
			okCount,
			failed[id],
		)
	}
}
